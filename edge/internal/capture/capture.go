//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"

	"nginxions/edge/internal/detect"
)

// Capture reads SYN/UDP flow events from one or more interfaces via AF_PACKET and hands them to OnEvent.
// It needs CAP_NET_RAW (or root) and is independent from nginx: any WAN/DMZ/LAN interface can be captured.
type Capture struct {
	Interfaces []string
	OnEvent    func(detect.Event)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func openSocket(ifindex int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(ethPAll)))
	if err != nil {
		return -1, err
	}
	filters, err := synUDPFilter()
	if err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if err := syscall.AttachLsf(fd, filters); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("attach BPF filter: %w", err)
	}
	tv := syscall.Timeval{Usec: 500000}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	sa := &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifindex}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("bind AF_PACKET: %w", err)
	}
	return fd, nil
}

// Run opens all configured interfaces, then captures until ctx is cancelled or a socket fails.
func (c *Capture) Run(ctx context.Context) error {
	if len(c.Interfaces) == 0 {
		return errors.New("capture: no interfaces configured")
	}
	type sock struct {
		name string
		fd   int
	}
	var socks []sock
	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			for _, s := range socks {
				_ = syscall.Close(s.fd)
			}
		})
	}
	defer closeAll()
	for _, name := range c.Interfaces {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return fmt.Errorf("capture interface %q: %w", name, err)
		}
		fd, err := openSocket(iface.Index)
		if err != nil {
			return fmt.Errorf("capture interface %q: %w", name, err)
		}
		socks = append(socks, sock{name: name, fd: fd})
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, len(socks))
	var wg sync.WaitGroup
	for _, s := range socks {
		wg.Add(1)
		go func(s sock) {
			defer wg.Done()
			if err := c.readLoop(ctx, s.fd); err != nil && ctx.Err() == nil {
				select {
				case errc <- fmt.Errorf("capture %s: %w", s.name, err):
				default:
				}
			}
		}(s)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-ctx.Done():
		closeAll()
		<-done
		return ctx.Err()
	case err := <-errc:
		cancel()
		closeAll()
		<-done
		return err
	case <-done:
		return nil
	}
}

func (c *Capture) readLoop(ctx context.Context, fd int) error {
	buf := make([]byte, 65536)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			return err
		}
		if ev, ok := ParseFrame(buf[:n]); ok && c.OnEvent != nil {
			c.OnEvent(ev)
		}
	}
}
