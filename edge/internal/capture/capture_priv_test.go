//go:build linux

package capture

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"nginxions/edge/internal/detect"
)

// TestCaptureLoopbackPrivileged exercises the real AF_PACKET socket, the classic BPF filter and frame parsing
// against the loopback interface. Run with NGINXIONS_PRIVILEGED=1 in a container/host with CAP_NET_RAW.
func TestCaptureLoopbackPrivileged(t *testing.T) {
	if os.Getenv("NGINXIONS_PRIVILEGED") != "1" {
		t.Skip("set NGINXIONS_PRIVILEGED=1 to run privileged AF_PACKET test")
	}
	events := make(chan detect.Event, 64)
	cap := &Capture{Interfaces: []string{"lo"}, OnEvent: func(ev detect.Event) {
		select {
		case events <- ev:
		default:
		}
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cap.Run(ctx) }()
	time.Sleep(200 * time.Millisecond)

	udp, err := net.Dial("udp4", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = udp.Write([]byte("probe"))
	_ = udp.Close()

	conn, err := net.DialTimeout("tcp4", "127.0.0.1:1", 300*time.Millisecond)
	if err == nil {
		_ = conn.Close()
	}

	want := map[string]bool{"udp:9": false, "tcp:1": false}
	deadline := time.After(3 * time.Second)
	for !want["udp:9"] || !want["tcp:1"] {
		select {
		case ev := <-events:
			key := fmt.Sprintf("%s:%d", ev.Protocol, ev.DstPort)
			if _, ok := want[key]; ok {
				want[key] = true
			}
			if ev.Protocol == "tcp" && (!ev.SYN || !ev.NewConnection) {
				t.Fatalf("non-SYN TCP event leaked through filter: %+v", ev)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for UDP/TCP SYN events: %v", want)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run should return context.Canceled after cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("capture did not stop after context cancellation")
	}
}
