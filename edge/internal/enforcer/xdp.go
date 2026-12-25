package enforcer

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// XDP is the kernel early-drop enforcer: xdp-loader attaches xdp_l4.o to any interface and bpftool updates the
// pinned banned_v4/banned_v6 maps. It is independent of nginx and protects every port of the host/interface.
type XDP struct {
	Interface string
	Object    string
	PinDir    string
	Loader    string
	Bpftool   string
	DryRun    bool
	// Run and Now are replaceable in tests.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now func() uint64
}

func (x *XDP) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if x.Run != nil {
		return x.Run(ctx, name, args...)
	}
	return runCommand(ctx, name, args...)
}

func (x *XDP) loader() string {
	if x.Loader != "" {
		return x.Loader
	}
	return "xdp-loader"
}

func (x *XDP) bpftool() string {
	if x.Bpftool != "" {
		return x.Bpftool
	}
	return "bpftool"
}

func (x *XDP) pinDir() string {
	if x.PinDir != "" {
		return x.PinDir
	}
	return "/sys/fs/bpf/nginxions-edge"
}

// monotonicNS reads CLOCK_MONOTONIC seconds from /proc/uptime and converts them to nanoseconds, matching
// bpf_ktime_get_ns() used by xdp_l4.c.
func (x *XDP) monotonicNS() uint64 {
	if x.Now != nil {
		return x.Now()
	}
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return uint64(secs * 1e9)
}

// Load attaches the XDP program to the configured interface and pins its maps under PinDir.
func (x *XDP) Load(ctx context.Context) error {
	if x.Interface == "" || x.Object == "" {
		return fmt.Errorf("xdp interface and object are required")
	}
	if x.DryRun {
		return nil
	}
	if err := os.MkdirAll(x.pinDir(), 0o750); err != nil {
		return fmt.Errorf("create xdp pin dir: %w", err)
	}
	out, err := x.run(ctx, x.loader(),
		"load", "-m", "skb", "-s", "xdp", "--pin-path", x.pinDir(), x.Interface, x.Object)
	if err != nil {
		return fmt.Errorf("xdp-loader load: %w: %s", err, string(out))
	}
	return nil
}

func (x *XDP) mapName(ip net.IP) (string, []byte) {
	if v4 := ip.To4(); v4 != nil {
		return "banned_v4", v4
	}
	return "banned_v6", ip.To16()
}

func expiryHex(ns uint64) string {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, ns)
	return hex.EncodeToString(b)
}

func (x *XDP) Ban(ctx context.Context, ip string, ttl time.Duration) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address: %q", ip)
	}
	mapName, key := x.mapName(parsed)
	expires := x.monotonicNS() + uint64(ttl.Nanoseconds())
	if x.DryRun {
		return nil
	}
	out, err := x.run(ctx, x.bpftool(),
		"map", "update", "pinned", filepath.Join(x.pinDir(), mapName),
		"key", "hex", hex.EncodeToString(key),
		"value", "hex", expiryHex(expires))
	if err != nil {
		return fmt.Errorf("bpftool ban %s: %w: %s", mapName, err, string(out))
	}
	return nil
}

func (x *XDP) Unban(ctx context.Context, ip string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address: %q", ip)
	}
	if x.DryRun {
		return nil
	}
	mapName, key := x.mapName(parsed)
	out, err := x.run(ctx, x.bpftool(),
		"map", "delete", "pinned", filepath.Join(x.pinDir(), mapName),
		"key", "hex", hex.EncodeToString(key))
	if err != nil {
		return fmt.Errorf("bpftool unban %s: %w: %s", mapName, err, string(out))
	}
	return nil
}
