package enforcer

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// XDP is the kernel early-drop enforcer: bpftool loads xdp_l4.o with pinned maps into PinDir and attaches the
// program to any interface (native, falling back to generic/SKB); bpftool then updates the pinned banned_v4 /
// banned_v6 maps. It is independent of nginx and protects every port of the host/interface.
type XDP struct {
	Interface string
	Object    string
	PinDir    string
	ProgName  string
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

func (x *XDP) progName() string {
	if x.ProgName != "" {
		return x.ProgName
	}
	return "xdp_l4_guard"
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

// Load attaches the XDP program to the configured interface, pinning the program and its maps under PinDir.
// A previous instance is detached and its pinned files replaced, so restarts are idempotent. Native mode is tried
// first and generic/SKB mode is used when the driver does not support XDP.
func (x *XDP) Load(ctx context.Context) error {
	if x.Interface == "" || x.Object == "" {
		return fmt.Errorf("xdp interface and object are required")
	}
	if x.DryRun {
		return nil
	}
	dir := filepath.Clean(x.pinDir())
	if dir == "/" || dir == "." {
		return fmt.Errorf("refusing to use %q as XDP pin dir", dir)
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return fmt.Errorf("create xdp pin parent dir: %w", err)
	}
	_, _ = x.run(ctx, x.bpftool(), "net", "detach", "xdp", "dev", x.Interface)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("clear xdp pin dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create xdp pin dir: %w", err)
	}
	out, err := x.run(ctx, x.bpftool(), "prog", "loadall", x.Object, dir, "type", "xdp", "pinmaps", dir)
	if err != nil {
		return fmt.Errorf("bpftool prog loadall: %w: %s", err, string(out))
	}
	prog := filepath.Join(dir, x.progName())
	out, err = x.run(ctx, x.bpftool(), "net", "attach", "xdp", "pinned", prog, "dev", x.Interface)
	if err == nil {
		return nil
	}
	outGeneric, genericErr := x.run(ctx, x.bpftool(), "net", "attach", "xdpgeneric", "pinned", prog, "dev", x.Interface)
	if genericErr != nil {
		return fmt.Errorf("bpftool net attach xdp: %v: %s; xdpgeneric: %v: %s", err, string(out), genericErr, string(outGeneric))
	}
	return nil
}

func (x *XDP) mapName(ip net.IP) (string, []byte) {
	if v4 := ip.To4(); v4 != nil {
		return "banned_v4", v4
	}
	return "banned_v6", ip.To16()
}

// hexArgs renders bytes as separate arguments because `bpftool map update ... key hex` expects one token per byte.
func hexArgs(b []byte) []string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02x", v)
	}
	return parts
}

func expiryArgs(ns uint64) []string {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, ns)
	return hexArgs(b)
}

func (x *XDP) Ban(ctx context.Context, ip string, ttl time.Duration) error {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(ip)); err == nil {
			// CIDR ranges are enforced by nftables only; the XDP map holds single source addresses.
			return nil
		}
		return fmt.Errorf("invalid IP address: %q", ip)
	}
	mapName, key := x.mapName(parsed)
	expires := x.monotonicNS() + uint64(ttl.Nanoseconds())
	if x.DryRun {
		return nil
	}
	args := []string{"map", "update", "pinned", filepath.Join(x.pinDir(), mapName), "key", "hex"}
	args = append(args, hexArgs(key)...)
	args = append(args, "value", "hex")
	args = append(args, expiryArgs(expires)...)
	out, err := x.run(ctx, x.bpftool(), args...)
	if err != nil {
		return fmt.Errorf("bpftool ban %s: %w: %s", mapName, err, string(out))
	}
	return nil
}

func (x *XDP) Unban(ctx context.Context, ip string) error {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(ip)); err == nil {
			return nil
		}
		return fmt.Errorf("invalid IP address: %q", ip)
	}
	if x.DryRun {
		return nil
	}
	mapName, key := x.mapName(parsed)
	args := []string{"map", "delete", "pinned", filepath.Join(x.pinDir(), mapName), "key", "hex"}
	args = append(args, hexArgs(key)...)
	out, err := x.run(ctx, x.bpftool(), args...)
	if err != nil {
		return fmt.Errorf("bpftool unban %s: %w: %s", mapName, err, string(out))
	}
	return nil
}
