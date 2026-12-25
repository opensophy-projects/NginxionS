package enforcer

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

type call struct {
	name string
	args []string
}

func TestXDPBanUnbanCommands(t *testing.T) {
	var calls []call
	pinDir := t.TempDir()
	x := &XDP{
		Interface: "eth0",
		Object:    "/usr/lib/nginxions-edge/xdp_l4.o",
		PinDir:    pinDir,
		Now:       func() uint64 { return 1_000_000_000 },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, call{name: name, args: append([]string(nil), args...)})
			return nil, nil
		},
	}
	ctx := context.Background()
	if err := x.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].name != "xdp-loader" || !strings.Contains(strings.Join(calls[0].args, " "), "eth0") {
		t.Fatalf("unexpected load: %+v", calls)
	}
	calls = nil
	if err := x.Ban(ctx, "192.0.2.1", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].name != "bpftool" {
		t.Fatalf("unexpected ban call: %+v", calls)
	}
	args := strings.Join(calls[0].args, " ")
	if !strings.Contains(args, "banned_v4") || !strings.Contains(args, "hex c0000201") {
		t.Fatalf("unexpected v4 key: %s", args)
	}
	var want [8]byte
	binary.LittleEndian.PutUint64(want[:], 11_000_000_000)
	if !strings.Contains(args, hex.EncodeToString(want[:])) {
		t.Fatalf("unexpected expiry: %s", args)
	}
	calls = nil
	if err := x.Ban(ctx, "2001:db8::1", time.Second); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls[0].args, " "), "banned_v6") {
		t.Fatalf("unexpected v6 ban: %+v", calls[0])
	}
	calls = nil
	if err := x.Unban(ctx, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls[0].args, " "), "map delete pinned") {
		t.Fatalf("unexpected unban: %+v", calls[0])
	}
	if err := x.Ban(ctx, "not-an-ip", time.Second); err == nil {
		t.Fatal("invalid IP must fail")
	}
}
