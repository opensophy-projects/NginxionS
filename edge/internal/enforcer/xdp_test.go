package enforcer

import (
	"context"
	"encoding/binary"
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
	if len(calls) != 3 {
		t.Fatalf("unexpected load calls: %+v", calls)
	}
	loadArgs := strings.Join(calls[1].args, " ")
	if calls[1].name != "bpftool" || !strings.Contains(loadArgs, "prog loadall /usr/lib/nginxions-edge/xdp_l4.o") ||
		!strings.Contains(loadArgs, "type xdp pinmaps "+pinDir) {
		t.Fatalf("unexpected loadall call: %+v", calls[1])
	}
	attachArgs := strings.Join(calls[2].args, " ")
	if !strings.Contains(attachArgs, "net attach xdp pinned "+pinDir+"/xdp_l4_guard dev eth0") {
		t.Fatalf("unexpected attach call: %+v", calls[2])
	}
	calls = nil
	if err := x.Ban(ctx, "192.0.2.1", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].name != "bpftool" {
		t.Fatalf("unexpected ban call: %+v", calls)
	}
	args := strings.Join(calls[0].args, " ")
	if !strings.Contains(args, "banned_v4") || !strings.Contains(args, "key hex c0 00 02 01") {
		t.Fatalf("unexpected v4 key: %s", args)
	}
	var want [8]byte
	binary.LittleEndian.PutUint64(want[:], 11_000_000_000)
	if !strings.Contains(args, "value hex "+strings.Join(hexArgs(want[:]), " ")) {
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

func TestXDPLoadFallsBackToGeneric(t *testing.T) {
	var attachModes []string
	pinDir := t.TempDir()
	x := &XDP{
		Interface: "eth0",
		Object:    "/xdp_l4.o",
		PinDir:    pinDir,
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "net attach ") {
				attachModes = append(attachModes, args[2])
				if args[2] == "xdp" {
					return []byte("native XDP not supported"), errFakeXDP
				}
			}
			return nil, nil
		},
	}
	if err := x.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(attachModes) != 2 || attachModes[0] != "xdp" || attachModes[1] != "xdpgeneric" {
		t.Fatalf("expected native then generic attach, got %v", attachModes)
	}
}

const errFakeXDP = xdpError("attach failed")

type xdpError string

func (e xdpError) Error() string { return string(e) }
