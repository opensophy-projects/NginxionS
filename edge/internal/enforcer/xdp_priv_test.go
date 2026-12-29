//go:build linux

package enforcer

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func xdpCmd(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, string(out))
	}
	return string(out)
}

func pingFromNetns(netns, ip string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", netns, "ping", "-c", "1", "-W", "1", ip)
	return cmd.Run() == nil
}

// TestXDPL4Privileged loads the real XDP object with the production XDP.Enforcer, bans an IP and verifies that ICMP
// traffic from a veth peer in a separate netns is dropped by the kernel, then passes again after Unban.
func TestXDPL4Privileged(t *testing.T) {
	if os.Getenv("NGINXIONS_PRIVILEGED") != "1" {
		t.Skip("set NGINXIONS_PRIVILEGED=1 to run privileged XDP test")
	}
	object := os.Getenv("NGINXIONS_XDP_OBJECT")
	if object == "" {
		t.Fatal("NGINXIONS_XDP_OBJECT must point to compiled xdp_l4.o")
	}
	iface := "xdpv0"
	ns := "xdpcli"
	pinDir := "/sys/fs/bpf/nginxions-edge-test"

	xdpCmd(t, "ip", "netns", "add", ns)
	t.Cleanup(func() {
		_, _ = exec.Command("bpftool", "net", "detach", "xdp", "dev", iface).CombinedOutput()
		_, _ = exec.Command("ip", "netns", "del", ns).CombinedOutput()
		_, _ = exec.Command("ip", "link", "del", iface).CombinedOutput()
		_ = os.RemoveAll(pinDir)
	})
	xdpCmd(t, "ip", "link", "add", iface, "type", "veth", "peer", "name", "xdpv1")
	xdpCmd(t, "ip", "link", "set", "xdpv1", "netns", ns)
	xdpCmd(t, "ip", "addr", "add", "10.99.0.1/24", "dev", iface)
	xdpCmd(t, "ip", "link", "set", iface, "up")
	xdpCmd(t, "ip", "netns", "exec", ns, "sh", "-c",
		"ip link set lo up; ip addr add 10.99.0.2/24 dev xdpv1; ip link set xdpv1 up; ip route add default via 10.99.0.1")

	if !pingFromNetns(ns, "10.99.0.1") {
		t.Fatal("ping must pass before the ban")
	}
	x := &XDP{Interface: iface, Object: object, PinDir: pinDir}
	ctx := context.Background()
	if err := x.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if !pingFromNetns(ns, "10.99.0.1") {
		t.Fatal("ping must still pass after XDP attach (no bans yet)")
	}
	if err := x.Ban(ctx, "10.99.0.2", 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if pingFromNetns(ns, "10.99.0.1") {
		t.Fatal("ping from banned source must be dropped by XDP")
	}
	if err := x.Unban(ctx, "10.99.0.2"); err != nil {
		t.Fatal(err)
	}
	if !pingFromNetns(ns, "10.99.0.1") {
		t.Fatal("ping must pass after Unban")
	}
}
