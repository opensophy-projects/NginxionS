package enforcer

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestBanFileIPAndCIDR(t *testing.T) {
	ttl := 30 * time.Second
	cases := []struct {
		in, want string
	}{
		{"203.0.113.7", "add element inet nginxions_l4 banned_v4 { 203.0.113.7 timeout 30s }"},
		{"203.0.113.5/24", "add element inet nginxions_l4 banned_v4 { 203.0.113.0/24 timeout 30s }"},
		{"2001:db8::1", "add element inet nginxions_l4 banned_v6 { 2001:db8::1 timeout 30s }"},
		{"2001:db8::1/32", "add element inet nginxions_l4 banned_v6 { 2001:db8::/32 timeout 30s }"},
	}
	for _, c := range cases {
		got, err := Nftables{}.banFile(c.in, &ttl)
		if err != nil || strings.TrimSpace(got) != c.want {
			t.Errorf("%s: got %q err %v, want %q", c.in, got, err, c.want)
		}
		del, err := Nftables{}.banFile(c.in, nil)
		if err != nil || !strings.HasPrefix(del, "delete element inet nginxions_l4 ") || !strings.Contains(del, strings.Fields(c.want)[6]) {
			t.Errorf("%s: delete got %q err %v", c.in, del, err)
		}
	}
	for _, invalid := range []string{"", "not-an-ip", "203.0.113.0/33", "2001:db8::/129"} {
		if _, err := (Nftables{}).banFile(invalid, &ttl); err == nil {
			t.Errorf("%q must be rejected", invalid)
		}
	}
}

func TestXDPBanCIDRIsNoop(t *testing.T) {
	calls := 0
	x := &XDP{
		PinDir: t.TempDir(),
		Run: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			calls++
			return nil, nil
		},
	}
	if err := x.Ban(context.Background(), "203.0.113.0/24", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := x.Unban(context.Background(), "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("CIDR ranges must not touch the XDP map, got %d calls", calls)
	}
	if err := x.Ban(context.Background(), "nonsense", time.Minute); err == nil {
		t.Fatal("invalid target must fail")
	}
}
