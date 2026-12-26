package network

import (
	"strings"
	"testing"
)

func TestValidateAndRender(t *testing.T) {
	cfg := Config{
		Mode:          "prevent",
		DefaultAction: "drop",
		Zones: map[string]Zone{
			"wan": {Interfaces: []string{"eth0"}},
			"lan": {Interfaces: []string{"eth1"}},
			"dmz": {Interfaces: []string{"eth2"}},
		},
		Rules: []Rule{
			{Name: "web-in", From: "wan", To: "dmz", Protocol: "tcp", Ports: []string{"80", "443"}, Action: "accept"},
			{Name: "lan-out", From: "lan", To: "wan", Protocol: "any", Action: "accept"},
		},
	}
	if err := Validate(&cfg); err != nil {
		t.Fatal(err)
	}
	out := cfg.RenderNftables()
	for _, want := range []string{
		"table inet nginxions_fwd",
		`iifname { "eth0" } oifname { "eth2" } meta l4proto tcp tcp dport { 80, 443 } counter accept`,
		`iifname { "eth1" } oifname { "eth0" } counter accept`,
		"counter drop",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	cfg.Mode = "monitor"
	out = cfg.RenderNftables()
	if strings.Contains(out, "counter drop") || strings.Contains(out, " counter accept") {
		t.Fatalf("monitor must not drop/accept rules with verdict:\n%s", out)
	}
	if !strings.Contains(out, "not enforced in mode monitor") {
		t.Fatalf("monitor comment missing:\n%s", out)
	}
	cfg.Mode = "off"
	if cfg.RenderNftables() != "" {
		t.Fatal("off must render nothing")
	}
}

func TestRejectsBadConfig(t *testing.T) {
	bad := []Config{
		{Mode: "prevent", Zones: map[string]Zone{"wan": {Interfaces: []string{"bad iface"}}}},
		{Mode: "prevent", Zones: map[string]Zone{"a": {Interfaces: []string{"eth0"}}, "b": {Interfaces: []string{"eth0"}}}},
		{Mode: "prevent", DefaultAction: "drop", Zones: map[string]Zone{"wan": {Interfaces: []string{"eth0"}}, "lan": {Interfaces: []string{"eth1"}}},
			Rules: []Rule{{From: "wan", To: "wan", Protocol: "any", Action: "accept"}}},
		{Mode: "prevent", Zones: map[string]Zone{"wan": {Interfaces: []string{"eth0"}}, "lan": {Interfaces: []string{"eth1"}}},
			Rules: []Rule{{From: "wan", To: "lan", Protocol: "icmp", Ports: []string{"80"}, Action: "accept"}}},
		{Mode: "prevent", Zones: map[string]Zone{"wan": {Interfaces: []string{"eth0"}}, "lan": {Interfaces: []string{"eth1"}}},
			Rules: []Rule{{From: "wan", To: "lan", Protocol: "tcp", Ports: []string{"99999"}, Action: "drop"}}},
	}
	for i := range bad {
		if err := Validate(&bad[i]); err == nil {
			t.Errorf("case %d should fail", i)
		}
	}
}
