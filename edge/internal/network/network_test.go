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

func TestValidateAndRenderNAT(t *testing.T) {
	cfg := Config{
		Mode:          "prevent",
		DefaultAction: "drop",
		Zones: map[string]Zone{
			"wan": {Interfaces: []string{"eth0"}},
			"lan": {Interfaces: []string{"eth1"}},
		},
		Rules: []Rule{{From: "lan", To: "wan", Protocol: "any", Action: "accept"}},
		NAT: NAT{
			Masquerade: []Masquerade{{From: "lan", To: "wan", Source: "10.0.0.0/24"}},
			PortForwards: []PortForward{
				{Name: "web", From: "wan", To: "lan", Protocol: "tcp", Ports: []string{"443"}, DestIP: "10.0.1.10", DestPort: "8443"},
				{Name: "dns", From: "wan", To: "lan", Protocol: "udp", Ports: []string{"53"}, DestIP: "10.0.1.53"},
			},
		},
	}
	if err := Validate(&cfg); err != nil {
		t.Fatal(err)
	}
	out := cfg.RenderNftables()
	for _, want := range []string{
		"table inet nginxions_nat",
		`iifname { "eth0" } meta l4proto tcp tcp dport { 443 } counter dnat ip to 10.0.1.10:8443`,
		`iifname { "eth0" } meta l4proto udp udp dport { 53 } counter dnat ip to 10.0.1.53`,
		`iifname { "eth1" } oifname { "eth0" } ip saddr 10.0.0.0/24 counter masquerade`,
		"type nat hook prerouting priority dstnat",
		"type nat hook postrouting priority srcnat",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	cfg.Mode = "monitor"
	out = cfg.RenderNftables()
	if strings.Contains(out, "dnat") || strings.Contains(out, "masquerade") || strings.Contains(out, "nginxions_nat") {
		t.Fatalf("monitor must not apply NAT:\n%s", out)
	}
	if !strings.Contains(out, "not applied in mode monitor") {
		t.Fatalf("monitor NAT comment missing:\n%s", out)
	}
}

func TestRejectsBadNAT(t *testing.T) {
	zones := map[string]Zone{"wan": {Interfaces: []string{"eth0"}}, "lan": {Interfaces: []string{"eth1"}}}
	bad := []Config{
		{Mode: "prevent", Zones: zones, NAT: NAT{Masquerade: []Masquerade{{From: "lan", To: "wan", Source: "not-a-cidr"}}}},
		{Mode: "prevent", Zones: zones, NAT: NAT{PortForwards: []PortForward{{From: "wan", To: "lan", Protocol: "icmp", Ports: []string{"80"}, DestIP: "10.0.1.10"}}}},
		{Mode: "prevent", Zones: zones, NAT: NAT{PortForwards: []PortForward{{From: "wan", To: "lan", Protocol: "tcp", Ports: []string{"80"}, DestIP: "bad"}}}},
		{Mode: "prevent", Zones: zones, NAT: NAT{PortForwards: []PortForward{{From: "wan", To: "lan", Protocol: "tcp", Ports: []string{"80", "443"}, DestIP: "10.0.1.10", DestPort: "8443"}}}},
	}
	for i := range bad {
		if err := Validate(&bad[i]); err == nil {
			t.Errorf("case %d should fail", i)
		}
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
