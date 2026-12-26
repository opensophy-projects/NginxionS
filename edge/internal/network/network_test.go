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

func TestEgressGuardRender(t *testing.T) {
	cfg := Config{
		Mode: "prevent", DefaultAction: "drop",
		Zones: map[string]Zone{"lan": {Interfaces: []string{"eth0"}}, "wan": {Interfaces: []string{"eth1"}}},
		Rules: []Rule{{From: "lan", To: "wan", Protocol: "any", Action: "accept"}},
		Egress: &Egress{
			DefaultAction: "drop",
			Rules: []EgressRule{
				{Name: "web", From: "lan", To: "wan", Protocol: "tcp", Ports: []string{"80", "443"}, Destinations: []string{"203.0.113.0/24", "2001:db8::/32"}, Action: "accept"},
				{Name: "dns", From: "lan", To: "wan", Protocol: "udp", Ports: []string{"53"}, Destinations: []string{"198.51.100.53"}, Action: "accept"},
				{Name: "no-telnet", From: "lan", To: "wan", Protocol: "tcp", Ports: []string{"23"}, Action: "drop"},
			},
		},
	}
	if err := Validate(&cfg); err != nil {
		t.Fatal(err)
	}
	prevent := cfg.RenderEgressNftables("prevent")
	for _, want := range []string{
		"chain egress {",
		"        jump egress",
		`iifname { "eth0" } oifname { "eth1" } meta l4proto tcp tcp dport { 80, 443 } ip daddr { 203.0.113.0/24 } counter return`,
		`iifname { "eth0" } oifname { "eth1" } meta l4proto tcp tcp dport { 80, 443 } ip6 daddr { 2001:db8::/32 } counter return`,
		`iifname { "eth0" } oifname { "eth1" } meta l4proto udp udp dport { 53 } ip daddr { 198.51.100.53 } counter return`,
		`iifname { "eth0" } oifname { "eth1" } meta l4proto tcp tcp dport { 23 } counter drop`,
		`iifname { "eth0" } oifname { "eth1" } counter drop`,
	} {
		if !strings.Contains(prevent, want) {
			t.Errorf("prevent egress missing %q:\n%s", want, prevent)
		}
	}
	monitor := cfg.RenderEgressNftables("monitor")
	if !strings.Contains(monitor, "jump egress") ||
		strings.Contains(monitor, "tcp dport { 23 } counter drop") {
		t.Fatalf("monitor egress must count without drop:\n%s", monitor)
	}
	egressPart := monitor[strings.Index(monitor, "chain egress {"):]
	if strings.Contains(egressPart, "counter drop") {
		t.Fatalf("egress chain must not drop in monitor mode:\n%s", monitor)
	}
	if !strings.Contains(monitor, "not enforced in mode monitor") {
		t.Fatalf("monitor comment missing:\n%s", monitor)
	}
	if strings.Contains(cfg.RenderEgressNftables("off"), "jump egress") || strings.Contains(cfg.RenderNftables(), "jump egress") {
		t.Fatal("egress must be off without egress-guard mode")
	}
}

func TestRejectsBadEgress(t *testing.T) {
	zones := map[string]Zone{"lan": {Interfaces: []string{"eth0"}}, "wan": {Interfaces: []string{"eth1"}}}
	bad := []*Egress{
		{DefaultAction: "maybe", Rules: []EgressRule{{From: "lan", To: "wan", Protocol: "any", Action: "accept"}}},
		{Rules: []EgressRule{{From: "lan", To: "lan", Protocol: "any", Action: "accept"}}},
		{Rules: []EgressRule{{From: "lan", To: "wan", Protocol: "any", Ports: []string{"80"}, Action: "accept"}}},
		{Rules: []EgressRule{{From: "lan", To: "wan", Protocol: "tcp", Destinations: []string{"not-a-cidr"}, Action: "accept"}}},
		{Rules: []EgressRule{{From: "lan", To: "wan", Protocol: "tcp", Action: "allow"}}},
	}
	for i, e := range bad {
		c := Config{Mode: "prevent", DefaultAction: "drop", Zones: zones, Egress: e}
		if err := Validate(&c); err == nil {
			t.Errorf("egress case %d should fail", i)
		}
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
