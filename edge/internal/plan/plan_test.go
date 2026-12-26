package plan

import (
	"strings"
	"testing"

	"nginxions/edge/internal/config"
	"nginxions/edge/internal/network"
)

func mustCfg(t *testing.T, raw string) config.File {
	t.Helper()
	var f config.File
	if err := jsonUnmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(&f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPlanNoNetworkPacks(t *testing.T) {
	r := Build(config.File{Version: 1, Profile: "l7-only"})
	if r.Drops || !strings.Contains(r.Nftables, "No network guard packs are enabled") {
		t.Fatalf("unexpected plan: %+v", r)
	}
	if len(r.Revision) != 64 {
		t.Fatalf("revision must be sha256 hex: %q", r.Revision)
	}
	for _, name := range ManagedTables {
		for _, want := range []string{"add table inet " + name, "delete table inet " + name} {
			if !strings.Contains(r.Nftables, want) {
				t.Errorf("empty plan must replace managed tables, missing %q", want)
			}
		}
	}
	clear := Clear()
	if clear.Drops || clear.Revision == r.Revision || strings.Contains(clear.Nftables, "counter drop") {
		t.Fatalf("unexpected clear ruleset: %+v", clear)
	}
	for _, name := range ManagedTables {
		if !strings.Contains(clear.Nftables, "delete table inet "+name) {
			t.Errorf("clear ruleset must delete %s", name)
		}
	}
}

func TestPlanWithNetworkForwardPolicy(t *testing.T) {
	netCfg := network.Config{
		Mode: "prevent", DefaultAction: "drop",
		Zones: map[string]network.Zone{"wan": {Interfaces: []string{"eth0"}}, "lan": {Interfaces: []string{"eth1"}}},
		Rules: []network.Rule{{From: "wan", To: "lan", Protocol: "tcp", Ports: []string{"443"}, Action: "accept"}},
	}
	if err := network.Validate(&netCfg); err != nil {
		t.Fatal(err)
	}
	r := BuildWithNetwork(buildConfigL7(t), netCfg)
	for _, want := range []string{"table inet nginxions_fwd", `iifname { "eth0" } oifname { "eth1" } meta l4proto tcp tcp dport { 443 } counter accept`, "counter drop"} {
		if !strings.Contains(r.Nftables, want) {
			t.Errorf("missing %q:\n%s", want, r.Nftables)
		}
	}
	if !r.Drops || r.NetworkMode != "prevent" {
		t.Fatalf("unexpected flags: %+v", r)
	}
}

func TestPlanIDSInlineQueue(t *testing.T) {
	netCfg := network.Config{
		Mode: "prevent", DefaultAction: "drop",
		Zones: map[string]network.Zone{"wan": {Interfaces: []string{"eth0"}}, "lan": {Interfaces: []string{"eth1"}}},
		Rules: []network.Rule{{From: "lan", To: "wan", Protocol: "any", Action: "accept"}},
	}
	if err := network.Validate(&netCfg); err != nil {
		t.Fatal(err)
	}
	inline := mustCfg(t, `{"version":1,"profile":"edge","packs":{"ids-ips":{"mode":"prevent","settings":{"inline":true}}}}`)
	r := BuildWithNetwork(inline, netCfg)
	for _, want := range []string{
		"table inet nginxions_ids",
		`iifname { "eth0", "eth1" } oifname { "eth0", "eth1" } counter queue num 4 bypass`,
		`iifname { "eth0", "eth1" } counter queue num 4 bypass`,
		"type filter hook forward priority -10; policy accept",
	} {
		if !strings.Contains(r.Nftables, want) {
			t.Errorf("inline plan missing %q:\n%s", want, r.Nftables)
		}
	}
	if strings.Contains(r.Nftables, "drop") && !strings.Contains(r.Nftables, "ids-ips") {
		t.Fatalf("unexpected plan:\n%s", r.Nftables)
	}

	monitor := mustCfg(t, `{"version":1,"profile":"edge","packs":{"ids-ips":{"mode":"monitor","settings":{"inline":true}}}}`)
	if strings.Contains(BuildWithNetwork(monitor, netCfg).Nftables, "table inet nginxions_ids {") {
		t.Fatal("monitor mode must not install inline queue")
	}
	passive := mustCfg(t, `{"version":1,"profile":"edge","packs":{"ids-ips":{"mode":"prevent","settings":{"inline":false}}}}`)
	if strings.Contains(BuildWithNetwork(passive, netCfg).Nftables, "table inet nginxions_ids {") {
		t.Fatal("passive ids must not install inline queue")
	}
	// Without zones the queue covers all forwarded traffic and non-loopback input.
	noZones := BuildWithNetwork(inline, network.Config{Mode: "off"})
	for _, want := range []string{"counter queue num 4 bypass", `iifname != "lo" counter queue num 4 bypass`} {
		if !strings.Contains(noZones.Nftables, want) {
			t.Errorf("no-zone inline plan missing %q:\n%s", want, noZones.Nftables)
		}
	}
}

func TestPlanCapturesIDSEffectiveConfig(t *testing.T) {
	netCfg := network.Config{
		Mode: "prevent", DefaultAction: "drop",
		Zones: map[string]network.Zone{"wan": {Interfaces: []string{"eth0"}}, "lan": {Interfaces: []string{"eth1"}}},
		Rules: []network.Rule{{From: "lan", To: "wan", Protocol: "any", Action: "accept"}},
	}
	if err := network.Validate(&netCfg); err != nil {
		t.Fatal(err)
	}
	p1 := BuildWithNetwork(mustCfg(t, `{"version":1,"profile":"edge","packs":{"ids-ips":{"mode":"monitor","settings":{"ruleSet":"et-open"}}}}`), netCfg)
	if p1.IDS == nil || p1.IDS.Mode != "monitor" || p1.IDS.RuleSet != "et-open" || p1.IDS.Inline {
		t.Fatalf("unexpected IDS plan: %+v", p1.IDS)
	}
	if strings.Join(p1.IDS.Interfaces, ",") != "eth0,eth1" {
		t.Fatalf("passive interfaces must come from zones: %v", p1.IDS.Interfaces)
	}
	p2 := BuildWithNetwork(mustCfg(t, `{"version":1,"profile":"edge","packs":{"ids-ips":{"mode":"monitor","settings":{"ruleSet":"custom"}}}}`), netCfg)
	if p2.IDS.RuleSet != "custom" || p2.Revision == p1.Revision {
		t.Fatalf("ruleSet change must change revision/plan: %+v vs %q", p2.IDS, p1.Revision)
	}
	p3 := BuildWithNetwork(mustCfg(t, `{"version":1,"profile":"edge","packs":{"ids-ips":{"mode":"prevent","settings":{"inline":true}}}}`), netCfg)
	if p3.IDS == nil || !p3.IDS.Inline || p3.IDS.Mode != "prevent" {
		t.Fatalf("inline effective flag missing: %+v", p3.IDS)
	}
	p4 := BuildWithNetwork(mustCfg(t, `{"version":1,"profile":"edge","packs":{"ids-ips":{"mode":"monitor","settings":{"inline":true}}}}`), netCfg)
	if p4.IDS.Inline {
		t.Fatalf("monitor must never mark IDS inline effective: %+v", p4.IDS)
	}
}

func buildConfigL7(t *testing.T) config.File {
	t.Helper()
	return mustCfg(t, `{"version":1,"profile":"l7-only","packs":{}}`)
}

func TestPlanPreventAndLearn(t *testing.T) {
	prevent := Build(mustCfg(t, `{"version":1,"profile":"edge","packs":{
		"l3-guard":{"mode":"prevent","settings":{"rpFilter":"strict","icmpRatePerSec":50}},
		"l4-flow":{"mode":"prevent","settings":{"synFloodPps":30000,"maxNewConnectionsPerSec":500,"banDurationMinutes":30}}}}`))
	for _, want := range []string{"table inet nginxions_l3", "table inet nginxions_l4", "rp_filter=1", "limit rate over 50/second", "limit rate over 30000/second", "limit rate over 500/second", "timeout 30m", "counter drop", "chain forward {", "ip saddr @banned_v4 counter drop"} {
		if !strings.Contains(prevent.Nftables, want) {
			t.Errorf("prevent plan missing %q:\n%s", want, prevent.Nftables)
		}
	}
	if !prevent.Drops {
		t.Fatal("prevent plan must drop")
	}

	learn := Build(mustCfg(t, `{"version":1,"profile":"edge","packs":{
		"l3-guard":{"mode":"learn"},"l4-flow":{"mode":"monitor"}}}`))
	if learn.Drops {
		t.Fatal("learn/monitor must not drop")
	}
	if strings.Contains(learn.Nftables, "counter drop") {
		t.Fatalf("learn/monitor ruleset contains drop:\n%s", learn.Nftables)
	}
}
