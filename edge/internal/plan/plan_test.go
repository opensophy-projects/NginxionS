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
