package plan

import (
	"strings"
	"testing"

	"nginxions/edge/internal/config"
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
}

func TestPlanPreventAndLearn(t *testing.T) {
	prevent := Build(mustCfg(t, `{"version":1,"profile":"edge","packs":{
		"l3-guard":{"mode":"prevent","settings":{"rpFilter":"strict","icmpRatePerSec":50}},
		"l4-flow":{"mode":"prevent","settings":{"synFloodPps":30000,"maxNewConnectionsPerSec":500,"banDurationMinutes":30}}}}`))
	for _, want := range []string{"table inet nginxions_l3", "table inet nginxions_l4", "rp_filter=1", "limit rate over 50/second", "limit rate over 30000/second", "limit rate over 500/second", "timeout 30m", "counter drop"} {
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
