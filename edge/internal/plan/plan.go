package plan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"nginxions/edge/internal/config"
	"nginxions/edge/internal/network"
)

// IDSQueue is the NFQUEUE number used by the optional inline IDS/IPS integration (plan table nginxions_ids).
const IDSQueue = 4

// IDSPlan is the effective Suricata runtime configuration captured in an immutable ruleset, so confirm/rollback
// can reconfigure (or stop) the analyzer without reading modules.json again.
type IDSPlan struct {
	Mode       string   `json:"mode"`
	Inline     bool     `json:"inline,omitempty"`
	RuleSet    string   `json:"ruleSet,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
}

// Ruleset is an immutable plan built from modules.json. Revision is the SHA-256 of the nftables content plus the
// effective modes, so equal plans have equal revisions and the journal/audit can identify exactly what was applied.
type Ruleset struct {
	Revision    string    `json:"revision"`
	Profile     string    `json:"profile"`
	GeneratedAt time.Time `json:"generatedAt"`
	Nftables    string    `json:"nftables"`
	Drops       bool      `json:"drops"`
	L3Mode      string    `json:"l3Mode"`
	L4Mode      string    `json:"l4Mode"`
	NetworkMode string    `json:"networkMode,omitempty"`
	IDS         *IDSPlan  `json:"ids,omitempty"`
}

func dropSuffix(mode string) string {
	if mode == "prevent" {
		return " counter drop"
	}
	return " counter"
}

func buildL3(cfg config.File, l3 config.L3Guard, lines *[]string) {
	*lines = append(*lines,
		"# l3-guard: source/fragment/ICMP policy",
		fmt.Sprintf("# sysctl net.ipv4.conf.all.rp_filter=%d  # %s", map[string]int{"off": 0, "loose": 2, "strict": 1}[l3.RPFilter], l3.RPFilter),
		"table inet nginxions_l3 {",
		"    chain prerouting {",
		"        type filter hook prerouting priority -150; policy accept;",
		fmt.Sprintf("        # l3-guard: mode %s%s", l3.Mode, map[bool]string{true: "", false: " (no drop)"}[l3.Mode == "prevent"]),
		"        ct state invalid"+dropSuffix(l3.Mode),
	)
	if l3.FragmentGuard {
		*lines = append(*lines,
			"        ip frag-off & 0x1fff != 0"+dropSuffix(l3.Mode),
			"        ip6 nexthdr 44"+dropSuffix(l3.Mode),
		)
	}
	*lines = append(*lines,
		fmt.Sprintf("        meter icmp_v4 { ip saddr limit rate over %d/second } meta l4proto icmp%s", l3.ICMPRatePerSec, dropSuffix(l3.Mode)),
	)
	if l3.IPv6Guard {
		*lines = append(*lines,
			"        icmpv6 type { nd-router-advert, nd-router-solicit }"+dropSuffix(l3.Mode),
		)
	}
	*lines = append(*lines, "    }", "}")
}

func buildL4(l4 config.L4Flow, lines *[]string) {
	drop := dropSuffix(l4.Mode)
	*lines = append(*lines,
		"# l4-flow: syn flood, new-connection rate, bans and conntrack",
		fmt.Sprintf("# conntrack max: %d; port scan threshold: %d ports", l4.ConntrackMax, l4.PortScanThreshold),
		"table inet nginxions_l4 {",
		"    set banned_v4 {",
		"        type ipv4_addr;",
		"        flags interval, timeout;",
		fmt.Sprintf("        timeout %dm;", l4.BanDurationMinutes),
		"    }",
		"    set banned_v6 {",
		"        type ipv6_addr;",
		"        flags interval, timeout;",
		fmt.Sprintf("        timeout %dm;", l4.BanDurationMinutes),
		"    }",
		"    chain input {",
		"        type filter hook input priority -50; policy accept;",
		fmt.Sprintf("        # l4-flow: mode %s%s", l4.Mode, map[bool]string{true: "", false: " (no drop)"}[l4.Mode == "prevent"]),
		"        ip saddr @banned_v4"+drop,
		"        ip6 saddr @banned_v6"+drop,
		"        ct state invalid"+drop,
	)
	if l4.Synproxy {
		*lines = append(*lines, "        # synproxy/syn cookies enabled")
	}
	*lines = append(*lines,
		fmt.Sprintf("        tcp flags syn ct state new meter syn_flood { ip saddr limit rate over %d/second }%s", l4.SynFloodPps, drop),
		fmt.Sprintf("        ct state new meter new_conn { ip saddr limit rate over %d/second }%s", l4.MaxNewConnectionsPerSec, drop),
		fmt.Sprintf("        # port scan detector bans after %d distinct destination ports", l4.PortScanThreshold),
		"    }",
		"    chain forward {",
		"        type filter hook forward priority -50; policy accept;",
		fmt.Sprintf("        # l4-flow forward bans: mode %s%s", l4.Mode, map[bool]string{true: "", false: " (no drop)"}[l4.Mode == "prevent"]),
		"        ip saddr @banned_v4"+drop,
		"        ip6 saddr @banned_v6"+drop,
		"    }",
		"}",
	)
}

// ManagedTables are the nftables tables owned exclusively by nginxions-edge. Every plan starts by recreating
// (add + delete) them so Apply is idempotent and a plan with fewer packs (or an empty rollback) removes stale
// rules atomically instead of duplicating/appending them.
var ManagedTables = []string{"nginxions_l3", "nginxions_l4", "nginxions_fwd", "nginxions_nat", "nginxions_ids"}

func nftQuoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	return strings.Join(quoted, ", ")
}

// buildIDSInline renders the fail-open NFQUEUE hooks used by Suricata inline IPS (prevent + inline=true). Only
// zone interfaces are queued when zones are configured, so management/host traffic outside zones is not delayed.
func buildIDSInline(netcfg network.Config, lines *[]string) {
	*lines = append(*lines,
		fmt.Sprintf("# ids-ips: inline NFQUEUE fail-open (queue %d)", IDSQueue),
		"table inet nginxions_ids {",
	)
	if list := netcfg.Interfaces(); len(list) > 0 {
		q := nftQuoteList(list)
		*lines = append(*lines,
			"    chain forward {",
			"        type filter hook forward priority -10; policy accept;",
			fmt.Sprintf("        iifname { %s } oifname { %s } counter queue num %d bypass", q, q, IDSQueue),
			"    }",
			"    chain input {",
			"        type filter hook input priority -10; policy accept;",
			fmt.Sprintf("        iifname { %s } counter queue num %d bypass", q, IDSQueue),
			"    }",
		)
	} else {
		*lines = append(*lines,
			"    chain forward {",
			"        type filter hook forward priority -10; policy accept;",
			fmt.Sprintf("        counter queue num %d bypass", IDSQueue),
			"    }",
			"    chain input {",
			"        type filter hook input priority -10; policy accept;",
			fmt.Sprintf("        iifname != \"lo\" counter queue num %d bypass", IDSQueue),
			"    }",
		)
	}
	*lines = append(*lines, "}")
}

func resetTables(lines []string) []string {
	lines = append(lines, "# replace nginxions-edge managed tables atomically")
	for _, t := range ManagedTables {
		lines = append(lines, "add table inet "+t, "delete table inet "+t)
	}
	return lines
}

func makeRuleset(profile, l3Mode, l4Mode, netMode string, drops bool, lines []string) Ruleset {
	nft := strings.Join(lines, "\n") + "\n"
	sum := sha256.Sum256([]byte(profile + "\n" + l3Mode + "\n" + l4Mode + "\n" + netMode + "\n" + nft))
	return Ruleset{
		Revision:    hex.EncodeToString(sum[:]),
		Profile:     profile,
		GeneratedAt: time.Now().UTC(),
		Nftables:    nft,
		Drops:       drops,
		L3Mode:      l3Mode,
		L4Mode:      l4Mode,
		NetworkMode: netMode,
	}
}

// Clear returns the ruleset used for rollback when no previous revision exists: it removes every managed table.
func Clear() Ruleset {
	lines := resetTables([]string{"# Generated by nginxions-edge from modules.json", "# No active ruleset."})
	return makeRuleset("", "off", "off", "off", false, lines)
}

// Build renders the nftables plan for the L3/L4 packs enabled in cfg (no forward/zone policy).
func Build(cfg config.File) Ruleset {
	return BuildWithNetwork(cfg, network.Config{Mode: "off"})
}

// BuildWithNetwork renders L3/L4 packs plus the optional forward/zone policy.
func BuildWithNetwork(cfg config.File, netcfg network.Config) Ruleset {
	l3 := cfg.L3Guard()
	l4 := cfg.L4Flow()
	idsCfg := cfg.IDS()
	lines := resetTables([]string{
		"# Generated by nginxions-edge from modules.json",
		fmt.Sprintf("# ids-ips: mode=%s inline=%t ruleSet=%q", idsCfg.Mode, idsCfg.Inline, idsCfg.RuleSet),
	})
	baseLen := len(lines)
	drops := false
	if l3.Mode != "off" {
		buildL3(cfg, l3, &lines)
		drops = drops || l3.Mode == "prevent"
	}
	if l4.Mode != "off" {
		buildL4(l4, &lines)
		drops = drops || l4.Mode == "prevent"
	}
	if len(lines) == baseLen {
		lines = append(lines, "# No network guard packs are enabled.")
	}
	eg := cfg.EgressGuard()
	renderNet := netcfg
	if eg.Mode != "off" && netcfg.Egress != nil && !eg.DefaultDeny {
		copyEgress := *netcfg.Egress
		copyEgress.DefaultAction = "accept"
		renderNet.Egress = &copyEgress
	}
	netRules := renderNet.RenderEgressNftables(eg.Mode)
	if netRules != "" {
		lines = append(lines, "", netRules)
		drops = drops || (netcfg.Mode == "prevent" && strings.Contains(netRules, " drop")) || (eg.Mode == "prevent" && strings.Contains(netRules, " drop"))
	}
	if idsCfg.Mode == "prevent" && idsCfg.Inline {
		lines = append(lines, "")
		buildIDSInline(netcfg, &lines)
	}
	rs := makeRuleset(cfg.Profile, l3.Mode, l4.Mode, netcfg.Mode, drops, lines)
	rs.IDS = &IDSPlan{
		Mode:       idsCfg.Mode,
		Inline:     idsCfg.Mode == "prevent" && idsCfg.Inline,
		RuleSet:    idsCfg.RuleSet,
		Interfaces: netcfg.Interfaces(),
	}
	return rs
}
