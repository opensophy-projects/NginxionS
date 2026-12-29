//go:build suricata

// Optional Suricata IDS/IPS integration. Build with `-tags suricata`; core builds have no Suricata dependency.
package main

import (
	"context"
	"flag"
	"log"
	"time"

	"nginxions/edge/integrations/suricata"
	"nginxions/edge/internal/alerts"
	"nginxions/edge/internal/config"
	"nginxions/edge/internal/network"
	"nginxions/edge/internal/plan"
	"nginxions/edge/internal/server"
	"nginxions/edge/internal/state"
)

var (
	suricataBin *string
	idsWorkDir  *string
	idsRulesDir *string
	idsHomeNet  *string
)

func init() {
	integrationFlags = func() {
		suricataBin = flag.String("suricata-bin", "suricata", "Suricata binary used by the optional suricata integration")
		idsWorkDir = flag.String("ids-work-dir", "/var/lib/nginxions/edge/ids", "directory for generated Suricata config and EVE JSON")
		idsRulesDir = flag.String("ids-rules-dir", "/etc/nginxions/edge/rules", "offline directory with Suricata .rules files (optionally per ruleSet subdirectory)")
		idsHomeNet = flag.String("ids-home-net", "", "comma-separated CIDRs for Suricata HOME_NET (default RFC1918)")
	}
	integrationInit = func(ctx context.Context, srv *server.Server, cfg config.File, manager *state.Manager, networkPath, captureIfaces string, dryRun bool) {
		ctl := &suricata.Controller{
			Root:          ctx,
			Bin:           *suricataBin,
			WorkDir:       *idsWorkDir,
			RulesDir:      *idsRulesDir,
			HomeNet:       *idsHomeNet,
			CaptureIfaces: splitInterfaces(captureIfaces),
			Logf:          log.Printf,
			OnAlert: func(alert alerts.Alert) {
				d, ban, err := srv.HandleAlert(ctx, alert)
				if err != nil {
					log.Printf("ids alert: %v", err)
					return
				}
				if d.Action == "" {
					return
				}
				if d.Action != "block" {
					log.Printf("ids detection: %s src=%s sig=%q action=%s", d.Attack, d.Entity, alert.Signature, d.Action)
				}
				if ban != nil {
					log.Printf("ids ban: %s until %s reason=%s", ban.IP, ban.ExpiresAt.Format(time.RFC3339), ban.Reason)
				}
			},
		}
		applyPlan := func(rs *plan.Ruleset) {
			if dryRun {
				return
			}
			var spec config.IDS
			var ifaces []string
			if rs != nil && rs.IDS != nil {
				spec = config.IDS{Mode: rs.IDS.Mode, Inline: rs.IDS.Inline, RuleSet: rs.IDS.RuleSet}
				ifaces = rs.IDS.Interfaces
			}
			if err := ctl.Apply(ctx, spec, ifaces); err != nil {
				log.Printf("ids-ips: %v", err)
			}
		}
		srv.OnRuleset = func(_ context.Context, rs *plan.Ruleset) { applyPlan(rs) }
		if dryRun {
			return
		}
		if st, err := manager.Status(); err != nil {
			log.Printf("ids-ips: cannot read state: %v", err)
		} else if st.Current != nil {
			applyPlan(st.Current)
		} else if netCfg, err := network.Load(networkPath); err != nil {
			log.Printf("ids-ips: network config: %v", err)
		} else {
			p := plan.BuildWithNetwork(cfg, netCfg)
			applyPlan(&p)
		}
	}
}
