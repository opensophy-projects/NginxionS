package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"nginxions/edge/internal/capture"
	"nginxions/edge/internal/config"
	"nginxions/edge/internal/detect"
	"nginxions/edge/internal/enforcer"
	"nginxions/edge/internal/ids"
	"nginxions/edge/internal/network"
	"nginxions/edge/internal/plan"
	"nginxions/edge/internal/server"
	"nginxions/edge/internal/state"
)

func main() {
	configPath := flag.String("config", "/data/nginxions/modules.json", "module configuration written by nginxions CLI/API")
	networkPath := flag.String("network-config", "/etc/nginxions/edge/network.json", "zones and forward policy configuration")
	stateDir := flag.String("state-dir", "/var/lib/nginxions/edge", "directory of the transactional state journal")
	socket := flag.String("socket", "/run/nginxions-edge/edge.sock", "Unix socket of the HTTP control API")
	confirmWindow := flag.Duration("confirm-window", 30*time.Second, "time to confirm an applied ruleset before rollback")
	printPlan := flag.Bool("print-plan", false, "print the nftables plan and exit")
	dryRun := flag.Bool("dry-run", false, "validate the ruleset with nft -c but do not apply it")
	xdpInterface := flag.String("xdp-interface", "", "attach the XDP L4 guard to this interface (empty: nftables only)")
	xdpObject := flag.String("xdp-object", "/usr/lib/nginxions-edge/xdp_l4.o", "compiled XDP object")
	xdpPin := flag.String("xdp-pin", "/sys/fs/bpf/nginxions-edge", "bpffs path for pinned XDP maps")
	captureIfaces := flag.String("capture-interfaces", "", "comma-separated interfaces captured via AF_PACKET for L4 detection (empty: only /l4/observe)")
	suricataBin := flag.String("suricata-bin", "suricata", "Suricata binary used when the ids-ips pack is enabled")
	idsWorkDir := flag.String("ids-work-dir", "/var/lib/nginxions/edge/ids", "directory for generated Suricata config and EVE JSON")
	idsRulesDir := flag.String("ids-rules-dir", "/etc/nginxions/edge/rules", "offline directory with Suricata .rules files (optionally per ruleSet subdirectory)")
	idsHomeNet := flag.String("ids-home-net", "", "comma-separated CIDRs for Suricata HOME_NET (default RFC1918)")
	flag.Parse()

	if *printPlan {
		cfg, err := config.Load(*configPath)
		if err != nil {
			log.Fatal(err)
		}
		netCfg, err := network.Load(*networkPath)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(plan.BuildWithNetwork(cfg, netCfg).Nftables)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	e := enforcer.Nftables{DryRun: *dryRun}
	if *xdpInterface != "" {
		xdp := &enforcer.XDP{Interface: *xdpInterface, Object: *xdpObject, PinDir: *xdpPin, DryRun: *dryRun}
		if err := xdp.Load(ctx); err != nil {
			log.Fatalf("load XDP guard on %s: %v", *xdpInterface, err)
		}
		e.XDP = xdp
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	manager := state.New(*stateDir, e, *confirmWindow)
	if err := manager.Reconcile(ctx); err != nil {
		log.Fatalf("reconcile kernel state with %s: %v", *stateDir, err)
	}
	srv := &server.Server{ConfigPath: *configPath, NetworkConfigPath: *networkPath, Manager: manager, Detector: detect.New(cfg.L4Flow())}
	srv.SetIDSConfig(cfg.IDS())

	if err := os.MkdirAll(filepath.Dir(*socket), 0o750); err != nil {
		log.Fatalf("create socket directory: %v", err)
	}
	_ = os.Remove(*socket)
	ln, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatalf("listen %s: %v", *socket, err)
	}
	if err := os.Chmod(*socket, 0o660); err != nil {
		log.Fatalf("chmod %s: %v", *socket, err)
	}
	defer ln.Close()

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("reconcile loop: %v", err)
		}
	}()

	if names := splitInterfaces(*captureIfaces); len(names) > 0 {
		cap := &capture.Capture{
			Interfaces: names,
			OnEvent: func(ev detect.Event) {
				detections, bans, err := srv.HandleL4(ctx, ev)
				if err != nil {
					log.Printf("l4 capture event: %v", err)
					return
				}
				for _, d := range detections {
					if d.Action != "block" {
						log.Printf("l4 detection: %s %s src=%s action=%s", d.Layer, d.Attack, d.Entity, d.Action)
					}
				}
				for _, b := range bans {
					log.Printf("l4 ban: %s until %s reason=%s", b.IP, b.ExpiresAt.Format(time.RFC3339), b.Reason)
				}
			},
		}
		go func() {
			if err := cap.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Fatalf("capture L4 traffic: %v", err)
			}
		}()
	}

	if idsCfg := cfg.IDS(); idsCfg.Mode != "off" && !*dryRun {
		startIDS(ctx, srv, *networkPath, *captureIfaces, idsCfg, ids.Options{
			WorkDir: *idsWorkDir,
			RuleDir: *idsRulesDir,
			RuleSet: idsCfg.RuleSet,
			HomeNet: *idsHomeNet,
		}, *suricataBin)
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("nginxions-edge listening on %s, config %s", *socket, *configPath)
	if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// startIDS prepares the generated Suricata config and starts the supervisor + EVE tailer. Setup errors are
// reported and skip the analyzer: the base zone/forward nftables policy stays in force (fail-open analyzer).
func startIDS(ctx context.Context, srv *server.Server, networkPath, captureIfaces string, idsCfg config.IDS, opts ids.Options, bin string) {
	netCfg, err := network.Load(networkPath)
	if err != nil {
		log.Printf("ids-ips: network config: %v", err)
		return
	}
	// Inline NFQUEUE is only active in prevent mode (learn/monitor never queue or alter traffic); in those modes
	// or with inline=false Suricata runs passively on the zone/capture interfaces.
	effectiveInline := idsCfg.Inline && idsCfg.Mode == "prevent"
	opts.Inline = effectiveInline
	if !effectiveInline {
		opts.Interfaces = netCfg.Interfaces()
		if len(opts.Interfaces) == 0 {
			opts.Interfaces = splitInterfaces(captureIfaces)
		}
	}
	if _, err := ids.WriteConfig(opts); err != nil {
		log.Printf("ids-ips: disabled at runtime: %v", err)
		return
	}
	args, err := opts.Args()
	if err != nil {
		log.Printf("ids-ips: disabled at runtime: %v", err)
		return
	}
	rt := &ids.Runtime{
		Bin:     bin,
		Args:    args,
		WorkDir: opts.WorkDir,
		Logf:    log.Printf,
		OnAlert: func(alert ids.Alert) {
			d, ban, err := srv.HandleIDS(ctx, alert)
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
	if effectiveInline {
		log.Printf("ids-ips: starting Suricata in inline NFQUEUE mode (queue %d, fail-open)", ids.QueueNum)
	} else {
		log.Printf("ids-ips: starting Suricata in passive mode on %s", strings.Join(opts.Interfaces, ","))
	}
	go func() {
		if err := rt.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("ids-ips runtime: %v", err)
		}
	}()
}

func splitInterfaces(raw string) []string {
	var out []string
	for _, name := range strings.Split(raw, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}
