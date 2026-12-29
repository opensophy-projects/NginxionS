// Package detect implements the L4 flow detector fed by the edge data plane (XDP/TC/nftables events).
//
// The detector knows only flow metadata: source IP, destination port, TCP SYN/new-connection flags and bytes. It
// maintains short sliding windows, works in learn/monitor/prevent modes from modules.json and never bans on its own:
// the server/state layer turns a prevent Detection into a ban in the enforcer.
package detect

import (
	"fmt"
	"net"
	"sync"
	"time"

	"nginxions/edge/internal/config"
)

type Event struct {
	Time          time.Time `json:"time"`
	SrcIP         string    `json:"srcIp"`
	DstPort       int       `json:"dstPort"`
	Protocol      string    `json:"protocol"`
	SYN           bool      `json:"syn"`
	NewConnection bool      `json:"newConnection"`
	Bytes         int64     `json:"bytes,omitempty"`
}

type Detection struct {
	Time       time.Time      `json:"time"`
	Layer      string         `json:"layer"`
	Entity     string         `json:"entity"`
	Attack     string         `json:"attack"`
	Severity   string         `json:"severity"`
	Confidence float64        `json:"confidence"`
	Evidence   map[string]any `json:"evidence"`
	Action     string         `json:"action"`
	TTLSeconds int            `json:"ttlSeconds,omitempty"`
}

type sourceState struct {
	syn      []time.Time
	newConns []time.Time
	ports    map[int]time.Time
	lastSeen time.Time
	bytes    int64
}

const (
	defaultMaxSources = 65536
	sourceIdle        = 5 * time.Minute
)

type Observer struct {
	mu         sync.Mutex
	cfg        config.L4Flow
	sources    map[string]*sourceState
	lastPrune  time.Time
	maxSources int
	Now        func() time.Time
}

func New(cfg config.L4Flow) *Observer {
	return &Observer{
		cfg:        cfg,
		sources:    map[string]*sourceState{},
		maxSources: defaultMaxSources,
		Now:        func() time.Time { return time.Now().UTC() },
	}
}

func (o *Observer) pruneSources(now time.Time) {
	for ip, st := range o.sources {
		if now.Sub(st.lastSeen) > sourceIdle {
			delete(o.sources, ip)
		}
	}
}

func (o *Observer) SetConfig(cfg config.L4Flow) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cfg = cfg
}

func (o *Observer) Config() config.L4Flow {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.cfg
}

func prune(times []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(times) && times[i].Before(cutoff) {
		i++
	}
	if i == 0 {
		return times
	}
	return append([]time.Time(nil), times[i:]...)
}

func (o *Observer) Observe(ev Event) []Detection {
	if ev.Time.IsZero() {
		ev.Time = o.Now()
	}
	if net.ParseIP(ev.SrcIP) == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cfg.Mode == "off" || o.cfg.Mode == "" {
		return nil
	}
	if o.lastPrune.IsZero() {
		o.lastPrune = ev.Time
	} else if ev.Time.Sub(o.lastPrune) >= time.Minute {
		o.pruneSources(ev.Time)
		o.lastPrune = ev.Time
	}
	st := o.sources[ev.SrcIP]
	if st == nil {
		// Bound memory against spoofed-source floods: prune idle sources and cap the table size.
		if o.maxSources > 0 && len(o.sources) >= o.maxSources {
			o.pruneSources(ev.Time)
			if len(o.sources) >= o.maxSources {
				return nil
			}
		}
		st = &sourceState{ports: map[int]time.Time{}}
		o.sources[ev.SrcIP] = st
	}
	st.lastSeen = ev.Time
	if ev.Bytes > 0 {
		st.bytes += ev.Bytes
	}
	// Sliding windows only need enough samples to exceed the configured threshold; capping keeps per-source
	// state bounded during floods.
	if ev.SYN && (o.cfg.SynFloodPps <= 0 || len(st.syn) <= o.cfg.SynFloodPps) {
		st.syn = append(st.syn, ev.Time)
	}
	if ev.NewConnection && (o.cfg.MaxNewConnectionsPerSec <= 0 || len(st.newConns) <= o.cfg.MaxNewConnectionsPerSec) {
		st.newConns = append(st.newConns, ev.Time)
	}
	if ev.DstPort > 0 && o.cfg.PortScanThreshold > 0 {
		if _, ok := st.ports[ev.DstPort]; ok || len(st.ports) < o.cfg.PortScanThreshold+1 {
			st.ports[ev.DstPort] = ev.Time
		}
	}
	oneSecond := ev.Time.Add(-time.Second)
	st.syn = prune(st.syn, oneSecond)
	st.newConns = prune(st.newConns, oneSecond)
	scanWindow := ev.Time.Add(-60 * time.Second)
	for port, at := range st.ports {
		if at.Before(scanWindow) {
			delete(st.ports, port)
		}
	}

	action := "alert"
	if o.cfg.Mode == "learn" {
		action = "learn"
	} else if o.cfg.Mode == "prevent" {
		action = "block"
	}
	ttl := o.cfg.BanDurationMinutes * 60
	var out []Detection
	if o.cfg.SynFloodPps > 0 && len(st.syn) > o.cfg.SynFloodPps {
		out = append(out, Detection{
			Time: ev.Time, Layer: "L4", Entity: ev.SrcIP, Attack: "syn_flood", Severity: "high",
			Confidence: 0.99, Action: action, TTLSeconds: ttl,
			Evidence: map[string]any{"syn_per_second": len(st.syn), "threshold": o.cfg.SynFloodPps},
		})
	}
	if o.cfg.MaxNewConnectionsPerSec > 0 && len(st.newConns) > o.cfg.MaxNewConnectionsPerSec {
		out = append(out, Detection{
			Time: ev.Time, Layer: "L4", Entity: ev.SrcIP, Attack: "connection_flood", Severity: "high",
			Confidence: 0.95, Action: action, TTLSeconds: ttl,
			Evidence: map[string]any{"new_connections_per_second": len(st.newConns), "threshold": o.cfg.MaxNewConnectionsPerSec},
		})
	}
	if o.cfg.PortScanThreshold > 0 && len(st.ports) >= o.cfg.PortScanThreshold {
		out = append(out, Detection{
			Time: ev.Time, Layer: "L4", Entity: ev.SrcIP, Attack: "port_scan", Severity: "medium",
			Confidence: 0.9, Action: action, TTLSeconds: ttl,
			Evidence: map[string]any{"distinct_ports": len(st.ports), "threshold": o.cfg.PortScanThreshold},
		})
	}
	return out
}

func (o *Observer) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return fmt.Sprintf("l4 detector: mode=%s sources=%d", o.cfg.Mode, len(o.sources))
}
