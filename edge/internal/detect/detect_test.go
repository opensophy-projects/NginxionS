package detect

import (
	"testing"
	"time"

	"nginxions/edge/internal/config"
)

func TestModesAndThresholds(t *testing.T) {
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	cfg := config.L4Flow{Mode: "learn", SynFloodPps: 3, MaxNewConnectionsPerSec: 100, PortScanThreshold: 3, BanDurationMinutes: 5}
	o := New(cfg)
	for i := 0; i < 4; i++ {
		ds := o.Observe(Event{Time: now.Add(time.Duration(i) * 10 * time.Millisecond), SrcIP: "192.0.2.5", DstPort: 80, SYN: true, NewConnection: true})
		if i < 3 && len(ds) != 0 {
			t.Fatalf("unexpected detection before threshold: %+v", ds)
		}
		if i == 3 {
			if len(ds) == 0 || ds[0].Attack != "syn_flood" || ds[0].Action != "learn" {
				t.Fatalf("expected learn syn_flood detection, got %+v", ds)
			}
		}
	}

	cfg.Mode = "prevent"
	o.SetConfig(cfg)
	ds := o.Observe(Event{Time: now.Add(time.Second), SrcIP: "192.0.2.6", DstPort: 443, SYN: true, NewConnection: true})
	if len(ds) != 0 {
		t.Fatalf("one packet must not trigger: %+v", ds)
	}
	for i := 0; i < 4; i++ {
		ds = o.Observe(Event{Time: now.Add(2*time.Second + time.Duration(i)*10*time.Millisecond), SrcIP: "192.0.2.6", DstPort: 443, SYN: true, NewConnection: true})
	}
	if len(ds) == 0 || ds[0].Action != "block" || ds[0].TTLSeconds != 300 {
		t.Fatalf("expected prevent block with ttl 300, got %+v", ds)
	}
}

func TestPortScanAndOff(t *testing.T) {
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	o := New(config.L4Flow{Mode: "monitor", SynFloodPps: 1000, MaxNewConnectionsPerSec: 1000, PortScanThreshold: 3})
	var last []Detection
	for port := 1; port <= 3; port++ {
		last = o.Observe(Event{Time: now.Add(time.Duration(port) * time.Millisecond), SrcIP: "198.51.100.7", DstPort: port, NewConnection: true})
	}
	if len(last) == 0 || last[0].Attack != "port_scan" || last[0].Action != "alert" {
		t.Fatalf("expected port_scan alert, got %+v", last)
	}
	o.SetConfig(config.L4Flow{Mode: "off"})
	if ds := o.Observe(Event{Time: now, SrcIP: "198.51.100.8", DstPort: 1, SYN: true}); ds != nil {
		t.Fatalf("off mode must not detect: %+v", ds)
	}
	if ds := o.Observe(Event{SrcIP: "not-an-ip", SYN: true}); ds != nil {
		t.Fatalf("invalid IP must be ignored: %+v", ds)
	}
}
