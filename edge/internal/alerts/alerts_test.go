package alerts

import (
	"testing"
	"time"

	"nginxions/edge/internal/config"
)

func TestDecidePolicy(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l4 := config.L4Flow{BanDurationMinutes: 15}
	alert := Alert{Time: now, SrcIP: "203.0.113.9", DestIP: "198.51.100.10", DestPort: 80, Proto: "tcp", Signature: "ET TEST", SignatureID: 1, Severity: 1, Action: "allowed"}

	d, ok := Decide("monitor", l4, alert, now)
	if !ok || d.Action != "alert" || d.TTLSeconds != 0 {
		t.Fatalf("monitor: %+v", d)
	}
	d, _ = Decide("learn", l4, alert, now)
	if d.Action != "learn" || d.TTLSeconds != 0 {
		t.Fatalf("learn: %+v", d)
	}
	d, _ = Decide("prevent", l4, alert, now)
	if d.Action != "block" || d.TTLSeconds != 900 || d.Layer != "IDS" || d.Entity != "203.0.113.9" || d.Attack != "ids:ET TEST" || d.Severity != "high" {
		t.Fatalf("prevent high: %+v", d)
	}
	if d.Evidence["signature_id"] != 1 || d.Evidence["dest_port"] != 80 || d.Evidence["dest_ip"] != "198.51.100.10" {
		t.Fatalf("evidence missing: %+v", d.Evidence)
	}

	low := alert
	low.Severity = 3
	d, _ = Decide("prevent", l4, low, now)
	if d.Action != "alert" || d.TTLSeconds != 0 || d.Severity != "low" {
		t.Fatalf("prevent low allowed must not ban: %+v", d)
	}
	low.Action = "blocked"
	d, _ = Decide("prevent", l4, low, now)
	if d.Action != "alert" || d.TTLSeconds != 0 {
		t.Fatalf("low-severity alert (even inline blocked) must not auto-ban: %+v", d)
	}
	medium := alert
	medium.Severity = 2
	d, _ = Decide("prevent", l4, medium, now)
	if d.Action != "block" || d.Severity != "medium" || d.TTLSeconds != 900 {
		t.Fatalf("medium alert must be blocked in prevent mode: %+v", d)
	}

	if _, ok := Decide("off", l4, alert, now); ok {
		t.Fatal("off mode must ignore alerts")
	}
	unknown := alert
	unknown.Severity = 0
	d, _ = Decide("prevent", l4, unknown, now)
	if d.Action != "alert" || d.TTLSeconds != 0 {
		t.Fatalf("missing severity must not auto-ban: %+v", d)
	}
	noIP := alert
	noIP.SrcIP = ""
	d, ok = Decide("prevent", l4, noIP, now)
	if !ok || d.Action != "block" || d.TTLSeconds != 0 || d.Entity != "" {
		t.Fatalf("alert without IP must not produce a ban TTL: %+v", d)
	}
}
