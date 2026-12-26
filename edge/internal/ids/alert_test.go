package ids

import (
	"testing"
	"time"

	"nginxions/edge/internal/config"
)

const sampleAlertLine = `{"timestamp":"2026-12-26T05:17:02.493354+0000","flow_id":1837468434692269,"pcap_cnt":1,"event_type":"alert","src_ip":"203.0.113.9","src_port":32943,"dest_ip":"198.51.100.10","dest_port":80,"proto":"TCP","ip_v":4,"community_id":"1:abc=","alert":{"action":"allowed","gid":1,"signature_id":9000001,"rev":1,"signature":"ET TEST signature","category":"Test Category","severity":1},"direction":"to_server"}`

func TestParseEVEAlert(t *testing.T) {
	a, ok := ParseEVE([]byte(sampleAlertLine))
	if !ok {
		t.Fatal("sample alert must parse")
	}
	if a.SrcIP != "203.0.113.9" || a.SrcPort != 32943 || a.DestIP != "198.51.100.10" || a.DestPort != 80 {
		t.Fatalf("unexpected endpoints: %+v", a)
	}
	if a.Proto != "tcp" || a.Action != "allowed" || a.Signature != "ET TEST signature" || a.SignatureID != 9000001 || a.Severity != 1 {
		t.Fatalf("unexpected alert fields: %+v", a)
	}
	if a.Time.IsZero() || a.Time.UTC().Format(time.RFC3339) != "2026-12-26T05:17:02Z" {
		t.Fatalf("unexpected time: %v", a.Time)
	}

	for name, line := range map[string]string{
		"not-json":   `{"event_type":`,
		"stats":      `{"timestamp":"2026-12-26T05:17:02.493354+0000","event_type":"stats","stats":{}}`,
		"no-alert":   `{"timestamp":"2026-12-26T05:17:02.493354+0000","event_type":"alert","src_ip":"203.0.113.9"}`,
		"empty-line": ``,
	} {
		if _, ok := ParseEVE([]byte(line)); ok {
			t.Errorf("%s must be ignored", name)
		}
	}
}

func TestParseEVENormalizesNonIPSource(t *testing.T) {
	line := `{"timestamp":"2026-12-26T05:17:02.493354+0000","event_type":"alert","src_ip":"00:11:22:33:44:55","dest_ip":"198.51.100.10","alert":{"action":"allowed","gid":1,"signature_id":5,"signature":"ARP","severity":3}}`
	a, ok := ParseEVE([]byte(line))
	if !ok || a.SrcIP != "" || a.DestIP != "198.51.100.10" {
		t.Fatalf("non-IP source must be cleared: %+v %v", a, ok)
	}
}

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
	noIP := alert
	noIP.SrcIP = ""
	d, ok = Decide("prevent", l4, noIP, now)
	if !ok || d.Action != "block" || d.TTLSeconds != 0 {
		t.Fatalf("alert without IP must not produce a ban TTL: %+v", d)
	}
}
