//go:build suricata

package suricata

import (
	"testing"
	"time"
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
