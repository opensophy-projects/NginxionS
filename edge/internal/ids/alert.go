// Package ids adapts Suricata to nginxions-edge: config generation, EVE JSON parsing/tailing, the process
// supervisor and the decision mapping from alerts to edge detections/bans. Suricata stays an external process so
// the base zone policy (nftables) never depends on the analyzer being alive (NFQUEUE rules use `bypass`).
package ids

import (
	"encoding/json"
	"net"
	"strings"
	"time"

	"nginxions/edge/internal/config"
	"nginxions/edge/internal/detect"
)

// Alert is the normalized subset of a Suricata EVE alert record. Payloads are deliberately not parsed or stored.
type Alert struct {
	Time        time.Time `json:"time"`
	FlowID      uint64    `json:"flowId,omitempty"`
	SrcIP       string    `json:"srcIp"`
	SrcPort     int       `json:"srcPort,omitempty"`
	DestIP      string    `json:"destIp"`
	DestPort    int       `json:"destPort,omitempty"`
	Proto       string    `json:"proto,omitempty"`
	InIface     string    `json:"inIface,omitempty"`
	Action      string    `json:"action,omitempty"`
	Direction   string    `json:"direction,omitempty"`
	Signature   string    `json:"signature"`
	SignatureID int       `json:"signatureId"`
	GID         int       `json:"gid"`
	Rev         int       `json:"rev,omitempty"`
	Category    string    `json:"category,omitempty"`
	Severity    int       `json:"severity"`
}

type eveRecord struct {
	Timestamp string `json:"timestamp"`
	FlowID    uint64 `json:"flow_id"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  int    `json:"dest_port"`
	Proto     string `json:"proto"`
	InIface   string `json:"in_iface"`
	Direction string `json:"direction"`
	Alert     *struct {
		Action      string `json:"action"`
		GID         int    `json:"gid"`
		SignatureID int    `json:"signature_id"`
		Rev         int    `json:"rev"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
}

var eveTimeLayouts = []string{
	"2006-01-02T15:04:05.999999999-0700",
	time.RFC3339Nano,
	time.RFC3339,
}

func parseEVETime(raw string) time.Time {
	for _, layout := range eveTimeLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// ParseEVE parses one EVE JSON line and returns an Alert only for event_type "alert" records with an alert object.
func ParseEVE(line []byte) (Alert, bool) {
	var rec eveRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return Alert{}, false
	}
	if rec.EventType != "alert" || rec.Alert == nil {
		return Alert{}, false
	}
	// Accept only IP literals as source/destination; Suricata may also log MAC or hostnames for other event types.
	src := strings.TrimSpace(rec.SrcIP)
	if src != "" && net.ParseIP(src) == nil {
		src = ""
	}
	dest := strings.TrimSpace(rec.DestIP)
	if dest != "" && net.ParseIP(dest) == nil {
		dest = ""
	}
	return Alert{
		Time:        parseEVETime(rec.Timestamp),
		FlowID:      rec.FlowID,
		SrcIP:       src,
		SrcPort:     rec.SrcPort,
		DestIP:      dest,
		DestPort:    rec.DestPort,
		Proto:       strings.ToLower(rec.Proto),
		InIface:     rec.InIface,
		Action:      strings.ToLower(rec.Alert.Action),
		Direction:   rec.Direction,
		Signature:   rec.Alert.Signature,
		SignatureID: rec.Alert.SignatureID,
		GID:         rec.Alert.GID,
		Rev:         rec.Alert.Rev,
		Category:    rec.Alert.Category,
		Severity:    rec.Alert.Severity,
	}, true
}

// SeverityLabel maps Suricata's 1..3 severity to the edge vocabulary. Suricata's default priority is 3.
func SeverityLabel(sev int) string {
	switch sev {
	case 1:
		return "high"
	case 2:
		return "medium"
	default:
		return "low"
	}
}

// Decide turns an IDS alert into an edge detection and decides whether it should be banned. The caller/enforcer
// performs the ban; this function is pure so the policy is unit-testable. Only prevent mode blocks, and only
// high/medium (Suricata severity 1/2) alerts are promoted to a source ban; low-severity alerts remain alerts even
// when an inline drop rule acted on them (the inline verdict already dropped the packet). learn/monitor never ban.
func Decide(mode string, l4 config.L4Flow, alert Alert, now time.Time) (detect.Detection, bool) {
	if mode == "" || mode == "off" {
		return detect.Detection{}, false
	}
	at := alert.Time
	if at.IsZero() {
		at = now
	}
	ttlMin := l4.BanDurationMinutes
	if ttlMin <= 0 {
		ttlMin = 10
	}
	ttl := ttlMin * 60
	action := "alert"
	switch mode {
	case "learn":
		action = "learn"
	case "prevent":
		action = "alert"
		if alert.Severity <= 2 {
			action = "block"
		}
	}
	name := alert.Signature
	if name == "" {
		name = "suricata_alert"
	}
	ev := map[string]any{
		"signature_id": alert.SignatureID,
		"gid":          alert.GID,
		"category":     alert.Category,
		"src_port":     alert.SrcPort,
		"dest_ip":      alert.DestIP,
		"dest_port":    alert.DestPort,
		"proto":        alert.Proto,
		"sig_action":   alert.Action,
		"flow_id":      alert.FlowID,
	}
	if alert.InIface != "" {
		ev["in_iface"] = alert.InIface
	}
	d := detect.Detection{
		Time:       at,
		Layer:      "IDS",
		Entity:     alert.SrcIP,
		Attack:     "ids:" + name,
		Severity:   SeverityLabel(alert.Severity),
		Confidence: 0.9,
		Evidence:   ev,
		Action:     action,
		TTLSeconds: ttl,
	}
	ban := action == "block" && alert.SrcIP != "" && net.ParseIP(alert.SrcIP) != nil
	if !ban {
		d.TTLSeconds = 0
	}
	return d, true
}
