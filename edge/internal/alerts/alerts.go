// Package alerts holds the core L7 alert model and the pure policy that turns an alert into an edge detection
// and (in prevent mode) a source ban. Integrations (for example the optional Suricata adapter) only parse their
// native events into Alert; the decision logic and the enforcer stay in the core.
package alerts

import (
	"net"
	"strings"
	"time"

	"nginxions/edge/internal/config"
	"nginxions/edge/internal/detect"
)

// Alert is the normalized subset of a network security alert. Payloads are deliberately not part of it.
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

// SeverityLabel maps a numeric severity (1 high .. 3 low) to the edge vocabulary.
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

// Decide turns an alert into an edge detection and decides whether it should be banned. The caller/enforcer
// performs the ban; this function is pure so the policy is unit-testable. Only prevent mode blocks, and only
// high/medium (severity 1/2) alerts are promoted to a source ban; low-severity alerts remain alerts even when an
// inline integration already acted on them. learn/monitor never ban.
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
		if alert.Severity > 0 && alert.Severity <= 2 {
			action = "block"
		}
	}
	name := alert.Signature
	if name == "" {
		name = "alert"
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

// NormalizeProto lowercases a protocol string from an external event.
func NormalizeProto(v string) string { return strings.ToLower(strings.TrimSpace(v)) }
