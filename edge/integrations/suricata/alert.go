//go:build suricata

// Package suricata is an optional integration: it adapts Suricata EVE JSON to the core alerts.Alert and
// generates/runs the sensor. It is built only with `-tags suricata` and is not part of the NginxionS core.
package suricata

import (
	"encoding/json"
	"net"
	"strings"
	"time"

	"nginxions/edge/internal/alerts"
)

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
func ParseEVE(line []byte) (alerts.Alert, bool) {
	var rec eveRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return alerts.Alert{}, false
	}
	if rec.EventType != "alert" || rec.Alert == nil {
		return alerts.Alert{}, false
	}
	src := strings.TrimSpace(rec.SrcIP)
	if src != "" && net.ParseIP(src) == nil {
		src = ""
	}
	dest := strings.TrimSpace(rec.DestIP)
	if dest != "" && net.ParseIP(dest) == nil {
		dest = ""
	}
	return alerts.Alert{
		Time:        parseEVETime(rec.Timestamp),
		FlowID:      rec.FlowID,
		SrcIP:       src,
		SrcPort:     rec.SrcPort,
		DestIP:      dest,
		DestPort:    rec.DestPort,
		Proto:       alerts.NormalizeProto(rec.Proto),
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
