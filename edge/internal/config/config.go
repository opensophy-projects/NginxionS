package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// File is the subset of /data/nginxions/modules.json that the edge daemon understands. Other packs remain owned by
// the NginxionS backend/L7 stack and are ignored here.
type File struct {
	Version int               `json:"version"`
	Profile string            `json:"profile"`
	Packs   map[string]Module `json:"packs"`
}

type Module struct {
	Mode     string         `json:"mode"`
	Settings map[string]any `json:"settings"`
}

type L3Guard struct {
	Mode           string
	RPFilter       string
	FragmentGuard  bool
	ICMPRatePerSec int
	IPv6Guard      bool
	XDP            bool
}

type L4Flow struct {
	Mode                    string
	Synproxy                bool
	MaxNewConnectionsPerSec int
	SynFloodPps             int
	PortScanThreshold       int
	ConntrackMax            int
	BanDurationMinutes      int
}

var validModes = map[string]bool{"off": true, "learn": true, "monitor": true, "prevent": true}

var defaults = map[string]map[string]any{
	"l3-guard": {
		"xdp": true, "rpFilter": "strict", "fragmentGuard": true, "icmpRatePerSec": 100, "ipv6Guard": true,
	},
	"l4-flow": {
		"synproxy": true, "maxNewConnectionsPerSec": 200, "synFloodPps": 20000,
		"portScanThreshold": 20, "conntrackMax": 200000, "banDurationMinutes": 10,
	},
	"ids-ips":      {"engine": "suricata", "inline": false, "ruleSet": "et-open"},
	"egress-guard": {"defaultDeny": true},
}

// Load reads modules.json. A missing file means an L7-only host with no network packs enabled.
func Load(path string) (File, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return File{Version: 1, Profile: "l7-only", Packs: map[string]Module{}}, nil
	}
	if err != nil {
		return File{}, fmt.Errorf("read %s: %w", path, err)
	}
	var file File
	if err := json.Unmarshal(data, &file); err != nil {
		return File{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := Validate(&file); err != nil {
		return File{}, fmt.Errorf("%s: %w", path, err)
	}
	return file, nil
}

// Validate checks modes and the known numeric settings of the edge-owned packs.
func Validate(file *File) error {
	if file.Version != 0 && file.Version != 1 {
		return fmt.Errorf("unsupported modules version %d", file.Version)
	}
	if file.Packs == nil {
		file.Packs = map[string]Module{}
	}
	for id, mod := range file.Packs {
		if mod.Mode != "" && !validModes[mod.Mode] {
			return fmt.Errorf("%s.mode must be off|learn|monitor|prevent", id)
		}
		if id != "l3-guard" && id != "l4-flow" && id != "ids-ips" && id != "egress-guard" {
			continue
		}
		if mod.Mode == "" {
			mod.Mode = "off"
			file.Packs[id] = mod
		}
		if mod.Settings == nil {
			mod.Settings = map[string]any{}
			file.Packs[id] = mod
		}
		if err := validateSettings(id, mod.Settings); err != nil {
			return err
		}
	}
	return nil
}

var ruleSetRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func validateSettings(id string, settings map[string]any) error {
	ranges := map[string][2]float64{
		"l3-guard:icmpRatePerSec":         {1, 100000},
		"l4-flow:maxNewConnectionsPerSec": {1, 1000000},
		"l4-flow:synFloodPps":             {1, 10000000},
		"l4-flow:portScanThreshold":       {1, 65536},
		"l4-flow:conntrackMax":            {1000, 10000000},
		"l4-flow:banDurationMinutes":      {1, 10080},
	}
	for key, value := range settings {
		full := id + ":" + key
		if r, ok := ranges[full]; ok {
			n, ok := number(value)
			if !ok || n < r[0] || n > r[1] {
				return fmt.Errorf("%s.%s must be between %v and %v", id, key, r[0], r[1])
			}
		}
		if full == "l3-guard:rpFilter" {
			if s, ok := value.(string); !ok || (s != "off" && s != "loose" && s != "strict") {
				return fmt.Errorf("%s.%s must be off|loose|strict", id, key)
			}
		}
		if full == "ids-ips:inline" || full == "egress-guard:defaultDeny" {
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%s.%s must be a boolean", id, key)
			}
		}
		if full == "ids-ips:engine" {
			if s, ok := value.(string); !ok || s != "suricata" {
				return fmt.Errorf("%s.%s must be suricata", id, key)
			}
		}
		if full == "ids-ips:ruleSet" {
			s, ok := value.(string)
			if !ok || !ruleSetRe.MatchString(s) {
				return fmt.Errorf("%s.%s must match %s", id, key, ruleSetRe.String())
			}
		}
	}
	return nil
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func (f File) setting(id, key string) any {
	if mod, ok := f.Packs[id]; ok && mod.Settings != nil {
		if v, ok := mod.Settings[key]; ok {
			return v
		}
	}
	return defaults[id][key]
}

func (f File) mode(id string) string {
	if mod, ok := f.Packs[id]; ok && mod.Mode != "" {
		return mod.Mode
	}
	return "off"
}

func (f File) intSetting(id, key string) int {
	v := f.setting(id, key)
	if n, ok := number(v); ok {
		return int(n)
	}
	return 0
}

func (f File) boolSetting(id, key string) bool {
	v, ok := f.setting(id, key).(bool)
	return ok && v
}

func (f File) strSetting(id, key string) string {
	v, ok := f.setting(id, key).(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func (f File) L3Guard() L3Guard {
	return L3Guard{
		Mode:           f.mode("l3-guard"),
		XDP:            f.boolSetting("l3-guard", "xdp"),
		RPFilter:       f.strSetting("l3-guard", "rpFilter"),
		FragmentGuard:  f.boolSetting("l3-guard", "fragmentGuard"),
		ICMPRatePerSec: f.intSetting("l3-guard", "icmpRatePerSec"),
		IPv6Guard:      f.boolSetting("l3-guard", "ipv6Guard"),
	}
}

// IDS configures the optional Suricata sensor driven by the ids-ips pack.
type IDS struct {
	Mode    string
	Inline  bool
	RuleSet string
}

func (f File) IDS() IDS {
	return IDS{
		Mode:    f.mode("ids-ips"),
		Inline:  f.boolSetting("ids-ips", "inline"),
		RuleSet: f.strSetting("ids-ips", "ruleSet"),
	}
}

// EgressGuard is the mode of the optional default-deny egress allowlist (policy lives in network.json).
type EgressGuard struct {
	Mode        string
	DefaultDeny bool
}

func (f File) EgressGuard() EgressGuard {
	return EgressGuard{
		Mode:        f.mode("egress-guard"),
		DefaultDeny: f.boolSetting("egress-guard", "defaultDeny"),
	}
}

func (f File) L4Flow() L4Flow {
	return L4Flow{
		Mode:                    f.mode("l4-flow"),
		Synproxy:                f.boolSetting("l4-flow", "synproxy"),
		MaxNewConnectionsPerSec: f.intSetting("l4-flow", "maxNewConnectionsPerSec"),
		SynFloodPps:             f.intSetting("l4-flow", "synFloodPps"),
		PortScanThreshold:       f.intSetting("l4-flow", "portScanThreshold"),
		ConntrackMax:            f.intSetting("l4-flow", "conntrackMax"),
		BanDurationMinutes:      f.intSetting("l4-flow", "banDurationMinutes"),
	}
}
