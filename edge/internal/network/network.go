// Package network holds the edge zone/forward policy. It is deliberately separate from modules.json: zones and
// interface names are a host/edge concern, while protection packs choose which engine handles them.
package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var validModes = map[string]bool{"off": true, "learn": true, "monitor": true, "prevent": true}
var validActions = map[string]bool{"accept": true, "drop": true}
var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
var portRe = regexp.MustCompile(`^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?$`)

type Zone struct {
	Interfaces []string `json:"interfaces"`
}

type Rule struct {
	Name     string   `json:"name"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Protocol string   `json:"protocol"`
	Ports    []string `json:"ports,omitempty"`
	Action   string   `json:"action"`
}

type PortForward struct {
	Name     string   `json:"name,omitempty"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Protocol string   `json:"protocol"`
	Ports    []string `json:"ports"`
	DestIP   string   `json:"destIp"`
	DestPort string   `json:"destPort,omitempty"`
}

type Masquerade struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Source string `json:"source,omitempty"`
}

// NAT is opt-in: masquerade (source NAT for egress from a zone) and destination port forwards. It is only
// enforced in prevent mode; learn/monitor describe the intent without altering packets.
type NAT struct {
	Masquerade   []Masquerade  `json:"masquerade,omitempty"`
	PortForwards []PortForward `json:"portForwards,omitempty"`
}

type Config struct {
	Mode          string          `json:"mode"`
	DefaultAction string          `json:"defaultAction"`
	Zones         map[string]Zone `json:"zones"`
	Rules         []Rule          `json:"rules"`
	NAT           NAT             `json:"nat,omitempty"`
}

// Interfaces returns the sorted unique interface names of all zones.
func (c Config) Interfaces() []string {
	names := make([]string, 0, len(c.Zones))
	for name := range c.Zones {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		for _, iface := range c.Zones[name].Interfaces {
			if !seen[iface] {
				seen[iface] = true
				out = append(out, iface)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Load reads the optional network.json; a missing file means no forward policy (off).
func Load(path string) (Config, error) {
	if path == "" {
		return Config{Mode: "off"}, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{Mode: "off"}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := Validate(&cfg); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func Validate(c *Config) error {
	if c.Mode == "" {
		c.Mode = "off"
	}
	if !validModes[c.Mode] {
		return fmt.Errorf("mode must be off|learn|monitor|prevent")
	}
	if c.DefaultAction == "" {
		c.DefaultAction = "drop"
	}
	if c.Mode != "off" && c.DefaultAction != "accept" && c.DefaultAction != "drop" {
		return fmt.Errorf("defaultAction must be accept|drop")
	}
	if c.Zones == nil {
		c.Zones = map[string]Zone{}
	}
	seen := map[string]string{}
	for zoneName, zone := range c.Zones {
		if zoneName == "" || len(zone.Interfaces) == 0 {
			return fmt.Errorf("zone %q has no interfaces", zoneName)
		}
		for _, iface := range zone.Interfaces {
			if !ifaceRe.MatchString(iface) {
				return fmt.Errorf("zone %q: invalid interface %q", zoneName, iface)
			}
			if prev, ok := seen[iface]; ok {
				return fmt.Errorf("interface %q is in zones %q and %q", iface, prev, zoneName)
			}
			seen[iface] = zoneName
		}
	}
	for i, r := range c.Rules {
		if r.From == "" || r.To == "" || r.From == r.To {
			return fmt.Errorf("rule %d: from/to must be different zones", i)
		}
		if _, ok := c.Zones[r.From]; !ok {
			return fmt.Errorf("rule %d: unknown zone %q", i, r.From)
		}
		if _, ok := c.Zones[r.To]; !ok {
			return fmt.Errorf("rule %d: unknown zone %q", i, r.To)
		}
		if r.Protocol == "" {
			r.Protocol = "any"
			c.Rules[i].Protocol = "any"
		}
		if r.Protocol != "any" && r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "icmp" && r.Protocol != "icmpv6" {
			return fmt.Errorf("rule %d: protocol must be any|tcp|udp|icmp|icmpv6", i)
		}
		if !validActions[r.Action] {
			return fmt.Errorf("rule %d: action must be accept|drop", i)
		}
		if len(r.Ports) > 0 && r.Protocol != "tcp" && r.Protocol != "udp" {
			return fmt.Errorf("rule %d: ports are only valid for tcp/udp", i)
		}
		for _, p := range r.Ports {
			if err := validatePortSpec(p); err != nil {
				return fmt.Errorf("rule %d: %w", i, err)
			}
		}
	}
	return validateNAT(c)
}

func validatePortSpec(p string) error {
	if !portRe.MatchString(p) {
		return fmt.Errorf("invalid port %q", p)
	}
	for _, part := range strings.Split(p, "-") {
		n, _ := strconv.Atoi(part)
		if n < 1 || n > 65535 {
			return fmt.Errorf("port %q out of range", p)
		}
	}
	return nil
}

func validateNAT(c *Config) error {
	for i, m := range c.NAT.Masquerade {
		if m.From == "" || m.To == "" || m.From == m.To {
			return fmt.Errorf("nat masquerade %d: from/to must be different zones", i)
		}
		if _, ok := c.Zones[m.From]; !ok {
			return fmt.Errorf("nat masquerade %d: unknown zone %q", i, m.From)
		}
		if _, ok := c.Zones[m.To]; !ok {
			return fmt.Errorf("nat masquerade %d: unknown zone %q", i, m.To)
		}
		if m.Source != "" {
			if _, _, err := net.ParseCIDR(m.Source); err != nil {
				return fmt.Errorf("nat masquerade %d: source must be a CIDR: %v", i, err)
			}
		}
	}
	for i, f := range c.NAT.PortForwards {
		if f.From == "" || f.To == "" || f.From == f.To {
			return fmt.Errorf("nat portForward %d: from/to must be different zones", i)
		}
		if _, ok := c.Zones[f.From]; !ok {
			return fmt.Errorf("nat portForward %d: unknown zone %q", i, f.From)
		}
		if _, ok := c.Zones[f.To]; !ok {
			return fmt.Errorf("nat portForward %d: unknown zone %q", i, f.To)
		}
		if f.Protocol != "tcp" && f.Protocol != "udp" {
			return fmt.Errorf("nat portForward %d: protocol must be tcp|udp", i)
		}
		if len(f.Ports) == 0 {
			return fmt.Errorf("nat portForward %d: ports are required", i)
		}
		for _, p := range f.Ports {
			if err := validatePortSpec(p); err != nil {
				return fmt.Errorf("nat portForward %d: %w", i, err)
			}
			if strings.Contains(p, "-") && f.DestPort != "" {
				return fmt.Errorf("nat portForward %d: destPort cannot be combined with a port range", i)
			}
		}
		ip := net.ParseIP(f.DestIP)
		if ip == nil {
			return fmt.Errorf("nat portForward %d: invalid destIp %q", i, f.DestIP)
		}
		if f.DestPort != "" {
			if err := validatePortSpec(f.DestPort); err != nil || strings.Contains(f.DestPort, "-") {
				return fmt.Errorf("nat portForward %d: invalid destPort %q", i, f.DestPort)
			}
		}
		if len(f.Ports) > 1 && f.DestPort != "" {
			return fmt.Errorf("nat portForward %d: destPort requires exactly one port", i)
		}
	}
	return nil
}

func quoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	return strings.Join(quoted, ", ")
}

func zoneExpr(c Config, zone string) string {
	return fmt.Sprintf("iifname { %s }", quoteList(c.Zones[zone].Interfaces))
}

func renderRule(c Config, r Rule) string {
	parts := []string{zoneExpr(c, r.From)}
	parts = append(parts, fmt.Sprintf("oifname { %s }", quoteList(c.Zones[r.To].Interfaces)))
	switch r.Protocol {
	case "tcp", "udp":
		parts = append(parts, "meta l4proto "+r.Protocol)
		if len(r.Ports) > 0 {
			parts = append(parts, fmt.Sprintf("%s dport { %s }", r.Protocol, strings.Join(r.Ports, ", ")))
		}
	case "icmp":
		parts = append(parts, "meta l4proto icmp")
	case "icmpv6":
		parts = append(parts, "meta l4proto ipv6-icmp")
	}
	verdict := "counter"
	if c.Mode == "prevent" {
		verdict = r.Action
	}
	parts = append(parts, "counter", verdict)
	// "counter" may appear twice above when learning; keep one counter in the output
	if verdict == "counter" {
		parts = parts[:len(parts)-1]
	}
	return "        " + strings.Join(parts, " ")
}

// RenderNftables returns the forward policy ruleset, or an empty string when the network policy is off.
func (c Config) RenderNftables() string {
	if c.Mode == "" || c.Mode == "off" || len(c.Zones) == 0 {
		return ""
	}
	lines := []string{
		fmt.Sprintf("# zones/forward policy (mode %s, default %s)", c.Mode, c.DefaultAction),
		"table inet nginxions_fwd {",
		"    chain forward {",
		"        type filter hook forward priority filter; policy accept;",
	}
	if c.Mode == "prevent" {
		lines = append(lines, "        ct state established,related counter accept")
	} else {
		lines = append(lines, "        ct state established,related counter")
	}
	for _, r := range c.Rules {
		lines = append(lines, renderRule(c, r))
	}
	if c.DefaultAction == "drop" {
		if c.Mode == "prevent" {
			lines = append(lines, "        counter drop")
		} else {
			lines = append(lines, fmt.Sprintf("        # default drop is not enforced in mode %s", c.Mode))
		}
	}
	lines = append(lines, "    }", "}")
	out := strings.Join(lines, "\n") + "\n"
	if nat := c.renderNAT(); nat != "" {
		out += "\n" + nat
	}
	return out
}

// renderNAT renders the optional NAT table. NAT modifies packets, so it is only emitted in prevent mode; in
// learn/monitor the intent is recorded as a comment and traffic is left untouched.
func (c Config) renderNAT() string {
	if len(c.NAT.Masquerade) == 0 && len(c.NAT.PortForwards) == 0 {
		return ""
	}
	if c.Mode != "prevent" {
		return fmt.Sprintf("# nat: %d source-NAT and %d destination-NAT rules are not applied in mode %s\n",
			len(c.NAT.Masquerade), len(c.NAT.PortForwards), c.Mode)
	}
	lines := []string{"# NAT policy (mode prevent)", "table inet nginxions_nat {"}
	if len(c.NAT.PortForwards) > 0 {
		lines = append(lines, "    chain prerouting {", "        type nat hook prerouting priority dstnat; policy accept;")
		for _, f := range c.NAT.PortForwards {
			parts := []string{
				fmt.Sprintf("iifname { %s }", quoteList(c.Zones[f.From].Interfaces)),
				"meta l4proto " + f.Protocol,
				fmt.Sprintf("%s dport { %s }", f.Protocol, strings.Join(f.Ports, ", ")),
				"counter",
				"dnat",
			}
			if net.ParseIP(f.DestIP).To4() != nil {
				target := f.DestIP
				if f.DestPort != "" {
					target += ":" + f.DestPort
				}
				parts = append(parts, "ip to "+target)
			} else {
				target := "[" + f.DestIP + "]"
				if f.DestPort != "" {
					target += ":" + f.DestPort
				}
				parts = append(parts, "ip6 to "+target)
			}
			lines = append(lines, "        "+strings.Join(parts, " "))
		}
		lines = append(lines, "    }")
	}
	if len(c.NAT.Masquerade) > 0 {
		lines = append(lines, "    chain postrouting {", "        type nat hook postrouting priority srcnat; policy accept;")
		for _, m := range c.NAT.Masquerade {
			parts := []string{
				fmt.Sprintf("iifname { %s }", quoteList(c.Zones[m.From].Interfaces)),
				fmt.Sprintf("oifname { %s }", quoteList(c.Zones[m.To].Interfaces)),
			}
			if m.Source != "" {
				ip, _, _ := net.ParseCIDR(m.Source)
				if ip.To4() != nil {
					parts = append(parts, "ip saddr "+m.Source)
				} else {
					parts = append(parts, "ip6 saddr "+m.Source)
				}
			}
			parts = append(parts, "counter", "masquerade")
			lines = append(lines, "        "+strings.Join(parts, " "))
		}
		lines = append(lines, "    }")
	}
	lines = append(lines, "}")
	return strings.Join(lines, "\n") + "\n"
}
