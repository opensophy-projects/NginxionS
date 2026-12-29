package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMissingIsL7Only(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "modules.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.L3Guard().Mode != "off" || cfg.L4Flow().Mode != "off" {
		t.Fatalf("network packs must be off by default: %+v", cfg)
	}
}

func TestLoadReadsSettingsAndDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modules.json")
	body := `{"version":1,"profile":"edge","packs":{
		"l3-guard":{"mode":"learn","settings":{"rpFilter":"loose","icmpRatePerSec":50}},
		"l4-flow":{"mode":"prevent","settings":{"synFloodPps":30000,"banDurationMinutes":30}},
		"analytics":{"mode":"monitor"}}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	l3 := cfg.L3Guard()
	if l3.Mode != "learn" || l3.RPFilter != "loose" || l3.ICMPRatePerSec != 50 || !l3.FragmentGuard {
		t.Fatalf("unexpected l3: %+v", l3)
	}
	l4 := cfg.L4Flow()
	if l4.Mode != "prevent" || l4.SynFloodPps != 30000 || l4.BanDurationMinutes != 30 || l4.MaxNewConnectionsPerSec != 200 {
		t.Fatalf("unexpected l4: %+v", l4)
	}
}

func TestIDSConfigAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modules.json")
	body := `{"version":1,"profile":"edge-full","packs":{"ids-ips":{"mode":"prevent","settings":{"inline":true,"ruleSet":"et-open"}}}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.IDS()
	if got.Mode != "prevent" || !got.Inline || got.RuleSet != "et-open" {
		t.Fatalf("unexpected ids: %+v", got)
	}
	if cfg2, err := Load(filepath.Join(t.TempDir(), "missing.json")); err != nil {
		t.Fatal(err)
	} else if def := cfg2.IDS(); def.Mode != "off" || def.Inline || def.RuleSet != "et-open" {
		t.Fatalf("unexpected ids defaults: %+v", def)
	}
	for name, bad := range map[string]string{
		"inline":  `{"version":1,"packs":{"ids-ips":{"mode":"prevent","settings":{"inline":"yes"}}}}`,
		"engine":  `{"version":1,"packs":{"ids-ips":{"mode":"monitor","settings":{"engine":"snort"}}}}`,
		"ruleSet": `{"version":1,"packs":{"ids-ips":{"mode":"monitor","settings":{"ruleSet":"../escape"}}}}`,
	} {
		p := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestLoadRejectsInvalidModeAndRange(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"mode":  `{"version":1,"packs":{"l4-flow":{"mode":"drop"}}}`,
		"range": `{"version":1,"packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":0}}}}`,
	} {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
}
