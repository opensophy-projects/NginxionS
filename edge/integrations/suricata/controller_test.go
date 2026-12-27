//go:build suricata

package suricata

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nginxions/edge/internal/config"
)

func waitLines(t *testing.T, path string, want int, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		data, _ := os.ReadFile(path)
		var lines []string
		for _, l := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
		if len(lines) >= want {
			return lines
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d lines in %s, got %d: %v", want, path, len(lines), lines)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestControllerReconcilesSuricataRuntime(t *testing.T) {
	work := t.TempDir()
	rules := t.TempDir()
	ruleFile := filepath.Join(rules, "test.rules")
	if err := os.WriteFile(ruleFile, []byte("alert tcp any any -> any any (sid:1;)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(work, "args.log")
	script := filepath.Join(work, "fake-suricata.sh")
	body := "#!/bin/sh\necho \"$@\" >> " + argsLog + "\nexec sleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ctl := &Controller{
		Root:          context.Background(),
		Bin:           script,
		WorkDir:       filepath.Join(work, "ids"),
		RulesDir:      rules,
		CaptureIfaces: []string{"eth0"},
		RestartDelay:  20 * time.Millisecond,
	}
	defer ctl.Stop()
	ctx := context.Background()

	// Passive start uses capture interfaces when zones are not configured.
	if err := ctl.Apply(ctx, config.IDS{Mode: "monitor", RuleSet: "et-open"}, nil); err != nil {
		t.Fatal(err)
	}
	lines := waitLines(t, argsLog, 1, 3*time.Second)
	if !strings.Contains(lines[0], "--af-packet") {
		t.Fatalf("passive args expected, got %q", lines[0])
	}
	cfgText, err := os.ReadFile(ConfigPath(ctl.WorkDir))
	if err != nil || !strings.Contains(string(cfgText), `interface: "eth0"`) || strings.Contains(string(cfgText), "nfq:") {
		t.Fatalf("unexpected passive config: %v\n%s", err, cfgText)
	}
	if running, desc := ctl.Status(); !running || !strings.Contains(desc, "passive on eth0") {
		t.Fatalf("unexpected status: %v %q", running, desc)
	}

	// Same effective runtime: no restart.
	if err := ctl.Apply(ctx, config.IDS{Mode: "prevent", RuleSet: "et-open"}, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	lines = waitLines(t, argsLog, 1, time.Second)
	if len(lines) != 1 {
		t.Fatalf("unchanged runtime must not restart: %v", lines)
	}

	// Changed rule content must restart even if the ruleset revision/config names are identical.
	if err := os.WriteFile(ruleFile, []byte("alert tcp any any -> any 80 (sid:2;)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(ruleFile, later, later); err != nil {
		t.Fatal(err)
	}
	if err := ctl.Apply(ctx, config.IDS{Mode: "prevent", RuleSet: "et-open"}, nil); err != nil {
		t.Fatal(err)
	}
	lines = waitLines(t, argsLog, 2, 3*time.Second)
	if len(lines) != 2 || !strings.Contains(lines[1], "--af-packet") {
		t.Fatalf("rule change must restart passive sensor: %v", lines)
	}

	// prevent + inline switches to NFQUEUE with the fail-open config section.
	if err := ctl.Apply(ctx, config.IDS{Mode: "prevent", Inline: true, RuleSet: "et-open"}, nil); err != nil {
		t.Fatal(err)
	}
	lines = waitLines(t, argsLog, 3, 3*time.Second)
	if !strings.HasSuffix(lines[2], "-q 4") {
		t.Fatalf("inline args expected, got %q", lines[2])
	}
	cfgText, _ = os.ReadFile(ConfigPath(ctl.WorkDir))
	if !strings.Contains(string(cfgText), "nfq:\n  mode: accept\n  fail-open: yes") {
		t.Fatalf("inline config missing nfq section:\n%s", cfgText)
	}
	if running, desc := ctl.Status(); !running || !strings.Contains(desc, "inline NFQUEUE queue 4") {
		t.Fatalf("unexpected inline status: %v %q", running, desc)
	}

	// inline=true in monitor mode must not queue traffic: it runs passively again.
	if err := ctl.Apply(ctx, config.IDS{Mode: "monitor", Inline: true, RuleSet: "et-open"}, nil); err != nil {
		t.Fatal(err)
	}
	lines = waitLines(t, argsLog, 4, 3*time.Second)
	if !strings.Contains(lines[3], "--af-packet") {
		t.Fatalf("monitor with inline=true must be passive, got %q", lines[3])
	}

	// Off stops the process and repeated off is a no-op.
	if err := ctl.Apply(ctx, config.IDS{Mode: "off"}, nil); err != nil {
		t.Fatal(err)
	}
	if running, _ := ctl.Status(); running {
		t.Fatal("off must stop the analyzer")
	}
	time.Sleep(100 * time.Millisecond)
	if lines = waitLines(t, argsLog, 4, time.Second); len(lines) != 4 {
		t.Fatalf("unexpected restart after off: %v", lines)
	}
}

func TestControllerInvalidConfigStopsOldAnalyzer(t *testing.T) {
	work := t.TempDir()
	rules := t.TempDir()
	ruleFile := filepath.Join(rules, "test.rules")
	if err := os.WriteFile(ruleFile, []byte("alert tcp any any -> any any (sid:1;)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(work, "fake-suricata.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctl := &Controller{
		Root:          context.Background(),
		Bin:           script,
		WorkDir:       filepath.Join(work, "ids"),
		RulesDir:      rules,
		CaptureIfaces: []string{"eth0"},
	}
	defer ctl.Stop()
	ctx := context.Background()
	if err := ctl.Apply(ctx, config.IDS{Mode: "monitor"}, nil); err != nil {
		t.Fatal(err)
	}
	if running, _ := ctl.Status(); !running {
		t.Fatal("expected running analyzer")
	}
	// Remove all rules: new configuration is invalid, old analyzer must be stopped and an error returned.
	if err := os.Remove(ruleFile); err != nil {
		t.Fatal(err)
	}
	if err := ctl.Apply(ctx, config.IDS{Mode: "prevent", RuleSet: "other"}, nil); err == nil {
		t.Fatal("empty rules dir must fail")
	}
	if running, _ := ctl.Status(); running {
		t.Fatal("analyzer must be stopped when the new configuration is invalid")
	}
}
