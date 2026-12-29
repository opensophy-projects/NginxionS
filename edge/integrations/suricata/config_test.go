//go:build suricata

package suricata

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRules(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestResolveRulesAndRenderConfig(t *testing.T) {
	root := t.TempDir()
	writeRules(t, root, "b.rules", "alert tcp any any -> any any (sid:2;)\n")
	writeRules(t, root, "a.rules", "alert tcp any any -> any any (sid:1;)\n")
	writeRules(t, root, "readme.txt", "not a rule\n")
	writeRules(t, filepath.Join(root, "et-open"), "et.rules", "alert tcp any any -> any any (sid:3;)\n")

	base, files, err := ResolveRules(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if base != root || strings.Join(files, ",") != "a.rules,b.rules" {
		t.Fatalf("unexpected root rules: %s %v", base, files)
	}
	base, files, err = ResolveRules(root, "et-open")
	if err != nil {
		t.Fatal(err)
	}
	if base != filepath.Join(root, "et-open") || strings.Join(files, ",") != "et.rules" {
		t.Fatalf("unexpected et-open rules: %s %v", base, files)
	}

	work := t.TempDir()
	opts := Options{WorkDir: work, RuleDir: root, RuleSet: "et-open"}
	text, err := RenderConfig(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"default-rule-path: " + yamlQuote(filepath.Join(root, "et-open")),
		"rule-files:\n  - \"et.rules\"",
		"filename: eve.json",
		"payload: no",
		"filename: suricata.log",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("config missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "nfq:") {
		t.Errorf("passive config must not contain nfq section:\n%s", text)
	}
	opts.Inline = true
	text, err = RenderConfig(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "nfq:\n  mode: accept\n  fail-open: yes") {
		t.Errorf("inline config must enable fail-open nfq:\n%s", text)
	}
	path, err := WriteConfig(opts)
	if err != nil {
		t.Fatal(err)
	}
	if path != ConfigPath(work) {
		t.Fatalf("unexpected config path: %s", path)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions must be 0600, got %o", st.Mode().Perm())
	}
}

func TestConfigArgsAndValidation(t *testing.T) {
	work := t.TempDir()
	if _, err := (Options{WorkDir: work}).Args(); err == nil {
		t.Fatal("passive mode requires interfaces")
	}
	args, err := (Options{WorkDir: work, Interfaces: []string{"eth0", "eth1"}}).Args()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(args, " ") != "-c "+ConfigPath(work)+" -l "+work+" --af-packet" {
		t.Fatalf("unexpected passive args: %v", args)
	}
	rules := t.TempDir()
	writeRules(t, rules, "t.rules", "alert tcp any any -> any any (sid:1;)\n")
	text, err := RenderConfig(Options{WorkDir: work, RuleDir: rules, Interfaces: []string{"eth0", "eth1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"af-packet:\n",
		`  - interface: "eth0"`, "    cluster-id: 99\n", "    cluster-type: cluster_flow\n",
		`  - interface: "eth1"`, "    cluster-id: 100\n", "    tpacket-v3: yes\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("passive config missing %q:\n%s", want, text)
		}
	}
	args, err = (Options{WorkDir: work, Inline: true}).Args()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), "-i ") || !strings.Contains(strings.Join(args, " "), "-q 4") {
		t.Fatalf("unexpected inline args: %v", args)
	}

	if _, err := RenderConfig(Options{RuleDir: t.TempDir()}); err == nil {
		t.Fatal("empty rules dir must fail")
	}
	if _, err := RenderConfig(Options{RuleDir: work, HomeNet: "999.1.1.0/24"}); err == nil {
		t.Fatal("invalid home net must fail")
	}
}
