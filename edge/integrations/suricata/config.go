//go:build suricata

package suricata

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// QueueNum is the NFQUEUE number used by the inline nftables plan (inet nginxions_ids) and by Suricata `-q`.
const QueueNum = 4

const defaultHomeNet = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// Options describe how the edge invokes Suricata. RuleDir is a local/offline directory of .rules files (for
// example an unpacked ET Open bundle); RuleSet selects an optional subdirectory such as "et-open".
type Options struct {
	WorkDir    string
	RuleDir    string
	RuleSet    string
	HomeNet    string
	Interfaces []string
	Inline     bool
}

// ResolveRules returns the effective rule directory and sorted *.rules file names in it.
func ResolveRules(ruleDir, ruleSet string) (string, []string, error) {
	if strings.TrimSpace(ruleDir) == "" {
		return "", nil, errors.New("ids-ips: rule directory is empty")
	}
	base := ruleDir
	if ruleSet != "" && filepath.Base(ruleSet) == ruleSet {
		sub := filepath.Join(ruleDir, ruleSet)
		if st, err := os.Stat(sub); err == nil && st.IsDir() {
			base = sub
		}
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return "", nil, fmt.Errorf("ids-ips: read rules directory %s: %w", base, err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".rules") {
			continue
		}
		files = append(files, entry.Name())
	}
	sort.Strings(files)
	if len(files) == 0 {
		return "", nil, fmt.Errorf("ids-ips: no .rules files in %s", base)
	}
	return base, files, nil
}

func validateHomeNet(raw string) (string, error) {
	if raw == "" {
		return defaultHomeNet, nil
	}
	parts := strings.Split(raw, ",")
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if _, _, err := net.ParseCIDR(p); err != nil {
			return "", fmt.Errorf("ids-ips: invalid home network CIDR %q: %w", p, err)
		}
		parts[i] = p
	}
	return strings.Join(parts, ","), nil
}

func yamlQuote(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)
	return `"` + r.Replace(v) + `"`
}

// RenderConfig builds a minimal Suricata YAML configuration: alert/drop EVE JSON without payloads, offline rule
// files, optional NFQUEUE fail-open section. It intentionally enables no other EVE event types.
func RenderConfig(opts Options) (string, error) {
	base, files, err := ResolveRules(opts.RuleDir, opts.RuleSet)
	if err != nil {
		return "", err
	}
	home, err := validateHomeNet(opts.HomeNet)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("%YAML 1.1\n---\n")
	b.WriteString("vars:\n  address-groups:\n")
	fmt.Fprintf(&b, "    HOME_NET: %s\n", yamlQuote("["+home+"]"))
	fmt.Fprintf(&b, "    EXTERNAL_NET: %s\n", yamlQuote("!$HOME_NET"))
	b.WriteString("  port-groups:\n")
	b.WriteString("    HTTP_PORTS: \"80\"\n")
	b.WriteString("    SSH_PORTS: \"22\"\n")
	fmt.Fprintf(&b, "default-rule-path: %s\n", yamlQuote(base))
	b.WriteString("rule-files:\n")
	for _, f := range files {
		fmt.Fprintf(&b, "  - %s\n", yamlQuote(f))
	}
	b.WriteString(`outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      community-id: true
      types:
        - alert:
            payload: no
            payload-printable: no
            packet: no
            metadata: no
        - drop:
logging:
  default-log-level: notice
  outputs:
    - file:
        enabled: yes
        filename: suricata.log
`)
	if opts.Inline {
		// Fail-open: if Suricata is not running or the queue is full, the kernel accepts the packet and the
		// normal zone/forward nftables policy still applies.
		b.WriteString("nfq:\n  mode: accept\n  fail-open: yes\n")
	} else if len(opts.Interfaces) > 0 {
		// Explicit per-interface af-packet sections with distinct cluster ids; Suricata is started with
		// `--af-packet` so all interfaces are captured (plain `-i` rejects multiple interfaces at fanout setup).
		b.WriteString("af-packet:\n")
		for i, iface := range opts.Interfaces {
			fmt.Fprintf(&b, "  - interface: %s\n", yamlQuote(iface))
			fmt.Fprintf(&b, "    cluster-id: %d\n", 99+i)
			b.WriteString("    cluster-type: cluster_flow\n")
			b.WriteString("    defrag: yes\n")
			b.WriteString("    use-mmap: yes\n")
			b.WriteString("    tpacket-v3: yes\n")
		}
	}
	return b.String(), nil
}

// ConfigPath returns the generated config location in WorkDir.
func ConfigPath(workDir string) string { return filepath.Join(workDir, "suricata.yaml") }

// EVEPath returns the EVE JSON location Suricata writes under workDir (`-l workDir`).
func EVEPath(workDir string) string { return filepath.Join(workDir, "eve.json") }

// WriteConfig renders and atomically writes WorkDir/suricata.yaml with 0600 permissions.
func WriteConfig(opts Options) (string, error) {
	if strings.TrimSpace(opts.WorkDir) == "" {
		return "", errors.New("ids-ips: work directory is empty")
	}
	text, err := RenderConfig(opts)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(opts.WorkDir, 0o750); err != nil {
		return "", fmt.Errorf("ids-ips: create work dir: %w", err)
	}
	path := ConfigPath(opts.WorkDir)
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return "", fmt.Errorf("ids-ips: write config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("ids-ips: install config: %w", err)
	}
	return path, nil
}

// Args returns the Suricata command line for passive (one `-i` per interface) or inline NFQUEUE mode.
func (o Options) Args() ([]string, error) {
	cfgPath := ConfigPath(o.WorkDir)
	if o.Inline {
		return []string{"-c", cfgPath, "-l", o.WorkDir, "-q", strconv.Itoa(QueueNum)}, nil
	}
	if len(o.Interfaces) == 0 {
		return nil, errors.New("ids-ips: at least one capture interface is required in passive mode")
	}
	// Interfaces come from the generated af-packet section; `--af-packet` without a value selects them.
	return []string{"-c", cfgPath, "-l", o.WorkDir, "--af-packet"}, nil
}
