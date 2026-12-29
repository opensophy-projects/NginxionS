//go:build suricata

package suricata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nginxions/edge/internal/alerts"
	"nginxions/edge/internal/config"
)

// Controller owns the Suricata runtime and reconfigures it transactionally: Apply starts, restarts or stops the
// analyzer according to the effective ruleset (mode/inline/ruleSet/interfaces and the rule files fingerprint),
// while keeping the base nftables zone policy independent. Calls are serialized; Apply is a no-op when nothing
// that affects Suricata changed, so unrelated ruleset applies do not restart the sensor.
type Controller struct {
	Root          context.Context
	Bin           string
	WorkDir       string
	RulesDir      string
	HomeNet       string
	CaptureIfaces []string
	OnAlert       func(alerts.Alert)
	Logf          func(format string, args ...any)
	Stdout        io.Writer
	Stderr        io.Writer
	RestartDelay  time.Duration

	mu        sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	running   bool
	activeKey string
	active    string
}

func (c *Controller) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func ruleFingerprint(base string, files []string) string {
	h := sha256.New()
	for _, f := range files {
		st, err := os.Stat(filepath.Join(base, f))
		if err != nil {
			continue
		}
		fmt.Fprintf(h, "%s|%d|%d;", f, st.Size(), st.ModTime().UnixNano())
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *Controller) stopLocked() {
	if c.cancel != nil {
		c.cancel()
	}
	if c.done != nil {
		<-c.done
	}
	c.cancel = nil
	c.done = nil
	c.running = false
}

// Stop terminates the currently running Suricata process (if any) and forgets the active configuration.
func (c *Controller) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		c.stopLocked()
	}
	c.activeKey = ""
	c.active = ""
}

// Status reports whether Suricata is running and a short description of the active configuration.
func (c *Controller) Status() (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running, c.active
}

// Apply reconciles the analyzer with the desired ids-ips settings from an applied ruleset. Mode off stops it;
// passive mode uses zone interfaces (or CaptureIfaces when zones are absent); prevent + inline uses NFQUEUE.
// Errors leave the base zone policy untouched; the analyzer is left stopped when a new configuration is invalid.
func (c *Controller) Apply(ctx context.Context, spec config.IDS, interfaces []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	enabled := spec.Mode != "" && spec.Mode != "off"
	if !enabled {
		if c.running {
			c.stopLocked()
			c.active = ""
			c.logf("ids-ips: analyzer stopped")
		}
		c.activeKey = ""
		return nil
	}
	inline := spec.Inline && spec.Mode == "prevent"
	ifaces := append([]string(nil), interfaces...)
	if !inline && len(ifaces) == 0 {
		ifaces = append(ifaces, c.CaptureIfaces...)
	}
	base, files, err := ResolveRules(c.RulesDir, spec.RuleSet)
	if err != nil {
		c.stopForInvalidLocked()
		return err
	}
	opts := Options{
		WorkDir:    c.WorkDir,
		RuleDir:    c.RulesDir,
		RuleSet:    spec.RuleSet,
		HomeNet:    c.HomeNet,
		Interfaces: ifaces,
		Inline:     inline,
	}
	if _, err := RenderConfig(opts); err != nil {
		c.stopForInvalidLocked()
		return err
	}
	args, err := opts.Args()
	if err != nil {
		c.stopForInvalidLocked()
		return err
	}
	key := fmt.Sprintf("inline=%t;ruleSet=%s;ifaces=%s;rules=%s",
		inline, spec.RuleSet, strings.Join(ifaces, ","), ruleFingerprint(base, files))
	if c.running && c.activeKey == key {
		return nil
	}
	if _, err := WriteConfig(opts); err != nil {
		c.stopForInvalidLocked()
		return err
	}
	c.stopLocked()
	root := c.Root
	if root == nil {
		root = ctx
	}
	if root == nil {
		root = context.Background()
	}
	childCtx, cancel := context.WithCancel(root)
	done := make(chan struct{})
	rt := &Runtime{
		Bin:          c.Bin,
		Args:         args,
		WorkDir:      c.WorkDir,
		OnAlert:      c.OnAlert,
		Logf:         c.Logf,
		Stdout:       c.Stdout,
		Stderr:       c.Stderr,
		RestartDelay: c.RestartDelay,
	}
	c.cancel = cancel
	c.done = done
	c.running = true
	c.activeKey = key
	if inline {
		c.active = fmt.Sprintf("inline NFQUEUE queue %d", QueueNum)
		c.logf("ids-ips: starting Suricata in %s (fail-open)", c.active)
	} else {
		c.active = fmt.Sprintf("passive on %s", strings.Join(ifaces, ","))
		c.logf("ids-ips: starting Suricata in %s (ruleSet %s)", c.active, spec.RuleSet)
	}
	go func() {
		defer close(done)
		if err := rt.Run(childCtx); err != nil && !errors.Is(err, context.Canceled) {
			c.logf("ids-ips runtime: %v", err)
		}
	}()
	return nil
}

// stopForInvalidLocked stops an old analyzer when the desired configuration cannot be prepared; an analyzer with
// stale settings must not keep running under a changed ruleset.
func (c *Controller) stopForInvalidLocked() {
	if c.running {
		c.stopLocked()
		c.active = ""
	}
	c.activeKey = ""
}
