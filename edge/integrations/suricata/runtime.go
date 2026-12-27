//go:build suricata

package suricata

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"nginxions/edge/internal/alerts"
)

// Runtime supervises the Suricata process and tails its EVE JSON output. If Suricata crashes it is restarted with
// capped exponential backoff; the base nftables policy stays active regardless, and inline NFQUEUE uses `bypass`.
type Runtime struct {
	Bin          string
	Args         []string
	WorkDir      string
	OnAlert      func(alerts.Alert)
	Logf         func(format string, args ...any)
	Stdout       io.Writer
	Stderr       io.Writer
	RestartDelay time.Duration

	wg sync.WaitGroup
}

func (r *Runtime) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

// Run tails EVE JSON and supervises Suricata until ctx is cancelled.
func (r *Runtime) Run(ctx context.Context) error {
	if r.Bin == "" {
		r.Bin = "suricata"
	}
	if r.WorkDir == "" {
		return os.ErrInvalid
	}
	tailer := &Tailer{Path: EVEPath(r.WorkDir), OnAlert: r.OnAlert}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := tailer.Run(ctx); err != nil && ctx.Err() == nil {
			r.logf("ids eve tailer stopped: %v", err)
		}
	}()
	defer r.wg.Wait()

	stdout, stderr := r.Stdout, r.Stderr
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	initial := r.RestartDelay
	if initial <= 0 {
		initial = 2 * time.Second
	}
	const maxDelay = 30 * time.Second
	delay := initial
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start := time.Now()
		cmd := exec.CommandContext(ctx, r.Bin, r.Args...)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		err := cmd.Run()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(start) > time.Minute {
			delay = initial
		}
		r.logf("suricata exited (%v), restarting in %s", err, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
}
