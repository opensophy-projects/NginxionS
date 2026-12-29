//go:build suricata

package suricata

import (
	"context"
	coralerts "nginxions/edge/internal/alerts"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func waitAlert(t *testing.T, ch <-chan coralerts.Alert, timeout time.Duration) coralerts.Alert {
	t.Helper()
	select {
	case a := <-ch:
		return a
	case <-time.After(timeout):
		t.Fatal("timed out waiting for EVE alert")
		return coralerts.Alert{}
	}
}

func TestTailerSkipsExistingThenFollowsAppendsAndPartialLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.json")
	if err := os.WriteFile(path, []byte(sampleAlertLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan coralerts.Alert, 16)
	tailer := &Tailer{Path: path, PollInterval: 20 * time.Millisecond, OnAlert: func(a coralerts.Alert) { alerts <- a }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tailer.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)
	select {
	case a := <-alerts:
		t.Fatalf("existing alert must not be replayed: %+v", a)
	default:
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(sampleAlertLine + "\n"); err != nil {
		t.Fatal(err)
	}
	a := waitAlert(t, alerts, 2*time.Second)
	if a.SrcIP != "203.0.113.9" || a.SignatureID != 9000001 {
		t.Fatalf("unexpected alert: %+v", a)
	}

	// Partial write must not emit until the newline arrives.
	half := len(sampleAlertLine) / 2
	if _, err := f.WriteString(sampleAlertLine[:half]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case a := <-alerts:
		t.Fatalf("partial line must not be emitted: %+v", a)
	default:
	}
	if _, err := f.WriteString(sampleAlertLine[half:] + "\n"); err != nil {
		t.Fatal(err)
	}
	waitAlert(t, alerts, 2*time.Second)

	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("tailer must return context error on cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tailer did not stop")
	}
}

func TestTailerRotationTruncationAndOversizedLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.json")
	alerts := make(chan coralerts.Alert, 16)
	tailer := &Tailer{Path: path, PollInterval: 20 * time.Millisecond, MaxLineBytes: 1024, OnAlert: func(a coralerts.Alert) { alerts <- a }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tailer.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(100 * time.Millisecond) // file does not exist yet

	// Oversized line is skipped, the following valid line is still parsed.
	huge := `{"event_type":"alert","padding":"` + strings.Repeat("x", 2048) + `"}`
	if err := os.WriteFile(path, []byte(huge+"\n"+sampleAlertLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := waitAlert(t, alerts, 2*time.Second)
	if a.SignatureID != 9000001 {
		t.Fatalf("unexpected alert after oversized line: %+v", a)
	}

	// Rotation: rename old file and write a new one from offset 0.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(path, []byte(sampleAlertLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitAlert(t, alerts, 2*time.Second)

	// Truncation in place: smaller file must be read from the beginning again.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(sampleAlertLine + "\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	waitAlert(t, alerts, 2*time.Second)
}

func TestRuntimeRestartsSuricataAndTailsEVE(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-suricata.sh")
	body := "#!/bin/sh\n" +
		"while [ $# -gt 0 ]; do if [ \"$1\" = \"-l\" ]; then out=\"$2\"; shift 2; else shift; fi; done\n" +
		"cat >> \"$out/eve.json\" <<'EOF'\n" + sampleAlertLine + "\nEOF\n" +
		"exit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan coralerts.Alert, 16)
	var logs []string
	rt := &Runtime{
		Bin:          script,
		Args:         []string{"-l", dir},
		WorkDir:      dir,
		RestartDelay: 30 * time.Millisecond,
		OnAlert:      func(a coralerts.Alert) { alerts <- a },
		Logf:         func(format string, args ...any) { logs = append(logs, format) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()

	waitAlert(t, alerts, 3*time.Second)
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("runtime must return context error, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runtime did not stop after cancel")
	}
}
