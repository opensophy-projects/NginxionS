package state

import (
	"context"
	"strings"
	"testing"
	"time"

	"nginxions/edge/internal/config"
)

type fakeEnforcer struct {
	applied []string
	banned  map[string]bool
	fail    bool
}

func (f *fakeEnforcer) Validate(_ context.Context, _ string) error {
	if f.fail {
		return errFake
	}
	return nil
}
func (f *fakeEnforcer) Apply(_ context.Context, ruleset string) error {
	if f.fail {
		return errFake
	}
	f.applied = append(f.applied, ruleset)
	return nil
}
func (f *fakeEnforcer) Status(_ context.Context) (string, error) { return "", nil }
func (f *fakeEnforcer) Ban(_ context.Context, ip string, _ time.Duration) error {
	if f.fail {
		return errFake
	}
	if f.banned == nil {
		f.banned = map[string]bool{}
	}
	f.banned[ip] = true
	return nil
}
func (f *fakeEnforcer) Unban(_ context.Context, ip string) error {
	if f.fail {
		return errFake
	}
	delete(f.banned, ip)
	return nil
}

type fakeError string

func (e fakeError) Error() string { return string(e) }

const errFake = fakeError("boom")

func configWith(l3, l4 string) config.File {
	return config.File{Version: 1, Profile: "edge", Packs: map[string]config.Module{
		"l3-guard": {Mode: l3},
		"l4-flow":  {Mode: l4},
	}}
}

func TestApplyConfirmRollback(t *testing.T) {
	e := &fakeEnforcer{}
	m := New(t.TempDir(), e, 30*time.Second)
	ctx := context.Background()

	first, until, err := m.Apply(ctx, configWith("prevent", "prevent"))
	if err != nil {
		t.Fatal(err)
	}
	if until == nil || len(e.applied) != 1 {
		t.Fatalf("apply did not apply/pend: %+v %d", until, len(e.applied))
	}
	st, err := m.Status()
	if err != nil || st.Pending == nil || st.Current != nil {
		t.Fatalf("unexpected status after apply: %+v %v", st, err)
	}
	if err := m.Confirm(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = m.Status()
	if st.Current == nil || st.Current.Revision != first.Revision || st.Pending != nil {
		t.Fatalf("confirm failed: %+v", st)
	}

	second, _, err := m.Apply(ctx, configWith("learn", "learn"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = m.Status()
	if st.Current == nil || st.Current.Revision != first.Revision || st.Current.Revision == second.Revision {
		t.Fatalf("rollback did not restore first: %+v", st)
	}
}

func TestExpiryRollsBackPending(t *testing.T) {
	e := &fakeEnforcer{}
	m := New(t.TempDir(), e, 10*time.Second)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return now }
	ctx := context.Background()
	_, until, err := m.Apply(ctx, configWith("prevent", "prevent"))
	if err != nil {
		t.Fatal(err)
	}
	if until == nil {
		t.Fatal("expected pending deadline")
	}
	now = now.Add(11 * time.Second)
	expired, err := m.ExpirePending(ctx)
	if err != nil || !expired {
		t.Fatalf("expected expiry rollback: %v %v", expired, err)
	}
	if len(e.applied) != 2 {
		t.Fatalf("rollback was not applied: %d", len(e.applied))
	}
	st, _ := m.Status()
	if st.Pending != nil || st.Current != nil {
		t.Fatalf("pending should be cleared: %+v", st)
	}
}

func TestBansApplyAndExpire(t *testing.T) {
	e := &fakeEnforcer{}
	m := New(t.TempDir(), e, time.Second)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return now }
	ctx := context.Background()
	if _, err := m.AddBan(ctx, "192.0.2.10", time.Minute, "l7-waap"); err != nil {
		t.Fatal(err)
	}
	if !e.banned["192.0.2.10"] {
		t.Fatal("ban was not pushed to enforcer")
	}
	st, _ := m.Status()
	if _, ok := st.Bans["192.0.2.10"]; !ok {
		t.Fatal("ban not stored")
	}
	if _, err := m.AddBan(ctx, "not-an-ip", time.Minute, "x"); err == nil {
		t.Fatal("invalid IP must be rejected")
	}
	if _, err := m.AddBan(ctx, "203.0.113.0/24", time.Minute, "crowdsec:test"); err != nil {
		t.Fatalf("CIDR ban must be accepted: %v", err)
	}
	if st, _ := m.Status(); st.Bans["203.0.113.0/24"].Reason != "crowdsec:test" {
		t.Fatalf("CIDR ban not stored: %+v", st.Bans)
	}
	if err := m.RemoveBan(ctx, "203.0.113.0/24"); err != nil {
		t.Fatalf("CIDR unban failed: %v", err)
	}
	now = now.Add(2 * time.Minute)
	removed, err := m.ExpireBans(ctx)
	if err != nil || removed != 1 {
		t.Fatalf("expire bans: %d %v", removed, err)
	}
	if e.banned["192.0.2.10"] {
		t.Fatal("expired ban was not removed from enforcer")
	}
	if _, err := m.AddBan(ctx, "192.0.2.11", time.Minute, "manual"); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveBan(ctx, "192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveBan(ctx, "192.0.2.11"); err == nil {
		t.Fatal("removing a missing ban must fail")
	}
}

func TestApplyReSyncsActiveBans(t *testing.T) {
	e := &fakeEnforcer{}
	m := New(t.TempDir(), e, time.Minute)
	ctx := context.Background()
	if _, err := m.AddBan(ctx, "192.0.2.20", time.Minute, "l7-waap"); err != nil {
		t.Fatal(err)
	}
	// Simulate nftables table recreation wiping the banned_v4 set.
	e.banned = map[string]bool{}
	if _, _, err := m.Apply(ctx, configWith("off", "prevent")); err != nil {
		t.Fatal(err)
	}
	if !e.banned["192.0.2.20"] {
		t.Fatal("active ban must be re-pushed after managed tables are recreated")
	}
	if err := m.Confirm(ctx); err != nil {
		t.Fatal(err)
	}
	e.banned = map[string]bool{}
	if err := m.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	last := e.applied[len(e.applied)-1]
	for _, name := range []string{"nginxions_l3", "nginxions_l4", "nginxions_fwd"} {
		if !strings.Contains(last, "delete table inet "+name) || strings.Contains(last, "table inet "+name+" {") {
			t.Fatalf("rollback with no previous revision must clear %s:\n%s", name, last)
		}
	}
}

func TestReconcileRollsBackPendingOnRestart(t *testing.T) {
	dir := t.TempDir()
	e := &fakeEnforcer{}
	m := New(dir, e, time.Minute)
	ctx := context.Background()
	if _, _, err := m.Apply(ctx, configWith("prevent", "prevent")); err != nil {
		t.Fatal(err)
	}

	// Simulate a daemon restart while the applied ruleset is still unconfirmed.
	e2 := &fakeEnforcer{}
	m2 := New(dir, e2, time.Minute)
	if err := m2.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := m2.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Pending != nil || st.Current != nil {
		t.Fatalf("unconfirmed pending must be rolled back on restart: %+v", st)
	}
	if len(e2.applied) != 1 || !strings.Contains(e2.applied[0], "delete table inet nginxions_l4") {
		t.Fatalf("restart reconcile must clear managed tables, applied: %v", e2.applied)
	}
	if last := st.History[len(st.History)-1]; last.Action != "restart-rollback" {
		t.Fatalf("expected restart-rollback history entry, got %+v", last)
	}
}

func TestReconcileReappliesCurrentAndBans(t *testing.T) {
	dir := t.TempDir()
	e := &fakeEnforcer{}
	m := New(dir, e, time.Minute)
	ctx := context.Background()
	if _, _, err := m.Apply(ctx, configWith("off", "prevent")); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddBan(ctx, "192.0.2.30", time.Minute, "l7-waap"); err != nil {
		t.Fatal(err)
	}

	// Simulate reboot: kernel tables and ban set are gone, state.json still has Current and the ban.
	e2 := &fakeEnforcer{}
	m2 := New(dir, e2, time.Minute)
	if err := m2.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e2.applied) != 1 || !strings.Contains(e2.applied[0], "table inet nginxions_l4") {
		t.Fatalf("current ruleset must be re-applied on restart: %v", e2.applied)
	}
	if !e2.banned["192.0.2.30"] {
		t.Fatal("active ban must be restored into the kernel set on restart")
	}
	st, _ := m2.Status()
	if st.Current == nil || st.Pending != nil {
		t.Fatalf("unexpected state after reconcile: %+v", st)
	}
}

func TestEnforcerFailureKeepsPendingClear(t *testing.T) {
	e := &fakeEnforcer{fail: true}
	m := New(t.TempDir(), e, time.Second)
	if _, _, err := m.Apply(context.Background(), configWith("prevent", "prevent")); err == nil {
		t.Fatal("expected enforcer failure")
	}
	st, _ := m.Status()
	if st.Pending != nil {
		t.Fatalf("failed apply must not leave pending: %+v", st)
	}
	if st.LastError == "" {
		t.Fatal("failure must be recorded")
	}
}
