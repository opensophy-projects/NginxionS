package state

import (
	"context"
	"testing"
	"time"

	"nginxions/edge/internal/config"
)

type fakeEnforcer struct {
	applied []string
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
