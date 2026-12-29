package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nginxions/edge/internal/alerts"
	"nginxions/edge/internal/config"
	"nginxions/edge/internal/detect"
	"nginxions/edge/internal/plan"
	"nginxions/edge/internal/state"
)

type okEnforcer struct{}

func (okEnforcer) Validate(context.Context, string) error           { return nil }
func (okEnforcer) Apply(context.Context, string) error              { return nil }
func (okEnforcer) Status(context.Context) (string, error)           { return "", nil }
func (okEnforcer) Ban(context.Context, string, time.Duration) error { return nil }
func (okEnforcer) Unban(context.Context, string) error              { return nil }

func TestApplyConfirmRollbackHTTP(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "modules.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":1,"profile":"edge","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":30000}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := state.New(t.TempDir(), okEnforcer{}, time.Minute)
	s := &Server{ConfigPath: cfgPath, Manager: m}
	h := s.Handler()

	req := httptest.NewRequest("POST", "/apply", strings.NewReader(""))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("POST", "/confirm", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/status", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var st state.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Current == nil || !strings.Contains(st.Current.Nftables, "limit rate over 30000/second") {
		t.Fatalf("unexpected status: %s", rec.Body.String())
	}
}

func TestMetricsEndpoint(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "modules.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":1,"packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":100}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := state.New(t.TempDir(), okEnforcer{}, time.Minute)
	s := &Server{ConfigPath: cfgPath, Manager: m}
	h := s.Handler()
	req := httptest.NewRequest("POST", "/apply", strings.NewReader(""))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := m.AddBan(req.Context(), "203.0.113.7", time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", "/metrics", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{
		"nginxions_edge_current_ruleset 0",
		"nginxions_edge_pending_ruleset 1",
		"nginxions_edge_drops_enabled 0",
		"nginxions_edge_bans_active 1",
		"nginxions_edge_last_error 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}
}

func TestNetworkForwardPolicyHTTP(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "modules.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":1,"profile":"edge","packs":{"l3-guard":{"mode":"monitor"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	netPath := filepath.Join(dir, "network.json")
	netCfg := `{"mode":"prevent","defaultAction":"drop","zones":{"wan":{"interfaces":["eth0"]},"lan":{"interfaces":["eth1"]}},"rules":[{"name":"web","from":"wan","to":"lan","protocol":"tcp","ports":["443"],"action":"accept"}]}`
	if err := os.WriteFile(netPath, []byte(netCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	m := state.New(t.TempDir(), okEnforcer{}, time.Minute)
	s := &Server{ConfigPath: cfgPath, NetworkConfigPath: netPath, Manager: m}
	h := s.Handler()

	req := httptest.NewRequest("GET", "/plan", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "nginxions_fwd") || !strings.Contains(rec.Body.String(), `iifname { \"eth0\" } oifname { \"eth1\" }`) {
		t.Fatalf("plan: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest("POST", "/apply", strings.NewReader(""))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	st, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Pending == nil || st.Pending.NetworkMode != "prevent" || !st.Pending.Drops {
		t.Fatalf("pending ruleset missing forward policy: %+v", st.Pending)
	}

	if err := os.WriteFile(netPath, []byte(`{"mode":"prevent","zones":{"wan":{"interfaces":["eth0"]}},"rules":[{"from":"wan","to":"nope","protocol":"any","action":"accept"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("POST", "/apply", strings.NewReader(""))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid network config should fail with 400: %d %s", rec.Code, rec.Body.String())
	}
}

func TestHandleAlertRespectsModeAndBansInPrevent(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "modules.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":1,"profile":"edge","packs":{"l4-flow":{"mode":"prevent","settings":{"banDurationMinutes":5}},"ids-ips":{"mode":"prevent"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	m := state.New(t.TempDir(), okEnforcer{}, time.Minute)
	s := &Server{ConfigPath: cfgPath, Manager: m, Detector: detect.New(cfg.L4Flow())}
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	alert := alerts.Alert{Time: now, SrcIP: "203.0.113.7", DestIP: "198.51.100.1", DestPort: 80, Proto: "tcp", Signature: "ET TEST", SignatureID: 42, Severity: 1, Action: "allowed"}

	s.SetAlertPolicy(config.IDS{Mode: "monitor", RuleSet: "et-open"})
	d, ban, err := s.HandleAlert(ctx, alert)
	if err != nil || d.Action != "alert" || ban != nil {
		t.Fatalf("monitor alert: d=%+v ban=%v err=%v", d, ban, err)
	}
	if st, _ := m.Status(); len(st.Bans) != 0 {
		t.Fatalf("monitor must not ban: %+v", st.Bans)
	}

	s.SetAlertPolicy(config.IDS{Mode: "prevent", RuleSet: "et-open"})
	d, ban, err = s.HandleAlert(ctx, alert)
	if err != nil || d.Action != "block" || ban == nil || ban.IP != "203.0.113.7" {
		t.Fatalf("prevent should ban: d=%+v ban=%v err=%v", d, ban, err)
	}
	if ban.Reason != "IDS/ids:ET TEST" || ban.ExpiresAt.Sub(ban.AddedAt) != 5*time.Minute {
		t.Fatalf("unexpected ban: %+v", ban)
	}
	// Second alert for an already banned IP must not re-add/extend the ban.
	if _, ban2, err := s.HandleAlert(ctx, alert); err != nil || ban2 != nil {
		t.Fatalf("already banned IP must be skipped: %v %v", ban2, err)
	}
	low := alert
	low.SrcIP = "203.0.113.8"
	low.Severity = 3
	if d, ban3, err := s.HandleAlert(ctx, low); err != nil || d.Action != "alert" || ban3 != nil {
		t.Fatalf("low-severity alert must not ban: %+v %v %v", d, ban3, err)
	}
}

func TestRulesetHookTracksApplyRollbackAndPending(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "modules.json")
	writeModules := func(idsMode string) {
		t.Helper()
		body := `{"version":1,"profile":"edge","packs":{"l4-flow":{"mode":"prevent"},"ids-ips":{"mode":"` + idsMode + `"}}}`
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeModules("prevent")
	m := state.New(t.TempDir(), okEnforcer{}, time.Minute)
	s := &Server{ConfigPath: cfgPath, NetworkConfigPath: filepath.Join(dir, "no-network.json"), Manager: m}
	var hooks []string
	s.OnRuleset = func(_ context.Context, rs *plan.Ruleset) {
		if rs == nil || rs.IDS == nil {
			hooks = append(hooks, "nil")
			return
		}
		hooks = append(hooks, rs.IDS.Mode)
	}
	h := s.Handler()
	call := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := call("POST", "/apply"); rec.Code != http.StatusAccepted {
		t.Fatalf("apply rev1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("POST", "/confirm"); rec.Code != http.StatusOK {
		t.Fatalf("confirm rev1: %d %s", rec.Code, rec.Body.String())
	}

	writeModules("monitor")
	if rec := call("POST", "/apply"); rec.Code != http.StatusAccepted {
		t.Fatalf("apply rev2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("POST", "/rollback-pending"); rec.Code != http.StatusOK {
		t.Fatalf("rollback-pending: %d %s", rec.Code, rec.Body.String())
	}
	if got := s.alertPolicy().Mode; got != "prevent" {
		t.Fatalf("IDS policy must roll back to prevent, got %q", got)
	}
	if rec := call("POST", "/apply"); rec.Code != http.StatusAccepted {
		t.Fatalf("apply rev2 again: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("POST", "/confirm"); rec.Code != http.StatusOK {
		t.Fatalf("confirm rev2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("POST", "/rollback"); rec.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body.String())
	}
	if got := s.alertPolicy().Mode; got != "prevent" {
		t.Fatalf("IDS policy must be restored to rev1 prevent, got %q", got)
	}
	if rec := call("POST", "/rollback"); rec.Code != http.StatusOK {
		t.Fatalf("rollback to empty: %d %s", rec.Code, rec.Body.String())
	}
	if got := s.alertPolicy().Mode; got != "" {
		t.Fatalf("IDS policy must be off after rollback to no ruleset, got %q", got)
	}
	want := []string{"prevent", "monitor", "prevent", "monitor", "prevent", "nil"}
	if strings.Join(hooks, ",") != strings.Join(want, ",") {
		t.Fatalf("unexpected OnRuleset sequence: got %v want %v", hooks, want)
	}
}

func TestL4ObservePreventCreatesBan(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "modules.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":1,"packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1,"banDurationMinutes":5}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := state.New(t.TempDir(), okEnforcer{}, time.Minute)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ConfigPath: cfgPath, Manager: m, Detector: detect.New(cfg.L4Flow())}
	h := s.Handler()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var last *httptest.ResponseRecorder
	for i := 0; i < 2; i++ {
		body := `{"time":"` + now.Add(time.Duration(i)*10*time.Millisecond).Format(time.RFC3339) + `","srcIp":"203.0.113.9","dstPort":443,"syn":true,"newConnection":true}`
		req := httptest.NewRequest("POST", "/l4/observe", strings.NewReader(body))
		last = httptest.NewRecorder()
		h.ServeHTTP(last, req)
	}
	if last.Code != http.StatusOK || !strings.Contains(last.Body.String(), "syn_flood") || !strings.Contains(last.Body.String(), "203.0.113.9") {
		t.Fatalf("observe: %d %s", last.Code, last.Body.String())
	}
	st, _ := m.Status()
	if _, ok := st.Bans["203.0.113.9"]; !ok {
		t.Fatalf("ban was not created: %+v", st)
	}
}
