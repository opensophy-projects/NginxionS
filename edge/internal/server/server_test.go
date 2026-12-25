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

	"nginxions/edge/internal/config"
	"nginxions/edge/internal/detect"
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
