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
