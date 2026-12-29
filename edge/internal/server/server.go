package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"nginxions/edge/internal/alerts"
	"nginxions/edge/internal/config"
	"nginxions/edge/internal/detect"
	"nginxions/edge/internal/network"
	"nginxions/edge/internal/plan"
	"nginxions/edge/internal/state"
)

type Server struct {
	ConfigPath        string
	NetworkConfigPath string
	Manager           *state.Manager
	Detector          *detect.Observer

	idsMu    sync.RWMutex
	alertCfg config.IDS
	// OnRuleset is called after the active ruleset changes (apply, rollback, pending rollback/expiry) so the host
	// runtime can reconcile the Suricata analyzer; nil means IDS runtime management is not wired.
	OnRuleset func(ctx context.Context, rs *plan.Ruleset)
}

// SetAlertPolicy updates the alert policy used for L7/L3-L7 detections (called on startup and apply/rollback).
func (s *Server) SetAlertPolicy(cfg config.IDS) {
	s.idsMu.Lock()
	defer s.idsMu.Unlock()
	s.alertCfg = cfg
}

func (s *Server) alertPolicy() config.IDS {
	s.idsMu.RLock()
	defer s.idsMu.RUnlock()
	return s.alertCfg
}

// notifyRuleset aligns the IDS alert policy with the effective ruleset and notifies the runtime hook.
func (s *Server) notifyRuleset(ctx context.Context, rs *plan.Ruleset) {
	if rs != nil && rs.IDS != nil {
		s.SetAlertPolicy(config.IDS{Mode: rs.IDS.Mode, Inline: rs.IDS.Inline, RuleSet: rs.IDS.RuleSet})
	} else {
		s.SetAlertPolicy(config.IDS{})
	}
	if s.OnRuleset != nil {
		s.OnRuleset(ctx, rs)
	}
}

func (s *Server) notifyCurrentRuleset(ctx context.Context) {
	st, err := s.Manager.Status()
	if err != nil {
		return
	}
	s.notifyRuleset(ctx, st.Current)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /status", s.status)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /plan", s.getPlan)
	mux.HandleFunc("POST /apply", s.apply)
	mux.HandleFunc("POST /confirm", s.confirm)
	mux.HandleFunc("POST /rollback", s.rollback)
	mux.HandleFunc("POST /rollback-pending", s.rollbackPending)
	mux.HandleFunc("GET /bans", s.listBans)
	mux.HandleFunc("POST /bans", s.addBan)
	mux.HandleFunc("DELETE /bans/{ip}", s.removeBan)
	mux.HandleFunc("POST /l4/observe", s.l4Observe)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": status, "message": err.Error()}})
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	st, err := s.Manager.Status()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// metrics exposes a small Prometheus text endpoint on the local control socket for monitoring agents.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	st, err := s.Manager.Status()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	now := time.Now().UTC()
	if s.Manager.Now != nil {
		now = s.Manager.Now()
	}
	activeBans := 0
	for _, b := range st.Bans {
		if b.ExpiresAt.After(now) {
			activeBans++
		}
	}
	current, drops, pending, lastError := 0, 0, 0, 0
	if st.Current != nil {
		current = 1
		if st.Current.Drops {
			drops = 1
		}
	}
	if st.Pending != nil {
		pending = 1
	}
	if st.LastError != "" {
		lastError = 1
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w,
		"# HELP nginxions_edge_current_ruleset 1 if a confirmed ruleset is active.\n"+
			"# TYPE nginxions_edge_current_ruleset gauge\n"+
			"nginxions_edge_current_ruleset %d\n"+
			"# HELP nginxions_edge_pending_ruleset 1 if a ruleset is awaiting confirmation.\n"+
			"# TYPE nginxions_edge_pending_ruleset gauge\n"+
			"nginxions_edge_pending_ruleset %d\n"+
			"# HELP nginxions_edge_drops_enabled 1 if the active ruleset contains drop verdicts.\n"+
			"# TYPE nginxions_edge_drops_enabled gauge\n"+
			"nginxions_edge_drops_enabled %d\n"+
			"# HELP nginxions_edge_bans_active Number of unexpired IP bans.\n"+
			"# TYPE nginxions_edge_bans_active gauge\n"+
			"nginxions_edge_bans_active %d\n"+
			"# HELP nginxions_edge_history_entries Number of retained audit entries.\n"+
			"# TYPE nginxions_edge_history_entries gauge\n"+
			"nginxions_edge_history_entries %d\n"+
			"# HELP nginxions_edge_last_error 1 if the last apply/reconcile failed.\n"+
			"# TYPE nginxions_edge_last_error gauge\n"+
			"nginxions_edge_last_error %d\n",
		current, pending, drops, activeBans, len(st.History), lastError)
}

func (s *Server) loadPlan() (config.File, plan.Ruleset, error) {
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return config.File{}, plan.Ruleset{}, err
	}
	netCfg, err := network.Load(s.NetworkConfigPath)
	if err != nil {
		return config.File{}, plan.Ruleset{}, err
	}
	return cfg, plan.BuildWithNetwork(cfg, netCfg), nil
}

func (s *Server) getPlan(w http.ResponseWriter, _ *http.Request) {
	_, p, err := s.loadPlan()
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) apply(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	netCfg, err := network.Load(s.NetworkConfigPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	p, until, err := s.Manager.ApplyPlan(r.Context(), plan.BuildWithNetwork(cfg, netCfg))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if s.Detector != nil {
		s.Detector.SetConfig(cfg.L4Flow())
	}
	s.notifyRuleset(r.Context(), p)
	writeJSON(w, http.StatusAccepted, map[string]any{"ruleset": p, "pendingUntil": until})
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	if err := s.Manager.Confirm(r.Context()); err != nil {
		code := http.StatusConflict
		if !errors.Is(err, state.ErrNoPending) {
			code = http.StatusInternalServerError
		}
		writeError(w, code, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	if err := s.Manager.Rollback(r.Context()); err != nil {
		code := http.StatusConflict
		if !errors.Is(err, state.ErrNoHistory) {
			code = http.StatusInternalServerError
		}
		writeError(w, code, err)
		return
	}
	s.notifyCurrentRuleset(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) rollbackPending(w http.ResponseWriter, r *http.Request) {
	if err := s.Manager.RollbackPending(r.Context()); err != nil {
		code := http.StatusConflict
		if !errors.Is(err, state.ErrNoPending) {
			code = http.StatusInternalServerError
		}
		writeError(w, code, err)
		return
	}
	s.notifyCurrentRuleset(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type banRequest struct {
	IP         string `json:"ip"`
	TTLSeconds int    `json:"ttlSeconds"`
	Reason     string `json:"reason"`
}

func (s *Server) listBans(w http.ResponseWriter, _ *http.Request) {
	st, err := s.Manager.Status()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if st.Bans == nil {
		st.Bans = map[string]state.Ban{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"bans": st.Bans})
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request) {
	var req banRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.TTLSeconds <= 0 {
		writeError(w, http.StatusBadRequest, errors.New("ttlSeconds must be positive"))
		return
	}
	ban, err := s.Manager.AddBan(r.Context(), req.IP, time.Duration(req.TTLSeconds)*time.Second, req.Reason)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, ban)
}

func (s *Server) removeBan(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if err := s.Manager.RemoveBan(r.Context(), ip); err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// applyDetections enforces prevent-mode detections as source bans, skipping invalid entities and IPs that
// already have an unexpired ban.
func (s *Server) applyDetections(ctx context.Context, detections []detect.Detection) ([]state.Ban, error) {
	bans := []state.Ban{}
	for _, d := range detections {
		if d.Action != "block" || d.TTLSeconds <= 0 {
			continue
		}
		if net.ParseIP(d.Entity) == nil || s.Manager.HasActiveBan(d.Entity) {
			continue
		}
		ban, err := s.Manager.AddBan(ctx, d.Entity, time.Duration(d.TTLSeconds)*time.Second, d.Layer+"/"+d.Attack)
		if err != nil {
			return bans, err
		}
		bans = append(bans, ban)
	}
	return bans, nil
}

// HandleL4 runs the L4 detector for one flow event and promotes prevent-mode detections to bans.
// It is shared by POST /l4/observe (external collectors) and the built-in AF_PACKET capture loop.
func (s *Server) HandleL4(ctx context.Context, ev detect.Event) ([]detect.Detection, []state.Ban, error) {
	if s.Detector == nil {
		return nil, nil, errors.New("l4 detector is not configured")
	}
	detections := s.Detector.Observe(ev)
	bans, err := s.applyDetections(ctx, detections)
	return detections, bans, err
}

// HandleAlert maps one normalized L7 network alert through the alert policy and enforces a ban in prevent mode.
func (s *Server) HandleAlert(ctx context.Context, alert alerts.Alert) (detect.Detection, *state.Ban, error) {
	cfg := s.alertPolicy()
	var l4 config.L4Flow
	if s.Detector != nil {
		l4 = s.Detector.Config()
	}
	d, ok := alerts.Decide(cfg.Mode, l4, alert, time.Now().UTC())
	if !ok {
		return detect.Detection{}, nil, nil
	}
	bans, err := s.applyDetections(ctx, []detect.Detection{d})
	if err != nil {
		return d, nil, err
	}
	if len(bans) > 0 {
		return d, &bans[0], nil
	}
	return d, nil, nil
}

func (s *Server) l4Observe(w http.ResponseWriter, r *http.Request) {
	var ev detect.Event
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	detections, bans, err := s.HandleL4(r.Context(), ev)
	if err != nil {
		if s.Detector == nil {
			writeError(w, http.StatusServiceUnavailable, err)
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"detections": detections, "bans": bans})
}

// Run implements the background reconciliation timer: unconfirmed rules and expired bans are rolled back.
func (s *Server) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if expired, err := s.Manager.ExpirePending(ctx); err != nil && !errors.Is(err, context.Canceled) {
				// the state manager records LastError; keep the daemon running
				_ = err
			} else if expired {
				s.notifyCurrentRuleset(ctx)
			}
			if _, err := s.Manager.ExpireBans(ctx); err != nil && !errors.Is(err, context.Canceled) {
				_ = err
			}
		}
	}
}
