// Package state implements the transactional apply/confirm/rollback state machine of nginxions-edge.
//
// Every change is written to state.json atomically (0600). An applied ruleset stays Pending until Confirm; if
// Confirm does not arrive before PendingUntil (or the daemon restarts/reconciles) the previous Current ruleset is
// applied again. This is the local recovery path: it does not depend on the GUI, Manager or network access.
package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"nginxions/edge/internal/config"
	"nginxions/edge/internal/enforcer"
	"nginxions/edge/internal/plan"
)

var (
	ErrNoPending = errors.New("no pending ruleset to confirm or expire")
	ErrNoHistory = errors.New("no previous ruleset to roll back to")
)

type Entry struct {
	At       time.Time `json:"at"`
	Action   string    `json:"action"`
	Revision string    `json:"revision,omitempty"`
}

type State struct {
	Current       *plan.Ruleset `json:"current,omitempty"`
	Previous      *plan.Ruleset `json:"previous,omitempty"`
	Pending       *plan.Ruleset `json:"pending,omitempty"`
	PendingUntil  *time.Time    `json:"pendingUntil,omitempty"`
	UpdatedAt     time.Time     `json:"updatedAt"`
	ConfirmedAt   *time.Time    `json:"confirmedAt,omitempty"`
	History       []Entry       `json:"history,omitempty"`
	LastError     string        `json:"lastError,omitempty"`
	ConfigProfile string        `json:"configProfile,omitempty"`
}

type Status struct {
	Current      *plan.Ruleset `json:"current,omitempty"`
	Previous     *plan.Ruleset `json:"previous,omitempty"`
	Pending      *plan.Ruleset `json:"pending,omitempty"`
	PendingUntil *time.Time    `json:"pendingUntil,omitempty"`
	UpdatedAt    time.Time     `json:"updatedAt"`
	LastError    string        `json:"lastError,omitempty"`
	History      []Entry       `json:"history,omitempty"`
}

type Manager struct {
	Dir           string
	Enforcer      enforcer.Enforcer
	ConfirmWindow time.Duration
	Now           func() time.Time

	mu sync.Mutex
}

func New(dir string, e enforcer.Enforcer, confirmWindow time.Duration) *Manager {
	if confirmWindow <= 0 {
		confirmWindow = 30 * time.Second
	}
	return &Manager{
		Dir:           dir,
		Enforcer:      e,
		ConfirmWindow: confirmWindow,
		Now:           func() time.Time { return time.Now().UTC() },
	}
}

func (m *Manager) path() string { return filepath.Join(m.Dir, "state.json") }

func (m *Manager) load() (State, error) {
	data, err := os.ReadFile(m.path())
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", m.path(), err)
	}
	return s, nil
}

func (m *Manager) save(s State) error {
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", m.path(), os.Getpid())
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path())
}

func (m *Manager) logEntry(s *State, action, revision string) {
	s.History = append(s.History, Entry{At: m.Now(), Action: action, Revision: revision})
	if len(s.History) > 100 {
		s.History = s.History[len(s.History)-100:]
	}
}

func currentNft(s State) string {
	if s.Current == nil {
		return "# nginxions-edge: no active ruleset\n"
	}
	return s.Current.Nftables
}

func (m *Manager) applyLocked(ctx context.Context, s *State, ruleset string) error {
	if err := m.Enforcer.Validate(ctx, ruleset); err != nil {
		s.LastError = err.Error()
		return err
	}
	if err := m.Enforcer.Apply(ctx, ruleset); err != nil {
		s.LastError = err.Error()
		return err
	}
	s.LastError = ""
	return nil
}

func (m *Manager) ConfiguredPlan(cfg config.File) plan.Ruleset { return plan.Build(cfg) }

// Apply validates and applies a new ruleset and leaves it Pending until Confirm or Rollback.
// If the new ruleset is identical to Current, it is confirmed immediately.
func (m *Manager) Apply(ctx context.Context, cfg config.File) (*plan.Ruleset, *time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return nil, nil, err
	}
	next := plan.Build(cfg)
	if s.Current != nil && s.Current.Revision == next.Revision && s.Pending == nil {
		return s.Current, nil, nil
	}
	if err := m.applyLocked(ctx, &s, next.Nftables); err != nil {
		_ = m.save(s)
		return nil, nil, err
	}
	until := m.Now().Add(m.ConfirmWindow)
	s.Pending = &next
	s.PendingUntil = &until
	s.UpdatedAt = m.Now()
	s.ConfigProfile = cfg.Profile
	m.logEntry(&s, "apply", next.Revision)
	if err := m.save(s); err != nil {
		return nil, nil, err
	}
	return &next, &until, nil
}

// Confirm promotes Pending to Current and keeps the old Current as Previous for explicit rollback.
func (m *Manager) Confirm(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if s.Pending == nil {
		return ErrNoPending
	}
	now := m.Now()
	if s.PendingUntil != nil && now.After(*s.PendingUntil) {
		return fmt.Errorf("%w: confirmation deadline %s passed", ErrNoPending, s.PendingUntil.Format(time.RFC3339))
	}
	s.Previous = s.Current
	s.Current = s.Pending
	s.Pending = nil
	s.PendingUntil = nil
	s.UpdatedAt = now
	s.ConfirmedAt = &now
	m.logEntry(&s, "confirm", s.Current.Revision)
	return m.save(s)
}

// Rollback restores Previous (or removes active rules if there is no Previous).
func (m *Manager) Rollback(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if s.Previous == nil && s.Current == nil {
		return ErrNoHistory
	}
	target := s.Previous
	var nft string
	revision := ""
	if target == nil {
		nft = "# nginxions-edge: no active ruleset\n"
	} else {
		nft = target.Nftables
		revision = target.Revision
	}
	if err := m.applyLocked(ctx, &s, nft); err != nil {
		_ = m.save(s)
		return err
	}
	s.Current = target
	s.Previous = nil
	s.Pending = nil
	s.PendingUntil = nil
	s.UpdatedAt = m.Now()
	m.logEntry(&s, "rollback", revision)
	return m.save(s)
}

// RollbackPending restores Current after an unconfirmed Apply.
func (m *Manager) RollbackPending(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if s.Pending == nil {
		return ErrNoPending
	}
	target := currentNft(s)
	revision := ""
	if s.Current != nil {
		revision = s.Current.Revision
	}
	if err := m.applyLocked(ctx, &s, target); err != nil {
		_ = m.save(s)
		return err
	}
	s.Pending = nil
	s.PendingUntil = nil
	s.UpdatedAt = m.Now()
	m.logEntry(&s, "pending-rollback", revision)
	return m.save(s)
}

// ExpirePending rolls back an unconfirmed ruleset whose deadline has passed.
func (m *Manager) ExpirePending(ctx context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return false, err
	}
	if s.Pending == nil || s.PendingUntil == nil || m.Now().Before(*s.PendingUntil) {
		return false, nil
	}
	target := currentNft(s)
	revision := ""
	if s.Current != nil {
		revision = s.Current.Revision
	}
	if err := m.applyLocked(ctx, &s, target); err != nil {
		_ = m.save(s)
		return false, err
	}
	s.Pending = nil
	s.PendingUntil = nil
	s.UpdatedAt = m.Now()
	m.logEntry(&s, "expired-rollback", revision)
	return true, m.save(s)
}

func (m *Manager) Status() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return Status{}, err
	}
	return Status{
		Current:      s.Current,
		Previous:     s.Previous,
		Pending:      s.Pending,
		PendingUntil: s.PendingUntil,
		UpdatedAt:    s.UpdatedAt,
		LastError:    s.LastError,
		History:      s.History,
	}, nil
}
