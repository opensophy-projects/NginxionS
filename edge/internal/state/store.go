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
	"net"
	"os"
	"path/filepath"
	"strings"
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

type Ban struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	AddedAt   time.Time `json:"addedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type Entry struct {
	At       time.Time `json:"at"`
	Action   string    `json:"action"`
	Revision string    `json:"revision,omitempty"`
}

type State struct {
	Current       *plan.Ruleset  `json:"current,omitempty"`
	Previous      *plan.Ruleset  `json:"previous,omitempty"`
	Pending       *plan.Ruleset  `json:"pending,omitempty"`
	PendingUntil  *time.Time     `json:"pendingUntil,omitempty"`
	UpdatedAt     time.Time      `json:"updatedAt"`
	ConfirmedAt   *time.Time     `json:"confirmedAt,omitempty"`
	History       []Entry        `json:"history,omitempty"`
	LastError     string         `json:"lastError,omitempty"`
	ConfigProfile string         `json:"configProfile,omitempty"`
	Bans          map[string]Ban `json:"bans,omitempty"`
}

type Status struct {
	Current      *plan.Ruleset  `json:"current,omitempty"`
	Previous     *plan.Ruleset  `json:"previous,omitempty"`
	Pending      *plan.Ruleset  `json:"pending,omitempty"`
	PendingUntil *time.Time     `json:"pendingUntil,omitempty"`
	UpdatedAt    time.Time      `json:"updatedAt"`
	LastError    string         `json:"lastError,omitempty"`
	History      []Entry        `json:"history,omitempty"`
	Bans         map[string]Ban `json:"bans,omitempty"`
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
		return plan.Clear().Nftables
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
	// Recreating managed tables wipes the nftables ban set, so re-sync unexpired bans while the l4 table exists.
	if strings.Contains(ruleset, "table inet nginxions_l4") {
		now := m.Now()
		for ip, ban := range s.Bans {
			if !now.Before(ban.ExpiresAt) {
				continue
			}
			if err := m.Enforcer.Ban(ctx, ip, ban.ExpiresAt.Sub(now)); err != nil {
				s.LastError = err.Error()
				return err
			}
		}
	}
	s.LastError = ""
	return nil
}

func (m *Manager) ConfiguredPlan(cfg config.File) plan.Ruleset { return plan.Build(cfg) }

// Apply validates and applies a new ruleset and leaves it Pending until Confirm or Rollback.
// If the new ruleset is identical to Current, it is confirmed immediately.
func (m *Manager) Apply(ctx context.Context, cfg config.File) (*plan.Ruleset, *time.Time, error) {
	return m.ApplyPlan(ctx, plan.Build(cfg))
}

// ApplyPlan applies an already-built ruleset (including the optional zone/forward policy).
func (m *Manager) ApplyPlan(ctx context.Context, next plan.Ruleset) (*plan.Ruleset, *time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return nil, nil, err
	}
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
	m.logEntry(&s, "apply", next.Revision)
	if err := m.save(s); err != nil {
		return nil, nil, err
	}
	return &next, &until, nil
}

// Reconcile brings the kernel in sync with state.json at daemon start. An unconfirmed Pending ruleset is rolled
// back to Current (or cleared) so a crash between Apply and Confirm cannot leave unreviewed rules active; Current
// is then re-applied idempotently, which also restores unexpired bans in the nftables set.
func (m *Manager) Reconcile(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	target := plan.Clear().Nftables
	action, revision := "reconcile", ""
	switch {
	case s.Pending != nil:
		target = currentNft(s)
		action = "restart-rollback"
		if s.Current != nil {
			revision = s.Current.Revision
		}
	case s.Current != nil:
		target = s.Current.Nftables
		revision = s.Current.Revision
	}
	if err := m.applyLocked(ctx, &s, target); err != nil {
		_ = m.save(s)
		return err
	}
	s.Pending = nil
	s.PendingUntil = nil
	s.UpdatedAt = m.Now()
	m.logEntry(&s, action, revision)
	return m.save(s)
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
		nft = plan.Clear().Nftables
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
		Bans:         s.Bans,
	}, nil
}

// normalizeBanTarget accepts an IP literal or a CIDR range (for CrowdSec Range decisions); the original trimmed
// spelling is kept as the state key so callers can unban with the same value, while enforcers canonicalize it.
func normalizeBanTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if net.ParseIP(target) != nil {
		return target, nil
	}
	if _, _, err := net.ParseCIDR(target); err == nil {
		return target, nil
	}
	return "", fmt.Errorf("invalid IP or CIDR: %q", raw)
}

// AddBan records a ban and pushes it to the enforcer (nftables set now, XDP ban map with the edge data plane).
func (m *Manager) AddBan(ctx context.Context, ip string, ttl time.Duration, reason string) (Ban, error) {
	target, err := normalizeBanTarget(ip)
	if err != nil {
		return Ban{}, err
	}
	if ttl < time.Second {
		return Ban{}, fmt.Errorf("ban TTL must be at least 1s")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return Ban{}, err
	}
	if err := m.Enforcer.Ban(ctx, target, ttl); err != nil {
		s.LastError = err.Error()
		_ = m.save(s)
		return Ban{}, err
	}
	now := m.Now()
	ban := Ban{IP: target, Reason: reason, AddedAt: now, ExpiresAt: now.Add(ttl)}
	if s.Bans == nil {
		s.Bans = map[string]Ban{}
	}
	s.Bans[target] = ban
	m.logEntry(&s, "ban", target)
	s.UpdatedAt = now
	s.LastError = ""
	if err := m.save(s); err != nil {
		return Ban{}, err
	}
	return ban, nil
}

// HasActiveBan reports whether target currently has an unexpired ban in state.json.
func (m *Manager) HasActiveBan(ip string) bool {
	target, err := normalizeBanTarget(ip)
	if err != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return false
	}
	ban, ok := s.Bans[target]
	if !ok {
		return false
	}
	return m.Now().Before(ban.ExpiresAt)
}

// RemoveBan removes an IP/CIDR from the ban store and from the enforcer.
func (m *Manager) RemoveBan(ctx context.Context, ip string) error {
	target, err := normalizeBanTarget(ip)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if _, ok := s.Bans[target]; !ok {
		return fmt.Errorf("no ban for %s", target)
	}
	if err := m.Enforcer.Unban(ctx, target); err != nil {
		s.LastError = err.Error()
		_ = m.save(s)
		return err
	}
	delete(s.Bans, target)
	s.UpdatedAt = m.Now()
	m.logEntry(&s, "unban", target)
	s.LastError = ""
	return m.save(s)
}

// ExpireBans removes expired bans from the store and the enforcer.
func (m *Manager) ExpireBans(ctx context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return 0, err
	}
	now := m.Now()
	removed := 0
	for ip, ban := range s.Bans {
		if now.Before(ban.ExpiresAt) {
			continue
		}
		if err := m.Enforcer.Unban(ctx, ip); err != nil {
			s.LastError = err.Error()
			_ = m.save(s)
			return removed, err
		}
		delete(s.Bans, ip)
		m.logEntry(&s, "ban-expired", ip)
		removed++
	}
	if removed > 0 {
		s.UpdatedAt = now
		if err := m.save(s); err != nil {
			return removed, err
		}
	}
	return removed, nil
}
