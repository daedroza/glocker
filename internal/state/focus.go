package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FocusMode describes the lifecycle state of a focus session.
type FocusMode string

const (
	FocusIdle   FocusMode = "idle"
	FocusActive FocusMode = "active"
	FocusPaused FocusMode = "paused"
)

// FocusStatePath is where active/paused focus state is persisted so sessions
// survive daemon restarts, in-place upgrades, and reboots. Exposed as a var so
// tests can redirect persistence to a temp directory.
var FocusStatePath = "/var/lib/glocker/focus.json"

// FocusState captures the current focus session. All timestamps are stored with
// Round(0) so wall-clock comparisons remain accurate across Linux suspend.
type FocusState struct {
	Mode            FocusMode     `json:"mode"`
	Permanent       bool          `json:"permanent,omitempty"`
	StartedAt       time.Time     `json:"started_at,omitempty"`
	EndsAt          time.Time     `json:"ends_at,omitempty"`
	PausedAt        time.Time     `json:"paused_at,omitempty"`
	PauseEndsAt     time.Time     `json:"pause_ends_at,omitempty"`
	PausedRemaining time.Duration `json:"paused_remaining,omitempty"`
}

var (
	focusState = FocusState{Mode: FocusIdle}
	focusMu    sync.RWMutex

	// FocusChanged wakes the daemon's main enforcement loop immediately after
	// a focus start, pause, or resume transition.
	FocusChanged = make(chan struct{}, 1)
)

// NotifyFocusChanged triggers a non-blocking wakeup on FocusChanged.
func NotifyFocusChanged() {
	select {
	case FocusChanged <- struct{}{}:
	default:
	}
}

// ParseFocusDuration parses a required focus or pause duration string such as
// "30m", "45m", "8h", "8h30m", "8h 30m", or "permanent".
func ParseFocusDuration(raw string) (dur time.Duration, permanent bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false, fmt.Errorf("duration is required (e.g. 30m, 8h, 8h30m, or permanent)")
	}
	if strings.EqualFold(s, "permanent") {
		return 0, true, nil
	}
	compact := strings.ReplaceAll(s, " ", "")
	d, err := time.ParseDuration(compact)
	if err != nil {
		return 0, false, fmt.Errorf("invalid duration %q (use e.g. 30m, 8h30m, or permanent)", raw)
	}
	if d < time.Minute {
		return 0, false, fmt.Errorf("duration %q must be at least 1m (or permanent)", raw)
	}
	return d, false, nil
}

// LoadFocus reads persisted focus state from disk and reconciles any elapsed
// boundaries against now. A missing file leaves focus idle.
func LoadFocus() error {
	return LoadFocusAt(time.Now())
}

// LoadFocusAt loads persisted focus state and reconciles it against now.
func LoadFocusAt(now time.Time) error {
	data, err := os.ReadFile(FocusStatePath)
	if err != nil {
		if os.IsNotExist(err) {
			focusMu.Lock()
			focusState = FocusState{Mode: FocusIdle}
			focusMu.Unlock()
			return nil
		}
		return fmt.Errorf("read focus state: %w", err)
	}
	var s FocusState
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("decode focus state: %w", err)
	}
	if s.Mode == "" {
		s.Mode = FocusIdle
	}
	s.StartedAt = stripMono(s.StartedAt)
	s.EndsAt = stripMono(s.EndsAt)
	s.PausedAt = stripMono(s.PausedAt)
	s.PauseEndsAt = stripMono(s.PauseEndsAt)

	focusMu.Lock()
	focusState = s
	focusMu.Unlock()

	_, _ = ReconcileFocus(now)
	return nil
}

// GetFocus returns a copy of the current focus state.
func GetFocus() FocusState {
	focusMu.RLock()
	defer focusMu.RUnlock()
	if focusState.Mode == "" {
		return FocusState{Mode: FocusIdle}
	}
	return focusState
}

// SetFocus replaces the in-memory focus state and persists it atomically.
func SetFocus(s FocusState) error {
	if s.Mode == "" {
		s.Mode = FocusIdle
	}
	s.StartedAt = stripMono(s.StartedAt)
	s.EndsAt = stripMono(s.EndsAt)
	s.PausedAt = stripMono(s.PausedAt)
	s.PauseEndsAt = stripMono(s.PauseEndsAt)

	if s.Mode == FocusIdle {
		return ClearFocus()
	}
	focusMu.Lock()
	defer focusMu.Unlock()
	if err := saveFocusLockedFile(s); err != nil {
		return err
	}
	focusState = s
	return nil
}

// ClearFocus resets focus state to idle and removes the state file.
func ClearFocus() error {
	focusMu.Lock()
	defer focusMu.Unlock()
	if err := os.Remove(FocusStatePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove focus state: %w", err)
	}
	focusState = FocusState{Mode: FocusIdle}
	return nil
}

// clearFocusLocked removes the state file and resets in-memory focus state.
// Caller must hold focusMu.Lock().
func clearFocusLocked() error {
	if err := os.Remove(FocusStatePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove focus state: %w", err)
	}
	focusState = FocusState{Mode: FocusIdle}
	return nil
}

// setFocusLocked persists s and updates in-memory focus state.
// Caller must hold focusMu.Lock().
func setFocusLocked(s FocusState) error {
	if s.Mode == "" || s.Mode == FocusIdle {
		return clearFocusLocked()
	}
	s.StartedAt = stripMono(s.StartedAt)
	s.EndsAt = stripMono(s.EndsAt)
	s.PausedAt = stripMono(s.PausedAt)
	s.PauseEndsAt = stripMono(s.PauseEndsAt)
	if err := saveFocusLockedFile(s); err != nil {
		return err
	}
	focusState = s
	return nil
}

// reconcileFocusLocked advances any elapsed pause or expiry boundary at now.
// Caller must hold focusMu.Lock().
func reconcileFocusLocked(now time.Time) (FocusState, bool) {
	if focusState.Mode == "" || focusState.Mode == FocusIdle {
		focusState = FocusState{Mode: FocusIdle}
		return focusState, false
	}
	cur := focusState
	switch cur.Mode {
	case FocusPaused:
		if !cur.PauseEndsAt.IsZero() && now.Unix() >= cur.PauseEndsAt.Unix() {
			next := FocusState{
				Mode:      FocusActive,
				Permanent: cur.Permanent,
				StartedAt: cur.StartedAt,
			}
			if !cur.Permanent {
				if cur.PausedRemaining <= 0 {
					_ = clearFocusLocked()
					return FocusState{Mode: FocusIdle}, true
				}
				next.EndsAt = now.Add(cur.PausedRemaining).Round(0)
			}
			_ = setFocusLocked(next)
			return next, true
		}
	case FocusActive:
		if !cur.Permanent && !cur.EndsAt.IsZero() && now.Unix() >= cur.EndsAt.Unix() {
			_ = clearFocusLocked()
			return FocusState{Mode: FocusIdle}, true
		}
	}
	return cur, false
}

// StartFocus atomically reconciles existing state and starts a new focus
// session (timed or permanent) if none is currently active or paused.
func StartFocus(now time.Time, dur time.Duration, permanent bool) (FocusState, error) {
	now = now.Round(0)
	if !permanent && dur <= 0 {
		return FocusState{}, fmt.Errorf("duration must be positive for a timed focus session")
	}

	focusMu.Lock()
	cur, _ := reconcileFocusLocked(now)
	if cur.Mode == FocusActive {
		focusMu.Unlock()
		return FocusState{}, fmt.Errorf("focus session is already active (use -pause first)")
	}
	if cur.Mode == FocusPaused {
		focusMu.Unlock()
		return FocusState{}, fmt.Errorf("focus session is paused (use -resume or -pause permanent)")
	}
	s := FocusState{
		Mode:      FocusActive,
		Permanent: permanent,
		StartedAt: now,
	}
	if !permanent {
		s.EndsAt = now.Add(dur).Round(0)
	}
	if err := setFocusLocked(s); err != nil {
		focusMu.Unlock()
		return FocusState{}, err
	}
	focusMu.Unlock()
	NotifyFocusChanged()
	return s, nil
}

// PauseFocus atomically reconciles existing state and either stops focus
// completely (permanent=true) or pauses an active session and freezes its
// remaining duration.
func PauseFocus(now time.Time, dur time.Duration, permanent bool) (FocusState, error) {
	now = now.Round(0)

	focusMu.Lock()
	cur, _ := reconcileFocusLocked(now)
	if cur.Mode == FocusIdle {
		focusMu.Unlock()
		return FocusState{}, fmt.Errorf("no focus session is active")
	}
	if permanent {
		if err := clearFocusLocked(); err != nil {
			focusMu.Unlock()
			return FocusState{}, err
		}
		focusMu.Unlock()
		NotifyFocusChanged()
		return FocusState{Mode: FocusIdle}, nil
	}
	if cur.Mode == FocusPaused {
		focusMu.Unlock()
		return FocusState{}, fmt.Errorf("focus session is already paused")
	}
	if dur <= 0 {
		focusMu.Unlock()
		return FocusState{}, fmt.Errorf("pause duration must be positive")
	}
	next := FocusState{
		Mode:        FocusPaused,
		Permanent:   cur.Permanent,
		StartedAt:   cur.StartedAt,
		PausedAt:    now,
		PauseEndsAt: now.Add(dur).Round(0),
	}
	if !cur.Permanent {
		rem := cur.EndsAt.Sub(now)
		if rem <= 0 {
			_ = clearFocusLocked()
			focusMu.Unlock()
			NotifyFocusChanged()
			return FocusState{}, fmt.Errorf("focus session has already expired")
		}
		next.PausedRemaining = rem
	}
	if err := setFocusLocked(next); err != nil {
		focusMu.Unlock()
		return FocusState{}, err
	}
	focusMu.Unlock()
	NotifyFocusChanged()
	return next, nil
}

// ResumeFocus atomically reconciles existing state and ends a timed pause
// early, shifting EndsAt forward only by the actual time spent paused.
func ResumeFocus(now time.Time) (FocusState, error) {
	now = now.Round(0)

	focusMu.Lock()
	cur, _ := reconcileFocusLocked(now)
	if cur.Mode != FocusPaused {
		focusMu.Unlock()
		return FocusState{}, fmt.Errorf("focus session is not paused")
	}
	next := FocusState{
		Mode:      FocusActive,
		Permanent: cur.Permanent,
		StartedAt: cur.StartedAt,
	}
	if !cur.Permanent {
		next.EndsAt = now.Add(cur.PausedRemaining).Round(0)
	}
	if err := setFocusLocked(next); err != nil {
		focusMu.Unlock()
		return FocusState{}, err
	}
	focusMu.Unlock()
	NotifyFocusChanged()
	return next, nil
}

// ReconcileFocus advances any elapsed pause or focus expiry boundary at now.
// Returns the resulting state and whether a transition occurred.
func ReconcileFocus(now time.Time) (FocusState, bool) {
	now = now.Round(0)
	focusMu.Lock()
	defer focusMu.Unlock()
	return reconcileFocusLocked(now)
}

// FocusActiveAt reports whether focus blockers should currently be active.
func FocusActiveAt(now time.Time) bool {
	cur := GetFocus()
	switch cur.Mode {
	case FocusActive:
		if cur.Permanent {
			return true
		}
		return !cur.EndsAt.IsZero() && now.Unix() < cur.EndsAt.Unix()
	case FocusPaused:
		if !cur.PauseEndsAt.IsZero() && now.Unix() >= cur.PauseEndsAt.Unix() {
			// Matches ReconcileFocus: waking past PauseEndsAt shifts remaining
			// focus time forward from wake (now + PausedRemaining).
			return cur.Permanent || cur.PausedRemaining > 0
		}
		return false
	default:
		return false
	}
}

// NextFocusBoundary returns the next time at which focus automatically changes
// state (either pause end or timed session end).
func NextFocusBoundary() (time.Time, bool) {
	cur := GetFocus()
	switch cur.Mode {
	case FocusPaused:
		if !cur.PauseEndsAt.IsZero() {
			return cur.PauseEndsAt, true
		}
	case FocusActive:
		if !cur.Permanent && !cur.EndsAt.IsZero() {
			return cur.EndsAt, true
		}
	}
	return time.Time{}, false
}

func stripMono(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return t.Round(0)
}

func saveFocusLockedFile(s FocusState) error {
	dir := filepath.Dir(FocusStatePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create focus state dir: %w", err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode focus state: %w", err)
	}
	tmp := FocusStatePath + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write focus state: %w", err)
	}
	if err := os.Rename(tmp, FocusStatePath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit focus state: %w", err)
	}
	return nil
}
