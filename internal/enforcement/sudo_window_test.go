package enforcement

import (
	"path/filepath"
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
)

// Live enforcement (isSudoersAllowed) and status preview (IsSudoAllowed) must
// agree across idle, active focus, paused focus, and expiry.
func TestIsSudoersAllowed_FollowsFocusState(t *testing.T) {
	orig := state.FocusStatePath
	state.FocusStatePath = filepath.Join(t.TempDir(), "focus.json")
	t.Cleanup(func() {
		state.FocusStatePath = orig
		_ = state.ClearFocus()
	})

	cfg := &config.Config{Focus: config.FocusConfig{Sudoers: true}}
	base := time.Date(2026, 10, 19, 23, 0, 0, 0, time.UTC)

	check := func(at time.Time, want bool) {
		t.Helper()
		if got := isSudoersAllowed(cfg, at); got != want {
			t.Errorf("isSudoersAllowed(%s) = %v, want %v", at.Format("15:04"), got, want)
		}
		if got := IsSudoAllowed(cfg, at); got != want {
			t.Errorf("IsSudoAllowed(%s) = %v, want %v", at.Format("15:04"), got, want)
		}
	}

	check(base, true) // idle
	if _, err := state.StartFocus(base, time.Hour, false); err != nil {
		t.Fatal(err)
	}
	check(base.Add(10*time.Minute), false) // active
	if _, err := state.PauseFocus(base.Add(10*time.Minute), 15*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	check(base.Add(15*time.Minute), true)  // paused
	// Wake past PauseEndsAt without having reconciled at 23:25 shifts remaining
	// focus time forward from wake, so sudo stays blocked.
	check(base.Add(75*time.Minute), false)
	// When the daemon reconciles right at PauseEndsAt (23:25), focus resumes
	// with 50m remaining and expires at 00:15.
	state.ReconcileFocus(base.Add(25 * time.Minute))
	check(base.Add(25*time.Minute), false) // auto-resumed
	check(base.Add(75*time.Minute), true)  // expired (1h15m after start due to 15m pause)
}
