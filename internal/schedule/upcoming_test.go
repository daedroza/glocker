package schedule

import (
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
)

var base = time.Date(2026, 9, 21, 10, 0, 0, 0, time.Local)

func TestUpcomingActiveOrIdleFocusSilent(t *testing.T) {
	orig := state.FocusStatePath
	state.FocusStatePath = t.TempDir() + "/focus.json"
	t.Cleanup(func() {
		_ = state.ClearFocus()
		state.FocusStatePath = orig
	})
	cfg := &config.Config{Focus: config.FocusConfig{Domains: true}}
	if got := Upcoming(cfg, base, DefaultHorizon); len(got) != 0 {
		t.Fatalf("idle focus should report no changes, got %+v", got)
	}
	if _, err := state.StartFocus(base.Add(-time.Hour), 0, true); err != nil {
		t.Fatal(err)
	}
	if got := Upcoming(cfg, base, DefaultHorizon); len(got) != 0 {
		t.Fatalf("active focus should report no changes, got %+v", got)
	}
}

func TestUpcomingPausedFocusReportsResume(t *testing.T) {
	orig := state.FocusStatePath
	state.FocusStatePath = t.TempDir() + "/focus.json"
	t.Cleanup(func() {
		_ = state.ClearFocus()
		state.FocusStatePath = orig
	})
	if _, err := state.StartFocus(base.Add(-time.Hour), 2*time.Hour, false); err != nil {
		t.Fatal(err)
	}
	paused, err := state.PauseFocus(base, 10*time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{Focus: config.FocusConfig{Domains: true}}
	got := Upcoming(cfg, base, DefaultHorizon)
	if len(got) != 1 {
		t.Fatalf("want 1 resume change, got %d (%+v)", len(got), got)
	}
	c := got[0]
	if c.Kind != KindFocus || c.Verb() != "resume" || c.Label() != "focus" {
		t.Errorf("unexpected change: %+v (%s %s)", c, c.Verb(), c.Label())
	}
	if !c.At.Equal(paused.PauseEndsAt) {
		t.Errorf("At = %v, want %v", c.At, paused.PauseEndsAt)
	}
}

func TestUpcomingPausedFocusOutsideHorizonSilent(t *testing.T) {
	orig := state.FocusStatePath
	state.FocusStatePath = t.TempDir() + "/focus.json"
	t.Cleanup(func() {
		_ = state.ClearFocus()
		state.FocusStatePath = orig
	})
	if _, err := state.StartFocus(base.Add(-time.Hour), 2*time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if _, err := state.PauseFocus(base, time.Hour, false); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Focus: config.FocusConfig{Domains: true}}
	if got := Upcoming(cfg, base, DefaultHorizon); len(got) != 0 {
		t.Fatalf("pause resuming outside horizon should be silent, got %+v", got)
	}
}
