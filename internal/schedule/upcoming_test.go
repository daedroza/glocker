package schedule

import (
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
)

// base is a fixed weekday mid-morning, far from midnight so no test window
// wraps around by accident.
var base = time.Date(2026, 9, 21, 10, 0, 0, 0, time.Local)

// win builds a window running from base+startMin to base+endMin on base's day.
func win(startMin, endMin int) config.TimeWindow {
	return config.TimeWindow{
		Start: base.Add(time.Duration(startMin) * time.Minute).Format("15:04"),
		End:   base.Add(time.Duration(endMin) * time.Minute).Format("15:04"),
		Days:  []string{base.Weekday().String()[:3]},
	}
}

func domainCfg(d config.Domain) *config.Config {
	return &config.Config{
		Focus:   config.FocusConfig{Domains: true},
		Domains: config.DomainsConfig{List: []config.Domain{d}},
	}
}

func enableFocusForTest(t *testing.T) {
	t.Helper()
	orig := state.FocusStatePath
	state.FocusStatePath = t.TempDir() + "/focus.json"
	if _, err := state.StartFocus(base.Add(-time.Hour), 0, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		state.FocusStatePath = orig
		_ = state.ClearFocus()
	})
}

func TestUpcomingDomainBlockStarts(t *testing.T) {
	enableFocusForTest(t)
	cfg := domainCfg(config.Domain{Name: "youtube.com", BlockWindows: []config.TimeWindow{win(7, 120)}})

	got := Upcoming(cfg, base, DefaultHorizon)
	if len(got) != 1 {
		t.Fatalf("want 1 change, got %d (%+v)", len(got), got)
	}
	c := got[0]
	if c.Name != "youtube.com" || c.Verb() != "block" {
		t.Errorf("unexpected change: %+v (verb %q)", c, c.Verb())
	}
	if want := base.Add(7 * time.Minute); !c.At.Equal(want) {
		t.Errorf("At = %v, want %v", c.At, want)
	}
}

func TestUpcomingIgnoresBlocksLifting(t *testing.T) {
	// Window is already running and ends in 5 minutes. Something freeing up is
	// not something to watch out for, so it must not be listed.
	cfg := domainCfg(config.Domain{Name: "reddit.com", BlockWindows: []config.TimeWindow{win(-30, 5)}})

	if got := Upcoming(cfg, base, DefaultHorizon); len(got) != 0 {
		t.Errorf("want no changes for a block that only lifts, got %+v", got)
	}
}

// A block that lifts and then comes back inside the horizon must still report
// the re-block — the reason Upcoming looks for rising edges rather than
// filtering "the first flip" down to tightenings after the fact.
func TestUpcomingReportsReblockAfterALift(t *testing.T) {
	enableFocusForTest(t)
	cfg := domainCfg(config.Domain{Name: "reddit.com", BlockWindows: []config.TimeWindow{
		win(-30, 3),  // running now, ends in 3 minutes
		win(10, 120), // back on in 10
	}})

	got := Upcoming(cfg, base, DefaultHorizon)
	if len(got) != 1 {
		t.Fatalf("want 1 change, got %d (%+v)", len(got), got)
	}
	if c := got[0]; c.Verb() != "block" || !c.At.Equal(base.Add(10*time.Minute)) {
		t.Errorf("unexpected change: %+v", c)
	}
}

func TestUpcomingIgnoresDistantAndPermanentDomains(t *testing.T) {
	cfg := &config.Config{
		Focus: config.FocusConfig{Domains: true},
		Domains: config.DomainsConfig{List: []config.Domain{
			{Name: "permanent.example", BlockWindows: nil},                           // always blocked, never flips
			{Name: "later.example", BlockWindows: []config.TimeWindow{win(60, 120)}}, // outside the horizon
		}},
	}

	if got := Upcoming(cfg, base, DefaultHorizon); len(got) != 0 {
		t.Errorf("want no changes, got %+v", got)
	}
}

func TestUpcomingDisabledMechanismsAreSilent(t *testing.T) {
	cfg := domainCfg(config.Domain{Name: "youtube.com", BlockWindows: []config.TimeWindow{win(7, 120)}})
	cfg.Focus.Domains = false

	if got := Upcoming(cfg, base, DefaultHorizon); len(got) != 0 {
		t.Errorf("want no changes when domain blocking is off, got %+v", got)
	}
}

func TestUpcomingProgramKillAndSudoLock(t *testing.T) {
	enableFocusForTest(t)
	cfg := &config.Config{
		Focus: config.FocusConfig{Programs: true},
		Programs: config.ProgramsConfig{List: []config.ForbiddenProgram{
			// Allowed until 10 minutes from now, killed outside that window.
			{Name: "steam", AllowWindows: []config.TimeWindow{win(-60, 10)}},
		}},
	}

	got := Upcoming(cfg, base, DefaultHorizon)
	if len(got) != 1 {
		t.Fatalf("want 1 change, got %d (%+v)", len(got), got)
	}
	if c := got[0]; c.Kind != KindProgram || c.Verb() != "kill" || c.Name != "steam" {
		t.Errorf("change: %+v (verb %q)", c, c.Verb())
	}
}

func TestUpcomingProgramExtensionLapsing(t *testing.T) {
	enableFocusForTest(t)
	orig := state.ProgramExtensionsPath
	state.ProgramExtensionsPath = t.TempDir() + "/extensions.json"
	state.ClearProgramExtensions()
	t.Cleanup(func() {
		state.ProgramExtensionsPath = orig
		state.ClearProgramExtensions()
	})

	// Killed 24/7, but a runtime grant is keeping it alive for 8 more minutes.
	cfg := &config.Config{
		Focus: config.FocusConfig{Programs: true},
		Programs: config.ProgramsConfig{List: []config.ForbiddenProgram{
			{Name: "firefox-esr", Extendible: true},
		}},
	}
	// Anchor to real now (truncated to the minute so it lines up with the
	// minute-by-minute scan), NOT the fixed `base`: the extension store drops
	// grants that already lapsed relative to time.Now(), so a hardcoded past date
	// would make the grant vanish and the lapse never show. The program is killed
	// 24/7, so the only upcoming change is this lapse — independent of weekday.
	now := time.Now().Truncate(time.Minute)
	if err := state.AddProgramExtension(state.ProgramExtension{
		Program:   "firefox-esr",
		GrantedAt: now,
		ExpiresAt: now.Add(8 * time.Minute),
	}); err != nil {
		t.Fatalf("AddProgramExtension: %v", err)
	}

	got := Upcoming(cfg, now, DefaultHorizon)
	if len(got) != 1 {
		t.Fatalf("want 1 change, got %d (%+v)", len(got), got)
	}
	if c := got[0]; c.Name != "firefox-esr" || !c.At.Equal(now.Add(8*time.Minute)) {
		t.Errorf("unexpected change: %+v", c)
	}
}

func TestUpcomingPausedFocusReportsResume(t *testing.T) {
	orig := state.FocusStatePath
	state.FocusStatePath = t.TempDir() + "/focus.json"
	t.Cleanup(func() {
		state.FocusStatePath = orig
		_ = state.ClearFocus()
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
