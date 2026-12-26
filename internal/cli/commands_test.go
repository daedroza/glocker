package cli

import (
	"bytes"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/enforcement"
	"glocker/internal/state"
)

// testANSI matches the SGR color sequences GetStatusResponse now always emits.
var testANSI = regexp.MustCompile("\x1b\\[[0-9;]*m")

// plainStatus returns the status report with neon ANSI color stripped, so
// assertions can match on the underlying text regardless of styling.
func plainStatus(cfg *config.Config) string {
	return testANSI.ReplaceAllString(GetStatusResponse(cfg, ServiceOnline), "")
}

// plainInfo is the same for the -info report.
func plainInfo(cfg *config.Config) string {
	return testANSI.ReplaceAllString(GetInfoResponse(cfg), "")
}

func TestGetStatusResponse(t *testing.T) {
	cfg := &config.Config{
		Focus: config.FocusConfig{Domains: true},
		Domains: config.DomainsConfig{
			List: []config.Domain{
				{Name: "example.com"}, // No time windows = always blocked by default
			},
		},
	}

	response := plainStatus(cfg)

	if !strings.Contains(response, "runtime status") {
		t.Error("Response should contain 'runtime status'")
	}

	if !strings.Contains(response, "blocked") {
		t.Error("Response should contain the domains 'blocked' row")
	}
}

func TestGetStatusResponse_ShowsRuntimeAdditions(t *testing.T) {
	// Runtime -block / -block-app / -lock apply in memory only; -status must
	// still surface them so they're not invisible.
	enforcement.AddRuntimeDomains([]config.Domain{{Name: "runtime-block.example"}})
	enforcement.AddRuntimePrograms([]string{"runtimebin"})
	enforcement.SetSudoForceLocked(true)
	defer enforcement.SetSudoForceLocked(false)
	defer func(f func() bool) { sudoTakenOver = f }(sudoTakenOver)
	sudoTakenOver = func() bool { return true }

	cfg := &config.Config{
		Focus: config.FocusConfig{Domains: true, Programs: true, Sudoers: true},
	}

	response := plainStatus(cfg)

	if !strings.Contains(response, "runtime-block.example") {
		t.Error("status should list the runtime-blocked domain by name")
	}
	if !strings.Contains(response, "runtimebin") {
		t.Error("status should list the runtime-blocked program by name")
	}
	if !strings.Contains(response, "forced by -lock") {
		t.Error("status should show sudo as force-locked by -lock")
	}
}

func TestGetStatusResponse_WithExtensionKeywords(t *testing.T) {
	cfg := &config.Config{
		Domains: config.DomainsConfig{List: []config.Domain{
			{Name: "example.com"}, // No time windows = always blocked by default
		}},
		Content: config.ContentConfig{Keywords: config.ExtensionKeywordsConfig{
			URLKeywords:     []string{"gambling", "casino", "poker"},
			ContentKeywords: []string{"bet", "jackpot"},
			Whitelist:       []string{"example.com", "safe.com"},
		}},
	}

	response := plainInfo(cfg)

	// Should contain the keywords section
	if !strings.Contains(response, "keywords") {
		t.Error("Response should contain the 'keywords' section")
	}

	// Should show URL keywords
	if !strings.Contains(response, "url (3)") {
		t.Error("Response should show URL keyword count")
	}
	if !strings.Contains(response, "gambling") || !strings.Contains(response, "casino") || !strings.Contains(response, "poker") {
		t.Error("Response should contain all URL keywords")
	}

	// Should show content keywords
	if !strings.Contains(response, "content (2)") {
		t.Error("Response should show content keyword count")
	}
	if !strings.Contains(response, "bet") || !strings.Contains(response, "jackpot") {
		t.Error("Response should contain all content keywords")
	}

	// Should show whitelist count
	if !strings.Contains(response, "whitelisted") || !strings.Contains(response, "2 domains") {
		t.Error("Response should show whitelist count")
	}
}

func TestGetStatusResponse_WithManyKeywords(t *testing.T) {
	// Test with many keywords to verify all are shown
	manyKeywords := []string{"k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9", "k10", "k11", "k12"}

	cfg := &config.Config{
		Domains: config.DomainsConfig{List: []config.Domain{
			{Name: "example.com"}, // No time windows = always blocked by default
		}},
		Content: config.ContentConfig{Keywords: config.ExtensionKeywordsConfig{
			URLKeywords: manyKeywords,
		}},
	}

	response := plainInfo(cfg)

	// Should show all keywords (no truncation)
	for _, keyword := range manyKeywords {
		if !strings.Contains(response, keyword) {
			t.Errorf("Response should contain keyword '%s'", keyword)
		}
	}

	// Should show correct count
	if !strings.Contains(response, "url (12)") {
		t.Error("Response should show correct URL keyword count")
	}
}

func TestProcessPanicRequest(t *testing.T) {
	cfg := &config.Config{Panic: config.PanicConfig{Enabled: true, Duration: 5}}

	// Clear panic state
	state.SetPanicUntil(time.Time{})

	// Process panic request
	ProcessPanicRequest(cfg)

	// Check that panic mode was set
	panicUntil := state.GetPanicUntil()
	if panicUntil.IsZero() {
		t.Error("Panic mode should be set")
	}

	// Verify it's approximately 5 minutes from now
	now := time.Now()
	expectedUntil := now.Add(5 * time.Minute)
	diff := panicUntil.Sub(expectedUntil).Abs()

	if diff > 5*time.Second {
		t.Errorf("Panic until time differs by %v, expected within 5 seconds", diff)
	}
}

func TestGetStatusResponse_ShowsRecentViolationDetails(t *testing.T) {
	state.ClearViolations()
	t.Cleanup(state.ClearViolations)

	cfg := &config.Config{
		Focus: config.FocusConfig{ViolationTracking: true},
		ViolationTracking: config.ViolationTrackingConfig{
			MaxViolations:     5,
			TimeWindowMinutes: 60,
		},
	}

	state.AddViolation(state.Violation{
		Timestamp: time.Now().Add(-5 * time.Minute),
		Host:      "youtube.com",
		URL:       "https://youtube.com/watch?v=abc",
		Type:      "web_access",
	})
	state.AddViolation(state.Violation{
		Timestamp: time.Now().Add(-1 * time.Minute),
		Host:      "reddit.com",
		Type:      "content_report",
	})

	resp := plainStatus(cfg)
	if !strings.Contains(resp, "violations") {
		t.Errorf("status missing violations section:\n%s", resp)
	}
	if !strings.Contains(resp, "youtube.com") || !strings.Contains(resp, "reddit.com") {
		t.Errorf("status missing violation hosts:\n%s", resp)
	}
	if !strings.Contains(resp, "web_access") || !strings.Contains(resp, "content_report") {
		t.Errorf("status missing violation types:\n%s", resp)
	}
}

func TestGetStatusResponse_NoViolationDetailsWhenNoneRecent(t *testing.T) {
	state.ClearViolations()
	t.Cleanup(state.ClearViolations)

	cfg := &config.Config{
		Focus: config.FocusConfig{ViolationTracking: true},
		ViolationTracking: config.ViolationTrackingConfig{
			MaxViolations:     5,
			TimeWindowMinutes: 60,
		},
	}

	// Stale violation outside the recent window should not appear in
	// details, even though it inflates Total Violations.
	state.AddViolation(state.Violation{
		Timestamp: time.Now().Add(-2 * time.Hour),
		Host:      "old.com",
		Type:      "web_access",
	})

	resp := plainStatus(cfg)
	if !strings.Contains(resp, "0 / 5") {
		t.Errorf("status should show 0 recent violations:\n%s", resp)
	}
	if strings.Contains(resp, "old.com") {
		t.Errorf("status should not list stale violation host:\n%s", resp)
	}
}

func TestGetStatusResponse_TruncatesViolationDetails(t *testing.T) {
	state.ClearViolations()
	t.Cleanup(state.ClearViolations)

	cfg := &config.Config{
		Focus: config.FocusConfig{ViolationTracking: true},
		ViolationTracking: config.ViolationTrackingConfig{
			MaxViolations:     20,
			TimeWindowMinutes: 60,
		},
	}

	// Add newest-first (site0 = 1 min ago, site6 = 7 min ago). This deliberately
	// scrambles insertion order vs. timestamp order — the way concurrent
	// RecordViolation callers can — so the test fails if the display trusts slice
	// order instead of sorting by time.
	for i := range 7 {
		state.AddViolation(state.Violation{
			Timestamp: time.Now().Add(-time.Duration(i+1) * time.Minute),
			Host:      fmt.Sprintf("site%d.com", i),
			Type:      "web_access",
		})
	}

	resp := plainStatus(cfg)
	if !strings.Contains(resp, "… and 2 more") {
		t.Errorf("expected truncation line for 7 violations (cap 5):\n%s", resp)
	}
	// The 5 most recent (site0..site4) must be shown; the 2 oldest (site5, site6)
	// must be the ones truncated.
	for i := 0; i < 5; i++ {
		if !strings.Contains(resp, fmt.Sprintf("site%d.com", i)) {
			t.Errorf("expected recent violation site%d.com to be shown:\n%s", i, resp)
		}
	}
	for _, old := range []string{"site5.com", "site6.com"} {
		if strings.Contains(resp, old) {
			t.Errorf("oldest violation %s should have been truncated, not shown:\n%s", old, resp)
		}
	}
}

func TestGetStatusResponse_SudoNotTakenOver(t *testing.T) {
	defer func(f func() bool) { sudoTakenOver = f }(sudoTakenOver)
	sudoTakenOver = func() bool { return false }

	response := plainStatus(&config.Config{Focus: config.FocusConfig{Sudoers: true}})
	if !strings.Contains(response, "not restricted") {
		t.Errorf("status should say sudo isn't restricted without a takeover:\n%s", response)
	}
}

func TestGetStatusResponse_DomainsDisabledAndForcedLockWhenSudoDisabled(t *testing.T) {
	enforcement.SetSudoForceLocked(true)
	defer enforcement.SetSudoForceLocked(false)
	defer func(f func() bool) { sudoTakenOver = f }(sudoTakenOver)
	sudoTakenOver = func() bool { return true }

	cfg := &config.Config{
		Focus: config.FocusConfig{Domains: false, Sudoers: false},
	}
	got := plainStatus(cfg)
	if !strings.Contains(got, "off") {
		t.Errorf("expected domains 'off' in status, got:\n%s", got)
	}
	if !strings.Contains(got, "forced by -lock") {
		t.Errorf("expected 'forced by -lock' when sudoers disabled but force-locked, got:\n%s", got)
	}
}

func TestProcessBlockAppRequest_QueuesWithoutKillingWhenIdle(t *testing.T) {
	origFocus := state.FocusStatePath
	state.FocusStatePath = filepath.Join(t.TempDir(), "focus.json")
	_ = state.ClearFocus()
	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		_ = state.ClearFocus()
		state.FocusStatePath = origFocus
	})

	cfg := &config.Config{Focus: config.FocusConfig{Programs: false}}
	ProcessBlockAppRequest(cfg, "queued-idle-test-app")

	state.ProgramsMu.RLock()
	found := len(cfg.Programs.List) == 1 && cfg.Programs.List[0].Name == "queued-idle-test-app"
	state.ProgramsMu.RUnlock()
	if !found {
		t.Fatalf("expected queued-idle-test-app in cfg.Programs.List, got %+v", cfg.Programs.List)
	}
	logs := buf.String()
	if strings.Contains(logs, "forbidden_programs is disabled") {
		t.Errorf("unexpected stale warning in logs:\n%s", logs)
	}
	if !strings.Contains(logs, "Queued 1 program(s) in memory") {
		t.Errorf("expected queued message in logs:\n%s", logs)
	}
}
