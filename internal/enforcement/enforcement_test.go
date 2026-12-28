package enforcement

import (
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
)

func TestGetDomainsToBlock_ReturnsAllConfigured(t *testing.T) {
	cfg := &config.Config{
		Domains: config.DomainsConfig{List: []config.Domain{
			{Name: "example.com"},
			{Name: "test.com"},
		}},
	}

	blocked := GetDomainsToBlock(cfg, time.Date(2026, 1, 6, 10, 0, 0, 0, time.UTC))
	if len(blocked) != 2 || blocked[0] != "example.com" || blocked[1] != "test.com" {
		t.Fatalf("got %v, want [example.com test.com]", blocked)
	}
}

func TestIsSudoAllowed_Enabled(t *testing.T) {
	origFocus := state.FocusStatePath
	state.FocusStatePath = t.TempDir() + "/focus.json"
	t.Cleanup(func() {
		_ = state.ClearFocus()
		state.FocusStatePath = origFocus
	})

	now := time.Date(2026, 1, 6, 10, 0, 0, 0, time.UTC)
	cfg := &config.Config{
		Focus: config.FocusConfig{Sudoers: true},
	}

	if !IsSudoAllowed(cfg, now) {
		t.Error("Sudo should be allowed while focus is idle")
	}
	if _, err := state.StartFocus(now, 30*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	if IsSudoAllowed(cfg, now.Add(5*time.Minute)) {
		t.Error("Sudo should be blocked while focus is active")
	}
	if !IsSudoAllowed(cfg, now.Add(30*time.Minute)) {
		t.Error("Sudo should be allowed again after focus expires")
	}
}

func TestIsSudoAllowed_Disabled(t *testing.T) {
	cfg := &config.Config{
		Focus: config.FocusConfig{Sudoers: false},
	}

	now := time.Now()
	if !IsSudoAllowed(cfg, now) {
		t.Error("Sudo should always be allowed when sudoers management is disabled")
	}
}
