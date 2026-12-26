package enforcement

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
)

func TestUpdateHostsWritesGlockerLocalAlias(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Domains: config.DomainsConfig{HostsPath: hostsPath}}
	if err := UpdateHosts(cfg, []string{"example.com"}, false); err != nil {
		t.Fatalf("UpdateHosts: %v", err)
	}
	got, err := os.ReadFile(hostsPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	// The special-cased dashboard alias is always present in the managed block.
	if !strings.Contains(s, "127.0.0.1 glocker.localhost") || !strings.Contains(s, "::1 glocker.localhost") {
		t.Errorf("missing glocker.localhost alias:\n%s", s)
	}
	// Original content and the blocked domain survive alongside it.
	if !strings.Contains(s, "127.0.0.1 localhost") || !strings.Contains(s, "127.0.0.1 example.com") {
		t.Errorf("missing expected host entries:\n%s", s)
	}
}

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

func TestGetBlockingReason(t *testing.T) {
	cfg := &config.Config{
		Domains: config.DomainsConfig{List: []config.Domain{
			{Name: "example.com"},
		}},
	}

	reason := GetBlockingReason(cfg, "example.com", time.Now())
	if reason != "always blocked (focus mode)" {
		t.Errorf("Expected 'always blocked (focus mode)', got '%s'", reason)
	}
}

func TestGetBlockingReason_Unknown(t *testing.T) {
	cfg := &config.Config{
		Domains: config.DomainsConfig{List: []config.Domain{
			{Name: "example.com"}, // Some existing domain
		}},
	}

	now := time.Now()
	reason := GetBlockingReason(cfg, "nonexistent.com", now)

	if reason != "unknown blocking rule" {
		t.Errorf("Expected 'unknown blocking rule', got '%s'", reason)
	}
}

func TestIsSudoAllowed_Enabled(t *testing.T) {
	origFocus := state.FocusStatePath
	state.FocusStatePath = filepath.Join(t.TempDir(), "focus.json")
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

func TestInitialEnforcement_CleansHostsWhenDomainsDisabled(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	origBackup := config.HostsBackupPath
	config.HostsBackupPath = filepath.Join(dir, "hosts.orig")
	t.Cleanup(func() { config.HostsBackupPath = origBackup })

	stale := "127.0.0.1 localhost\n\n" + config.HostsMarkerStart + "\n127.0.0.1 youtube.com\n::1 youtube.com\n"
	if err := os.WriteFile(hostsPath, []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Focus: config.FocusConfig{Domains: false},
		Domains: config.DomainsConfig{
			HostsPath: hostsPath,
			List:      []config.Domain{{Name: "youtube.com"}},
		},
	}

	InitialEnforcement(cfg)

	got, err := os.ReadFile(hostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), config.HostsMarkerStart) || strings.Contains(string(got), "youtube.com") {
		t.Fatalf("expected stale glocker block to be removed, got:\n%s", got)
	}
	if !strings.Contains(string(got), "127.0.0.1 localhost") {
		t.Fatalf("expected original hosts entry to be preserved, got:\n%s", got)
	}
	_, blockedCount, _ := GetEnforcementState()
	if blockedCount != 0 {
		t.Errorf("expected blockedCount 0 when disabled, got %d", blockedCount)
	}
}

func TestInitialEnforcement_RetriesAfterHostsErrors(t *testing.T) {
	origFocus := state.FocusStatePath
	origBackup := config.HostsBackupPath
	dir := t.TempDir()
	state.FocusStatePath = filepath.Join(dir, "focus.json")
	config.HostsBackupPath = filepath.Join(dir, "hosts.orig")
	t.Cleanup(func() {
		_ = state.ClearFocus()
		state.FocusStatePath = origFocus
		config.HostsBackupPath = origBackup
	})

	// Using a directory path forces UpdateHosts / CleanupHostsFile to fail.
	badHosts := filepath.Join(dir, "hosts-dir")
	if err := os.Mkdir(badHosts, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := state.StartFocus(time.Now(), time.Hour, false); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Focus: config.FocusConfig{Domains: true},
		Domains: config.DomainsConfig{
			HostsPath: badHosts,
			List:      []config.Domain{{Name: "youtube.com"}},
		},
	}
	InitialEnforcement(cfg)
	enforcementState.mu.RLock()
	gotActive := enforcementState.lastDomainsActive
	enforcementState.mu.RUnlock()
	if gotActive {
		t.Errorf("lastDomainsActive = true after UpdateHosts failure, want false so check retries")
	}

	cfg.Focus.Domains = false
	InitialEnforcement(cfg)
	enforcementState.mu.RLock()
	gotActive = enforcementState.lastDomainsActive
	enforcementState.mu.RUnlock()
	if !gotActive {
		t.Errorf("lastDomainsActive = false after CleanupHostsFile failure, want true so check retries")
	}
}
