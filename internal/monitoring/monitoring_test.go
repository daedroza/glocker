package monitoring

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
)

func TestRecordViolation(t *testing.T) {
	origFocus := state.FocusStatePath
	state.FocusStatePath = filepath.Join(t.TempDir(), "focus.json")
	t.Cleanup(func() {
		state.FocusStatePath = origFocus
		_ = state.ClearFocus()
	})
	if _, err := state.StartFocus(time.Now(), time.Hour, false); err != nil {
		t.Fatal(err)
	}
	// Clear violations
	state.ClearViolations()

	cfg := &config.Config{
		Focus: config.FocusConfig{ViolationTracking: true},
		ViolationTracking: config.ViolationTrackingConfig{
			MaxViolations:     5,
			TimeWindowMinutes: 60,
			Command:           "",
		},
	}

	// Record a violation
	RecordViolation(cfg, "web_access", "example.com", "https://example.com")

	// Check that it was recorded
	violations := state.GetViolations()
	if len(violations) != 1 {
		t.Fatalf("Expected 1 violation, got %d", len(violations))
	}

	if violations[0].Host != "example.com" {
		t.Errorf("Expected host example.com, got %s", violations[0].Host)
	}
	if violations[0].Type != "web_access" {
		t.Errorf("Expected type web_access, got %s", violations[0].Type)
	}

	// Clean up
	state.ClearViolations()
}

func TestCountRecentViolations(t *testing.T) {
	origFocus := state.FocusStatePath
	state.FocusStatePath = filepath.Join(t.TempDir(), "focus.json")
	t.Cleanup(func() {
		state.FocusStatePath = origFocus
		_ = state.ClearFocus()
	})
	if _, err := state.StartFocus(time.Now(), time.Hour, false); err != nil {
		t.Fatal(err)
	}
	// Clear violations
	state.ClearViolations()

	cfg := &config.Config{
		Focus: config.FocusConfig{ViolationTracking: true},
		ViolationTracking: config.ViolationTrackingConfig{
			TimeWindowMinutes: 60,
		},
	}

	now := time.Now()

	// Add some violations - some recent, some old
	state.AddViolation(state.Violation{
		Timestamp: now.Add(-10 * time.Minute), // Recent
		Host:      "recent1.com",
		Type:      "web_access",
	})
	state.AddViolation(state.Violation{
		Timestamp: now.Add(-30 * time.Minute), // Recent
		Host:      "recent2.com",
		Type:      "web_access",
	})
	state.AddViolation(state.Violation{
		Timestamp: now.Add(-90 * time.Minute), // Old (outside 60 min window)
		Host:      "old.com",
		Type:      "web_access",
	})

	count := countRecentViolations(cfg, now)

	if count != 2 {
		t.Errorf("Expected 2 recent violations, got %d", count)
	}

	// Clean up
	state.ClearViolations()
}

func TestShouldKill_ActiveExtensionKeepsExtendibleProgramAlive(t *testing.T) {
	orig := state.ProgramExtensionsPath
	state.ProgramExtensionsPath = t.TempDir() + "/extensions.json"
	state.ClearProgramExtensions()
	t.Cleanup(func() {
		state.ProgramExtensionsPath = orig
		state.ClearProgramExtensions()
	})

	// Window covers the whole week, so isProgramForbidden returns true
	// regardless of when the test runs.
	prog := config.ForbiddenProgram{
		Name:       "firefox-esr",
		Extendible: true,
		KillWindows: []config.TimeWindow{
			{Start: "00:00", End: "23:59", Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}},
		},
	}

	now := time.Now()

	if !ShouldKill(prog, now) {
		t.Fatal("baseline: program should be killed without an active extension")
	}

	if err := state.AddProgramExtension(state.ProgramExtension{
		Program:   "firefox-esr",
		GrantedAt: now,
		ExpiresAt: now.Add(state.ExtensionDuration),
		Reason:    "client call",
	}); err != nil {
		t.Fatalf("AddProgramExtension: %v", err)
	}

	if ShouldKill(prog, now) {
		t.Error("active extension should suppress the kill")
	}
}

func TestShouldKill_ActiveExtensionIgnoredWhenNotExtendible(t *testing.T) {
	orig := state.ProgramExtensionsPath
	state.ProgramExtensionsPath = t.TempDir() + "/extensions.json"
	state.ClearProgramExtensions()
	t.Cleanup(func() {
		state.ProgramExtensionsPath = orig
		state.ClearProgramExtensions()
	})

	prog := config.ForbiddenProgram{
		Name:       "chromium",
		Extendible: false,
		KillWindows: []config.TimeWindow{
			{Start: "00:00", End: "23:59", Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}},
		},
	}

	now := time.Now()
	// Even with a grant on the books, a non-extendible program is still
	// killed — the safety belt against config drift.
	if err := state.AddProgramExtension(state.ProgramExtension{
		Program:   "chromium",
		GrantedAt: now,
		ExpiresAt: now.Add(state.ExtensionDuration),
	}); err != nil {
		t.Fatalf("AddProgramExtension: %v", err)
	}

	if !ShouldKill(prog, now) {
		t.Error("non-extendible program must be killed even with a stale grant")
	}
}

func TestRecordViolation_Disabled(t *testing.T) {
	// Clear violations
	state.ClearViolations()

	cfg := &config.Config{
		Focus: config.FocusConfig{ViolationTracking: false},
	}

	// Record a violation
	RecordViolation(cfg, "web_access", "example.com", "https://example.com")

	// Check that it was NOT recorded (disabled)
	violations := state.GetViolations()
	if len(violations) != 0 {
		t.Errorf("Expected 0 violations when disabled, got %d", len(violations))
	}
}

// TestKillOnBlock_TerminatesMatchingProcess spawns a uniquely-named, killable
// process and verifies KillOnBlock terminates it. The unique name keeps the
// substring match from touching any unrelated process on the host.
func TestKillOnBlock_TerminatesMatchingProcess(t *testing.T) {
	src := "/bin/sleep"
	if _, err := os.Stat(src); err != nil {
		src = "/usr/bin/sleep"
	}
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("cannot read sleep binary: %v", err)
	}

	// `comm` is truncated to 15 chars; keep the name short and distinctive so
	// it can't collide with "glocker"/"systemd"/etc. and only matches us.
	const name = "glkkilltest"
	dst := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatalf("write test binary: %v", err)
	}

	cmd := exec.Command(dst, "300")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start test process: %v", err)
	}
	// Safety net in case the kill path fails.
	defer func() { _ = cmd.Process.Kill() }()

	// Give it a moment to show up in `ps`.
	time.Sleep(300 * time.Millisecond)

	cfg := &config.Config{Domains: config.DomainsConfig{KillOnBlock: []string{name}}}
	KillOnBlock(cfg)

	// KillOnBlock sends TERM then KILL after a 2s grace period; wait for exit.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		// Process exited (killed) — success.
	case <-time.After(5 * time.Second):
		t.Fatalf("process %q was not terminated by KillOnBlock", name)
	}
}

// TestKillOnBlock_EmptyListNoop ensures an unset kill_on_block is a harmless no-op.
func TestKillOnBlock_EmptyListNoop(t *testing.T) {
	KillOnBlock(&config.Config{})
	KillOnBlock(&config.Config{Domains: config.DomainsConfig{KillOnBlock: []string{"", "   "}}})
}

func TestTerminateMatching_ProcSpacesExeSelfAndParallelGrace(t *testing.T) {
	dir := t.TempDir()
	mkProc := func(pid int, comm, exeTarget, cmdline string) {
		p := filepath.Join(dir, fmt.Sprintf("%d", pid))
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(p, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if cmdline != "" {
			if err := os.WriteFile(filepath.Join(p, "cmdline"), []byte(cmdline), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	self := os.Getpid()
	mkProc(1, "signal-helper", "", "")                           // PID 1 skipped
	mkProc(self, "signal-helper", "", "")                        // self skipped
	mkProc(200, "Signal Helper", "", "")                         // space in comm matches
	mkProc(201, "truncatedname12", "/usr/bin/signal-helper", "") // exe basename matches >15 chars
	mkProc(202, "editor", "", "editor\x00--open=signal-helper\x00")

	origProc, origKill := procDir, killSignal
	origWait, origPoll := graceWait, gracePoll
	procDir = dir
	graceWait = 20 * time.Millisecond
	gracePoll = 5 * time.Millisecond
	t.Cleanup(func() {
		procDir, killSignal = origProc, origKill
		graceWait, gracePoll = origWait, origPoll
	})

	type sigEvent struct {
		pid int
		sig syscall.Signal
	}
	var events []sigEvent
	alive := map[int]bool{200: true, 201: true}
	killSignal = func(pid int, sig syscall.Signal) error {
		events = append(events, sigEvent{pid, sig})
		if sig == 0 {
			if alive[pid] {
				return nil
			}
			return syscall.ESRCH
		}
		// Simulate PID 200 exiting cleanly on SIGTERM; PID 201 stays alive for SIGKILL.
		if sig == syscall.SIGTERM && pid == 200 {
			alive[pid] = false
		}
		return nil
	}

	killed, matched := terminateMatching("signal")
	if matched != 2 || len(killed) != 2 {
		t.Fatalf("got matched=%d killed=%v, want 2 (200 and 201 only)", matched, killed)
	}
	// Verify SIGKILL only went to survivor 201, never 200, 202, 1, or self.
	var killed9 []int
	var termed []int
	for _, ev := range events {
		switch ev.sig {
		case syscall.SIGTERM:
			termed = append(termed, ev.pid)
		case syscall.SIGKILL:
			killed9 = append(killed9, ev.pid)
		}
	}
	if len(termed) != 2 {
		t.Fatalf("SIGTERM sent to %v, want [200 201]", termed)
	}
	if len(killed9) != 1 || killed9[0] != 201 {
		t.Fatalf("SIGKILL sent to %v, want [201]", killed9)
	}
}
