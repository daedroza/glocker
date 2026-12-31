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
		_ = state.ClearFocus()
		state.FocusStatePath = origFocus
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
		_ = state.ClearFocus()
		state.FocusStatePath = origFocus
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

	// KillOnBlock sends TERM then KILL after a 10s grace period; wait for exit.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		// Process exited (killed) — success.
	case <-time.After(15 * time.Second):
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

func TestTerminateMatching_ParentFirstGracefulShutdown(t *testing.T) {
	mkTree := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		mkProc := func(pid, ppid int, comm, exeTarget string) {
			p := filepath.Join(dir, fmt.Sprintf("%d", pid))
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, "comm"), []byte(comm+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			stat := fmt.Sprintf("%d (%s) S %d 1 1 0 -1 0 0 0 0 0\n", pid, comm, ppid)
			if err := os.WriteFile(filepath.Join(p, "stat"), []byte(stat), 0o644); err != nil {
				t.Fatal(err)
			}
			if exeTarget != "" {
				if err := os.Symlink(exeTarget, filepath.Join(p, "exe")); err != nil {
					t.Fatal(err)
				}
			}
		}
		mkProc(300, 1, "firefox", "/usr/lib/firefox/firefox")
		mkProc(301, 300, "Web Content", "/usr/lib/firefox/firefox")
		return dir
	}

	t.Run("parent exits and takes child with it", func(t *testing.T) {
		origProc, origKill := procDir, killSignal
		origWait, origPoll := graceWait, gracePoll
		procDir = mkTree(t)
		graceWait = 50 * time.Millisecond
		gracePoll = 5 * time.Millisecond
		t.Cleanup(func() {
			procDir, killSignal = origProc, origKill
			graceWait, gracePoll = origWait, origPoll
		})

		alive := map[int]bool{300: true, 301: true}
		var termed, killed9 []int
		killSignal = func(pid int, sig syscall.Signal) error {
			if sig == 0 {
				if alive[pid] {
					return nil
				}
				return syscall.ESRCH
			}
			if sig == syscall.SIGTERM {
				termed = append(termed, pid)
				if pid == 300 {
					alive[300] = false
					alive[301] = false
				}
			}
			if sig == syscall.SIGKILL {
				killed9 = append(killed9, pid)
			}
			return nil
		}

		killed, matched := terminateMatching("firefox")
		if matched != 2 || len(killed) != 1 {
			t.Fatalf("got matched=%d killed=%v, want matched=2 killed=1 (parent only)", matched, killed)
		}
		if len(termed) != 1 || termed[0] != 300 {
			t.Fatalf("SIGTERM sent to %v, want [300]", termed)
		}
		if len(killed9) != 0 {
			t.Fatalf("SIGKILL sent to %v, want none", killed9)
		}
	})

	t.Run("orphaned child gets SIGTERM before SIGKILL", func(t *testing.T) {
		origProc, origKill := procDir, killSignal
		origWait, origPoll := graceWait, gracePoll
		procDir = mkTree(t)
		graceWait = 30 * time.Millisecond
		gracePoll = 5 * time.Millisecond
		t.Cleanup(func() {
			procDir, killSignal = origProc, origKill
			graceWait, gracePoll = origWait, origPoll
		})

		alive := map[int]bool{300: true, 301: true}
		type sigEvent struct {
			pid int
			sig syscall.Signal
		}
		var events []sigEvent
		killSignal = func(pid int, sig syscall.Signal) error {
			if sig == 0 {
				if alive[pid] {
					return nil
				}
				return syscall.ESRCH
			}
			events = append(events, sigEvent{pid, sig})
			if sig == syscall.SIGTERM && pid == 300 {
				alive[300] = false
			}
			return nil
		}

		_, matched := terminateMatching("firefox")
		if matched != 2 {
			t.Fatalf("got matched=%d, want 2", matched)
		}
		want := []sigEvent{
			{300, syscall.SIGTERM},
			{301, syscall.SIGTERM},
			{301, syscall.SIGKILL},
		}
		if len(events) != len(want) {
			t.Fatalf("events=%v, want %v", events, want)
		}
		for i := range want {
			if events[i] != want[i] {
				t.Fatalf("events[%d]=%v, want %v (full: %v)", i, events[i], want[i], events)
			}
		}
	})
}
