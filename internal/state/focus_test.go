package state

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupFocusTest(t *testing.T) {
	t.Helper()
	orig := FocusStatePath
	FocusStatePath = filepath.Join(t.TempDir(), "focus.json")
	if err := ClearFocus(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		FocusStatePath = orig
		_ = ClearFocus()
	})
}

func TestParseFocusDuration(t *testing.T) {
	cases := []struct {
		in        string
		wantDur   time.Duration
		wantPerm  bool
		wantError bool
	}{
		{"30m", 30 * time.Minute, false, false},
		{"45m", 45 * time.Minute, false, false},
		{"8h", 8 * time.Hour, false, false},
		{"8h30m", 8*time.Hour + 30*time.Minute, false, false},
		{"8h 30m", 8*time.Hour + 30*time.Minute, false, false},
		{"permanent", 0, true, false},
		{"PERMANENT", 0, true, false},
		{"", 0, false, true},
		{"0m", 0, false, true},
		{"30s", 0, false, true},
		{"-10m", 0, false, true},
		{"abc", 0, false, true},
	}
	for _, tc := range cases {
		d, perm, err := ParseFocusDuration(tc.in)
		if tc.wantError {
			if err == nil {
				t.Errorf("ParseFocusDuration(%q) expected error, got %v perm=%v", tc.in, d, perm)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseFocusDuration(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if d != tc.wantDur || perm != tc.wantPerm {
			t.Errorf("ParseFocusDuration(%q) = (%v, %v), want (%v, %v)", tc.in, d, perm, tc.wantDur, tc.wantPerm)
		}
	}
}

func TestFocusPersistenceAndExpiry(t *testing.T) {
	setupFocusTest(t)
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	if _, err := StartFocus(base, 2*time.Hour, false); err != nil {
		t.Fatalf("StartFocus: %v", err)
	}
	if err := LoadFocusAt(base.Add(30 * time.Minute)); err != nil {
		t.Fatalf("LoadFocusAt: %v", err)
	}
	cur := GetFocus()
	if cur.Mode != FocusActive || !cur.EndsAt.Equal(base.Add(2*time.Hour)) {
		t.Fatalf("reloaded focus = %+v, want active ending at %v", cur, base.Add(2*time.Hour))
	}
	if !FocusActiveAt(base.Add(time.Hour)) {
		t.Error("expected focus active at +1h")
	}
	if FocusActiveAt(base.Add(2 * time.Hour)) {
		t.Error("expected focus inactive at exact expiry")
	}
	got, changed := ReconcileFocus(base.Add(2 * time.Hour))
	if !changed || got.Mode != FocusIdle {
		t.Fatalf("ReconcileFocus = (%+v, %v), want (idle, true)", got, changed)
	}
}

func TestFocusPauseShiftAndEarlyResume(t *testing.T) {
	setupFocusTest(t)
	start := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)

	// 2h session; pause for 15m with 1h left (at 10:00).
	if _, err := StartFocus(start, 2*time.Hour, false); err != nil {
		t.Fatal(err)
	}
	pauseAt := start.Add(time.Hour)
	p, err := PauseFocus(pauseAt, 15*time.Minute, false)
	if err != nil {
		t.Fatalf("PauseFocus: %v", err)
	}
	if p.Mode != FocusPaused || p.PausedRemaining != time.Hour || !p.PauseEndsAt.Equal(pauseAt.Add(15*time.Minute)) {
		t.Fatalf("paused = %+v", p)
	}
	if FocusActiveAt(pauseAt.Add(5 * time.Minute)) {
		t.Error("focus should be inactive during pause")
	}

	// Early resume at 10:05 shifts EndsAt only by 5m (to 11:05).
	resumed, err := ResumeFocus(pauseAt.Add(5 * time.Minute))
	if err != nil {
		t.Fatalf("ResumeFocus: %v", err)
	}
	wantEnd := pauseAt.Add(5 * time.Minute).Add(time.Hour)
	if resumed.Mode != FocusActive || !resumed.EndsAt.Equal(wantEnd) {
		t.Fatalf("early resume = %+v, want active ending at %v", resumed, wantEnd)
	}

	// Pause again at 10:20 for 15m (45m remaining), let it auto-resume at 10:35.
	pauseAt2 := pauseAt.Add(20 * time.Minute)
	if _, err := PauseFocus(pauseAt2, 15*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	auto, changed := ReconcileFocus(pauseAt2.Add(15 * time.Minute))
	if !changed || auto.Mode != FocusActive {
		t.Fatalf("auto resume = (%+v, %v)", auto, changed)
	}
	wantEnd2 := pauseAt2.Add(15 * time.Minute).Add(45 * time.Minute)
	if !auto.EndsAt.Equal(wantEnd2) {
		t.Fatalf("auto resume EndsAt = %v, want %v", auto.EndsAt, wantEnd2)
	}
}

func TestFocusPermanentPauseAndHardStop(t *testing.T) {
	setupFocusTest(t)
	start := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)

	if _, err := StartFocus(start, 0, true); err != nil {
		t.Fatal(err)
	}
	if !FocusActiveAt(start.Add(365 * 24 * time.Hour)) {
		t.Error("permanent focus should stay active")
	}
	if _, err := PauseFocus(start.Add(time.Hour), 10*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	resumed, err := ResumeFocus(start.Add(65 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !resumed.Permanent || resumed.Mode != FocusActive {
		t.Fatalf("permanent resume = %+v", resumed)
	}
	stopped, err := PauseFocus(start.Add(2*time.Hour), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Mode != FocusIdle {
		t.Fatalf("hard pause = %+v, want idle", stopped)
	}
}

func TestFocusWakePastPauseShiftsRemainingAndSubsecondPreserved(t *testing.T) {
	setupFocusTest(t)
	start := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	if _, err := StartFocus(start, 2*time.Hour, false); err != nil {
		t.Fatal(err)
	}
	pauseAt := start.Add(2*time.Hour - 500*time.Millisecond)
	if _, err := PauseFocus(pauseAt, 15*time.Minute, false); err != nil {
		t.Fatal(err)
	}
	wake := pauseAt.Add(30 * time.Minute)
	if !FocusActiveAt(wake) {
		t.Fatal("expected FocusActiveAt to agree with shift-on-wake semantics")
	}
	got, changed := ReconcileFocus(wake)
	if !changed || got.Mode != FocusActive {
		t.Fatalf("expected active after wake with 500ms remaining, got (%+v, %v)", got, changed)
	}
	if !got.EndsAt.Equal(wake.Add(500 * time.Millisecond).Round(0)) {
		t.Fatalf("EndsAt = %v, want %v", got.EndsAt, wake.Add(500*time.Millisecond).Round(0))
	}
}

func TestFocusStartAtomicOnlyOneSucceeds(t *testing.T) {
	setupFocusTest(t)
	now := time.Now()
	const workers = 16
	var ok atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := StartFocus(now, time.Hour, false); err == nil {
				ok.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent StartFocus to succeed, got %d", ok.Load())
	}
}
