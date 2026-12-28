package state

import (
	"testing"
	"time"
)

func TestPanicMode(t *testing.T) {
	// Test setting and getting panic until time
	testTime := time.Now().Add(30 * time.Minute)
	SetPanicUntil(testTime)

	got := GetPanicUntil()
	if !got.Equal(testTime) {
		t.Errorf("GetPanicUntil() = %v, want %v", got, testTime)
	}

	// Test last suspend time
	suspendTime := time.Now()
	SetLastSuspendTime(suspendTime)

	gotSuspend := GetLastSuspendTime()
	if !gotSuspend.Equal(suspendTime) {
		t.Errorf("GetLastSuspendTime() = %v, want %v", gotSuspend, suspendTime)
	}
}

func TestViolations(t *testing.T) {
	// Clear violations
	ClearViolations()

	// Add violations
	v1 := Violation{
		Timestamp: time.Now(),
		Host:      "example.com",
		URL:       "https://example.com/page",
		Type:      "web_access",
	}
	AddViolation(v1)

	violations := GetViolations()
	if len(violations) != 1 {
		t.Fatalf("Expected 1 violation, got %d", len(violations))
	}
	if violations[0].Host != v1.Host {
		t.Errorf("Expected host %q, got %q", v1.Host, violations[0].Host)
	}

	// Add another
	v2 := Violation{
		Timestamp: time.Now(),
		Host:      "another.com",
		URL:       "https://another.com/page",
		Type:      "content_report",
	}
	AddViolation(v2)

	violations = GetViolations()
	if len(violations) != 2 {
		t.Errorf("Expected 2 violations, got %d", len(violations))
	}

	// Test last reset time
	resetTime := GetLastViolationReset()
	if resetTime.IsZero() {
		t.Error("Expected last reset time to be set after ClearViolations")
	}

	// Clear and check
	ClearViolations()
	violations = GetViolations()
	if len(violations) != 0 {
		t.Errorf("Expected 0 violations after clear, got %d", len(violations))
	}
}
