package mindful

import (
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func TestCaseInsensitiveMatchingAndReset(t *testing.T) {
	m := newModel(Options{
		Sentences: []string{"It."},
		Lines:     1,
		Interval:  100 * time.Millisecond,
		Deadline:  time.Second,
		Grace:     0,
	})
	m.reveal = len(m.target)

	// Lowercase 'i' matches uppercase 'I'.
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = next.(model)
	if m.typed != 1 || m.attempts != 1 {
		t.Fatalf("expected 'i' to match 'I', typed=%d attempts=%d", m.typed, m.attempts)
	}

	// Uppercase 'T' matches lowercase 't'.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'T'}})
	m = next.(model)
	if m.typed != 2 || m.attempts != 1 {
		t.Fatalf("expected 'T' to match 't', typed=%d attempts=%d", m.typed, m.attempts)
	}

	// Wrong key still resets.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	m = next.(model)
	if m.typed != 0 || m.attempts != 2 || m.resetWhy != "wrong key" {
		t.Fatalf("expected reset on wrong key, typed=%d attempts=%d why=%q", m.typed, m.attempts, m.resetWhy)
	}

	// Completing the exact remaining character finishes the challenge.
	m.reveal = len(m.target)
	for _, r := range []rune{'i', 't', '.'} {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(model)
	}
	if !m.done {
		t.Fatal("expected challenge to complete")
	}
}
