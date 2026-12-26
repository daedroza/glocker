// Package schedule looks a short way into the future and reports upcoming
// focus session transitions (for example, a paused focus session resuming).
// Nothing here enforces anything; it exists so `glocker -status` can warn
// before enforcement turns back on.
package schedule

import (
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
)

// DefaultHorizon is how far ahead -status previews.
const DefaultHorizon = 15 * time.Minute

// Kind says which enforcement mechanism a change belongs to.
type Kind int

const (
	KindDomain Kind = iota
	KindProgram
	KindSudo
	KindFocus
)

// Change is one enforcement decision tightening at a known time.
type Change struct {
	At   time.Time
	Kind Kind
	Name string // domain or program; empty for sudo or focus
}

// Verb describes the change in one word, from the user's point of view.
func (c Change) Verb() string {
	switch c.Kind {
	case KindProgram:
		return "kill"
	case KindSudo:
		return "lock"
	case KindFocus:
		return "resume"
	default:
		return "block"
	}
}

// Label is the thing being changed, for display.
func (c Change) Label() string {
	switch c.Kind {
	case KindSudo:
		return "sudo"
	case KindFocus:
		return "focus"
	default:
		return c.Name
	}
}

// Upcoming returns upcoming focus transitions inside horizon of now.
func Upcoming(cfg *config.Config, now time.Time, horizon time.Duration) []Change {
	if cfg == nil || horizon <= 0 {
		return nil
	}
	if state.FocusActiveAt(now) {
		return nil
	}
	f := state.GetFocus()
	if f.Mode == state.FocusPaused && !f.PauseEndsAt.IsZero() &&
		f.PauseEndsAt.After(now) && !f.PauseEndsAt.After(now.Add(horizon)) {
		return []Change{{At: f.PauseEndsAt, Kind: KindFocus}}
	}
	return nil
}
