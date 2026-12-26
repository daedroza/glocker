package editor

// Editing needs root. Without root the editor opens read-only; with it, the
// banner summarizes whether focus.sudoers restricts sudo while focus is active.

import "time"

// sudoNote describes sudo restriction state based on focus.sudoers.
func sudoNote(d *Doc, now time.Time) string {
	f := path(d.cfg(), "focus")
	if !getBool(f, "sudoers") {
		return "sudo control off"
	}
	return "sudo blocked during focus"
}

// gateBanner is the banner for a non-root user (readOnly) or root.
func gateBanner(d *Doc, now time.Time, readOnly bool) banner {
	if readOnly {
		return banner{label: "READ-ONLY", text: "editing needs sudo · " + sudoNote(d, now), alert: true}
	}
	return banner{label: "EDIT MODE", text: sudoNote(d, now) + " · s saves"}
}
