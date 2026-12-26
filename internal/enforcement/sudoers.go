package enforcement

import (
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
	"glocker/internal/sudoplan"
)

// UpdateSudoers puts the allowed or blocked line in glocker's /etc/sudoers.d
// drop-in. It only acts once a sudo takeover is recorded — otherwise it returns
// sudoplan.ErrNotTakenOver. /etc/sudoers itself is never edited.
func UpdateSudoers(cfg *config.Config, now time.Time, dryRun bool, forceBlock bool) error {
	if !cfg.Focus.Sudoers && !forceBlock {
		return nil
	}
	sys := sudoplan.Default()
	if !sudoplan.Active(sys) {
		return sudoplan.ErrNotTakenOver
	}

	line := cfg.Sudoers.AllowedSudoersLine
	if forceBlock || !IsSudoAllowed(cfg, now) {
		line = cfg.Sudoers.BlockedSudoersLine
	}
	if dryRun {
		return nil
	}
	return sudoplan.WriteLine(sys, line)
}

// IsSudoAllowed reports whether sudo access is allowed at now. Sudo is blocked
// only when focus.sudoers is enabled and a focus session is active (not idle or
// paused).
func IsSudoAllowed(cfg *config.Config, now time.Time) bool {
	if !cfg.Focus.Sudoers {
		return true
	}
	return !state.FocusActiveAt(now)
}
