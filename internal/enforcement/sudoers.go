package enforcement

import (
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
	"glocker/internal/sudoplan"
)

// UpdateSudoers manages glocker's /etc/sudoers.d/zz-glocker negation drop-in
// and focus-only polkit rule. It only acts once a sudo takeover is recorded —
// otherwise it returns sudoplan.ErrNotTakenOver.
func UpdateSudoers(cfg *config.Config, now time.Time, dryRun bool, forceBlock bool) error {
	if !cfg.Focus.Sudoers && !forceBlock {
		return nil
	}
	sys := sudoplan.Default()
	if !sudoplan.Active(sys) {
		return sudoplan.ErrNotTakenOver
	}

	allowed := !forceBlock && IsSudoAllowed(cfg, now)
	if dryRun {
		return nil
	}
	if allowed {
		if err := sudoplan.ClearBlocked(sys); err != nil {
			return err
		}
		return sudoplan.SyncPolkitAdmin(sys, cfg.User, true)
	}
	if err := sudoplan.WriteBlocked(sys, cfg.User, cfg.Sudoers.BlockedSudoersLine); err != nil {
		return err
	}
	return sudoplan.SyncPolkitAdmin(sys, cfg.User, false)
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
