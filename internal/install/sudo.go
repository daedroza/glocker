package install

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"glocker/internal/config"
	"glocker/internal/envcheck"
	"glocker/internal/state"
	"glocker/internal/sudoplan"
)

// takeOverSudo is called by InstallGlocker. Fresh installs have focus.sudoers
// off, so /etc/group and /etc/sudoers.d stay untouched until the user enables
// sudo blocking in `sudo glocker -edit`.
func takeOverSudo(cfg *config.Config) {
	TakeOverSudo(cfg)
}

// TakeOverSudo makes glocker's sudoers.d drop-in the managed user's only sudo
// path (see sudoplan) so focus.sudoers can block sudo during active focus.
// Idle or paused focus keeps allowed_sudoers_line written in steady state.
// Returns the distinct status reason if takeover was skipped or failed.
func TakeOverSudo(cfg *config.Config) string {
	sys := sudoplan.Default()
	if !cfg.Focus.Sudoers {
		_ = sudoplan.SaveStatusReason(sys, "")
		return ""
	}
	if err := envcheck.Verify(envcheck.Check(true)); err != nil {
		reason := fmt.Sprintf("missing visudo/capability (%v)", err)
		log.Printf("⚠️  Sudo blocking not enabled: %v", err)
		_ = sudoplan.SaveStatusReason(sys, reason)
		return reason
	}
	plan, id, ok := sudoplan.Detect(sys)
	if !ok {
		names := make([]string, len(sudoplan.Plans))
		for i, p := range sudoplan.Plans {
			names[i] = p.Name
		}
		reason := fmt.Sprintf("unsupported distro %q (supported: %s)", id, strings.Join(names, ", "))
		log.Printf("⚠️  Sudo blocking isn't supported on %q (supported: %s). Sudo is left as it is.", id, strings.Join(names, ", "))
		_ = sudoplan.SaveStatusReason(sys, reason)
		releaseLegacyLine(cfg)
		return reason
	}
	actions, err := sudoplan.Survey(sys, plan, cfg.User)
	if err != nil {
		reason := err.Error()
		log.Printf("⚠️  Sudo blocking not enabled: %v", err)
		_ = sudoplan.SaveStatusReason(sys, reason)
		releaseLegacyLine(cfg)
		return reason
	}

	allowed := !state.FocusActiveAt(time.Now())
	line := cfg.Sudoers.AllowedSudoersLine
	if !allowed {
		line = cfg.Sudoers.BlockedSudoersLine
	}

	if actions.Empty() && sudoplan.Active(sys) {
		rec, rerr := sudoplan.LoadRecord(sys)
		if rerr == nil && rec.User == cfg.User {
			if err := sudoplan.WriteLine(sys, line); err != nil {
				log.Printf("⚠️  Couldn't refresh sudoers drop-in: %v", err)
				return err.Error()
			}
			if err := sudoplan.SyncPolkitAdmin(sys, cfg.User, allowed); err != nil {
				log.Printf("⚠️  Couldn't sync polkit admin rule: %v", err)
			}
			_ = sudoplan.SaveStatusReason(sys, "")
			log.Println("✓ Sudo takeover already in place")
			return ""
		}
	}

	log.Printf("Taking over %s's sudo access so focus can restrict sudo (%s):", cfg.User, plan.Name)
	for _, l := range actions.Describe(sys, cfg.User) {
		log.Printf("   %s", l)
	}
	log.Println("   glocker -uninstall (or disabling focus.sudoers in -edit) puts these back.")
	if !sudoplan.Active(sys) && sudoplan.NeedsFallback(sys, actions) {
		log.Printf("   %s has no sudo of their own and root is locked, so restore will leave %s (password sudo) instead.",
			cfg.User, sudoplan.FallbackFile(sys, cfg.User))
	}
	if term.IsTerminal(int(os.Stdin.Fd())) && !confirm("Proceed? [Y/n] ") {
		reason := "takeover declined"
		if sudoplan.Active(sys) {
			if rec, rerr := sudoplan.LoadRecord(sys); rerr == nil && rec.User != cfg.User {
				reason = fmt.Sprintf("takeover declined (existing takeover for %s remains active)", rec.User)
			}
		}
		log.Printf("Skipped — %s (focus.sudoers remains set).", reason)
		_ = sudoplan.SaveStatusReason(sys, reason)
		return reason
	}

	if err := sudoplan.Takeover(sys, plan, cfg.User, line, actions); err != nil {
		reason := fmt.Sprintf("takeover failed: %v", err)
		log.Printf("⚠️  Sudo takeover failed and was rolled back: %v", err)
		_ = sudoplan.SaveStatusReason(sys, reason)
		return reason
	}
	if err := sudoplan.SyncPolkitAdmin(sys, cfg.User, allowed); err != nil {
		log.Printf("⚠️  Couldn't sync polkit admin rule: %v", err)
	}
	_ = sudoplan.SaveStatusReason(sys, "")
	if len(actions.Groups) > 0 {
		log.Println("✓ Sudo takeover active. Group removal applies from your next login; already-open shells keep their current groups until then.")
	} else {
		log.Println("✓ Sudo takeover active.")
	}
	return ""
}

// RestoreSudo offers to give sudo back when focus.sudoers is turned off in
// `sudo glocker -edit` while focus is not active.
func RestoreSudo(cfg *config.Config) {
	sys := sudoplan.Default()
	if !sudoplan.Active(sys) {
		_ = sudoplan.SaveStatusReason(sys, "")
		return
	}
	rec, err := sudoplan.LoadRecord(sys)
	if err != nil {
		log.Printf("⚠️  Couldn't read sudo takeover record: %v", err)
		return
	}
	log.Printf("focus.sudoers is now off, but glocker still manages %s's sudo via /etc/sudoers.d/glocker.", rec.User)
	if len(rec.RemovedGroups) > 0 {
		log.Printf("   Restored group membership (%s) applies on next login; removing the drop-in takes effect immediately.", strings.Join(rec.RemovedGroups, ", "))
	}
	if term.IsTerminal(int(os.Stdin.Fd())) && !confirm("Restore original sudo access now? [Y/n] ") {
		log.Println("Kept sudo takeover in place with allowed_sudoers_line.")
		return
	}
	if err := sudoplan.Restore(sys); err != nil {
		log.Printf("⚠️  Couldn't restore sudo access: %v", err)
		return
	}
	log.Println("✓ Original sudo access restored.")
}

// releaseLegacyLine handles an upgrade where the sudo window can't be taken
// over: an older version's GLOCKER-MANAGED line in /etc/sudoers would otherwise
// stay frozen at whatever it last said, possibly the blocked line. It's set to
// the allowed line and left for the user to keep or remove.
func releaseLegacyLine(cfg *config.Config) {
	data, err := os.ReadFile(config.SudoersPath)
	if err != nil || !strings.Contains(string(data), config.SudoersMarker) {
		return
	}
	if err := replaceBlockedWithAllowed(cfg); err != nil {
		log.Printf("⚠️  Couldn't reset the old %s line in %s: %v", config.SudoersMarker, config.SudoersPath, err)
		return
	}
	log.Printf("   The old %s line in %s now holds the allowed line; remove it with visudo if you don't want it.", config.SudoersMarker, config.SudoersPath)
}

func confirm(prompt string) bool {
	os.Stdout.WriteString(prompt)
	ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	ans = strings.ToLower(strings.TrimSpace(ans))
	return ans == "" || strings.HasPrefix(ans, "y")
}
