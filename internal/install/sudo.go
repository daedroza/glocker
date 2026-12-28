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

// TakeOverSudo sets up glocker's last-match-wins /etc/sudoers.d/zz-glocker
// negation drop-in and focus-only polkit rule so focus.sudoers can restrict
// sudo during active focus without removing the user from sudo/wheel.
// Existing legacy gpasswd -d takeovers are migrated automatically.
// Returns the distinct status reason if setup was skipped or failed.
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
	plan, _, ok := sudoplan.Detect(sys)
	if !ok {
		plan = sudoplan.Plan{Name: "generic"}
	}
	if sudoplan.Active(sys) {
		restored, err := sudoplan.MigrateLegacy(sys)
		if err != nil {
			reason := fmt.Sprintf("legacy sudo migration failed: %v", err)
			log.Printf("⚠️  Couldn't migrate legacy sudo takeover: %v", err)
			_ = sudoplan.SaveStatusReason(sys, reason)
			return reason
		}
		if len(restored) > 0 {
			log.Printf("✓ Restored %s to %s (log out and back in once so your session picks up the restored group).", cfg.User, strings.Join(restored, ", "))
		}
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
	applyState := func() error {
		if allowed {
			if err := sudoplan.ClearBlocked(sys); err != nil {
				return err
			}
		} else {
			if err := sudoplan.WriteBlocked(sys, cfg.User, cfg.Sudoers.BlockedSudoersLine); err != nil {
				return err
			}
		}
		if err := sudoplan.SyncPolkitAdmin(sys, cfg.User, allowed); err != nil {
			log.Printf("⚠️  Couldn't sync polkit rule: %v", err)
		}
		return nil
	}

	if !actions.LegacyLine && sudoplan.Active(sys) {
		rec, rerr := sudoplan.LoadRecord(sys)
		if rerr == nil && rec.User == cfg.User {
			if err := applyState(); err != nil {
				log.Printf("⚠️  Couldn't refresh sudoers drop-in: %v", err)
				return err.Error()
			}
			_ = sudoplan.SaveStatusReason(sys, "")
			log.Println("✓ Sudo blocking (zz-glocker) already in place")
			return ""
		}
	}

	log.Printf("Enabling sudo blocking for %s (%s):", cfg.User, plan.Name)
	for _, l := range actions.Describe(sys, cfg.User) {
		log.Printf("   %s", l)
	}
	log.Println("   Your user stays in its admin group; native sudo and desktop polkit work untouched outside active focus.")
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

	if err := sudoplan.Takeover(sys, plan, cfg.User, actions); err != nil {
		reason := fmt.Sprintf("takeover failed: %v", err)
		log.Printf("⚠️  Sudo blocking setup failed: %v", err)
		_ = sudoplan.SaveStatusReason(sys, reason)
		return reason
	}
	if err := applyState(); err != nil {
		log.Printf("⚠️  Couldn't apply initial sudo state: %v", err)
	}
	_ = sudoplan.SaveStatusReason(sys, "")
	log.Println("✓ Sudo blocking active (takes effect immediately; no logout required).")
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
	log.Printf("focus.sudoers is now off, but glocker still manages %s's sudo via /etc/sudoers.d/%s.", rec.User, sudoplan.DropInName)
	if len(rec.RemovedGroups) > 0 {
		log.Printf("   Restored group membership (%s) applies on next login; removing the drop-in takes effect immediately.", strings.Join(rec.RemovedGroups, ", "))
	}
	if term.IsTerminal(int(os.Stdin.Fd())) && !confirm("Restore original sudo access now? [Y/n] ") {
		log.Println("Kept sudo takeover in place (sudo stays unblocked while focus is inactive).")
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
