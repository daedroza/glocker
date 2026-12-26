package enforcement

import (
	"log"
	"log/slog"
	"time"

	"glocker/internal/config"
	"glocker/internal/state"
	"glocker/internal/sudoplan"
)

// RunOnce performs a single enforcement cycle, applying all configured blocking mechanisms.
// It updates the hosts file and sudoers restrictions based on current time windows.
func RunOnce(cfg *config.Config, dryRun bool) {
	now := time.Now()
	slog.Debug("Starting enforcement run", "time", now.Format("2006-01-02 15:04:05"), "dry_run", dryRun)

	// Clean up expired temporary unblocks
	CleanupExpiredUnblocks(now)

	if cfg.Focus.Domains && state.FocusActiveAt(now) {
		blockedDomains := GetDomainsToBlock(cfg, now)
		slog.Debug("Domains to block determined", "count", len(blockedDomains))
		slog.Debug("Updating hosts file", "enabled", true)
		if err := UpdateHosts(cfg, blockedDomains, dryRun); err != nil {
			log.Printf("ERROR updating hosts: %v", err)
		}
	} else {
		slog.Debug("Hosts file management disabled; cleaning any stale entries")
		if !dryRun {
			if err := CleanupHostsFile(cfg); err != nil {
				log.Printf("ERROR cleaning hosts file: %v", err)
			}
		}
	}

	if cfg.Focus.Sudoers {
		slog.Debug("Updating sudoers configuration", "enabled", true)
		if err := UpdateSudoers(cfg, now, dryRun, false); err != nil {
			log.Printf("ERROR updating sudoers: %v", err)
		}
	} else {
		slog.Debug("Sudoers management disabled")
		if !dryRun {
			if sys := sudoplan.Default(); sudoplan.Active(sys) && cfg.Sudoers.AllowedSudoersLine != "" {
				if err := sudoplan.WriteLine(sys, cfg.Sudoers.AllowedSudoersLine); err != nil {
					log.Printf("ERROR restoring allowed sudoers line: %v", err)
				} else {
					SetSudoForceLocked(false)
				}
			}
		}
	}

	if cfg.Focus.Programs {
		slog.Debug("Forbidden programs monitoring", "enabled", true)
		// Note: Forbidden programs are monitored in a separate goroutine
		// This is just for status reporting
	} else {
		slog.Debug("Forbidden programs monitoring disabled")
	}

	slog.Debug("Enforcement run completed")
}

