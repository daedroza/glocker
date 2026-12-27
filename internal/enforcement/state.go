package enforcement

import (
	"errors"
	"log"
	"sync"
	"time"

	"glocker/internal/browserpolicy"
	"glocker/internal/config"
	"glocker/internal/state"
	"glocker/internal/sudoplan"
)

// EnforcementState tracks the current state of enforcement to avoid unnecessary rewrites.
type EnforcementState struct {
	mu sync.RWMutex

	// Domain browser-policy state
	lastBlockedCount  int
	lastDomainsActive bool
	domainsFailed     bool

	// Sudoers state
	lastSudoersLocked bool

	// sudoForceLocked is set when `glocker -lock` force-blocks sudo outside focus.
	// It is NOT fed into the enforcement decision (that stays focus-driven); it
	// exists so -status can show the forced lock, and it clears when focus later
	// reverts sudo to "allowed".
	sudoForceLocked bool

	// sudoersRestoreFailed is set when disabling focus.sudoers failed to write
	// AllowedSudoersLine so EnforcementCheck retries until it succeeds.
	sudoersRestoreFailed bool

	// Last enforcement time
	lastEnforcement time.Time

	// Config checksum for detecting config changes
	configChecksum string
}

var enforcementState = &EnforcementState{}

// InitialEnforcement performs the initial full enforcement on daemon startup.
func InitialEnforcement(cfg *config.Config) {
	now := time.Now()
	log.Printf("Performing initial enforcement at %s", now.Format("2006-01-02 15:04:05"))

	// Reconcile elapsed focus boundaries.
	state.ReconcileFocus(now)

	domainsActive := cfg.Focus.Domains && state.FocusActiveAt(now)
	lastDomainsActive := domainsActive
	domainsFailed := false
	if domainsActive {
		blockedDomains := GetDomainsToBlock(cfg, now)
		log.Printf("Initial enforcement: %d domains to block via browser policies", len(blockedDomains))
		if err := browserpolicy.Sync(blockedDomains); err != nil {
			log.Printf("ERROR syncing browser policies: %v", err)
			domainsFailed = true
			lastDomainsActive = false
		} else {
			enforcementState.mu.Lock()
			enforcementState.lastBlockedCount = len(blockedDomains)
			enforcementState.mu.Unlock()
		}
		cfg.Domains.List = nil
	} else {
		if err := browserpolicy.Remove(); err != nil {
			log.Printf("ERROR removing browser policies: %v", err)
			domainsFailed = true
			lastDomainsActive = true
		}
		enforcementState.mu.Lock()
		enforcementState.lastBlockedCount = 0
		enforcementState.mu.Unlock()
		cfg.Domains.List = nil
		log.Println("Initial enforcement: domain blocking disabled (browser policies removed)")
	}

	// Update sudoers
	sudoersLocked := false
	sudoersRestoreFailed := false
	if cfg.Focus.Sudoers {
		wantLocked := !IsSudoAllowed(cfg, now)
		if err := UpdateSudoers(cfg, now, false, IsSudoForceLocked()); err != nil {
			log.Printf("ERROR updating sudoers: %v", err)
			if errors.Is(err, sudoplan.ErrNotTakenOver) {
				sudoersLocked = wantLocked
			} else {
				// Flip latched state so the next EnforcementCheck retries.
				sudoersLocked = !wantLocked
			}
		} else {
			sudoersLocked = wantLocked
		}
	} else if !IsSudoForceLocked() {
		// Reconcile downward: if sudo was taken over earlier and sudoers control
		// is now disabled, restore the allowed line so sudo isn't left stranded.
		if sys := sudoplan.Default(); sudoplan.Active(sys) && cfg.Sudoers.AllowedSudoersLine != "" {
			if err := sudoplan.WriteLine(sys, cfg.Sudoers.AllowedSudoersLine); err != nil {
				log.Printf("ERROR restoring allowed sudoers line while sudoers is disabled: %v", err)
				sudoersRestoreFailed = true
			} else if err := sudoplan.SyncPolkitAdmin(sys, cfg.User, true); err != nil {
				log.Printf("ERROR restoring polkit admin rule while sudoers is disabled: %v", err)
				sudoersRestoreFailed = true
			}
		}
	}

	enforcementState.mu.Lock()
	enforcementState.lastSudoersLocked = sudoersLocked
	enforcementState.sudoersRestoreFailed = sudoersRestoreFailed
	enforcementState.lastDomainsActive = lastDomainsActive
	enforcementState.domainsFailed = domainsFailed
	enforcementState.lastEnforcement = now
	enforcementState.mu.Unlock()

	log.Println("Initial enforcement completed")
}

// EnforcementCheck performs a lightweight check and only applies changes if needed.
func EnforcementCheck(cfg *config.Config) {
	now := time.Now()

	// Advance elapsed focus boundaries.
	_, focusChanged := state.ReconcileFocus(now)
	domainsActive := cfg.Focus.Domains && state.FocusActiveAt(now)

	sudoersNeedsUpdate := false

	enforcementState.mu.RLock()
	lastSudoersLocked := enforcementState.lastSudoersLocked
	lastDomainsActive := enforcementState.lastDomainsActive
	domainsFailed := enforcementState.domainsFailed
	sudoersRestoreFailed := enforcementState.sudoersRestoreFailed
	enforcementState.mu.RUnlock()

	nextDomainsFailed := domainsFailed
	nextLastDomainsActive := domainsActive
	domainsNeedUpdate := domainsActive != lastDomainsActive || domainsFailed || (domainsActive && focusChanged)
	if domainsNeedUpdate {
		if domainsActive {
			freshCfg, err := config.LoadConfig()
			if err != nil {
				log.Printf("ERROR: Failed to reload config for browser policies: %v", err)
				nextDomainsFailed = true
				nextLastDomainsActive = false
			} else {
				mergeRuntimeDomains(freshCfg)
				blockedDomains := GetDomainsToBlock(freshCfg, now)
				if freshCfg.Focus.Domains && state.FocusActiveAt(now) {
					if err := browserpolicy.Sync(blockedDomains); err != nil {
						log.Printf("ERROR syncing browser policies: %v", err)
						nextDomainsFailed = true
						nextLastDomainsActive = false
					} else {
						nextDomainsFailed = false
						enforcementState.mu.Lock()
						enforcementState.lastBlockedCount = len(blockedDomains)
						enforcementState.mu.Unlock()
					}
				}
			}
		} else {
			if err := browserpolicy.Remove(); err != nil {
				log.Printf("ERROR removing browser policies: %v", err)
				nextDomainsFailed = true
				nextLastDomainsActive = true
			} else {
				nextDomainsFailed = false
				enforcementState.mu.Lock()
				enforcementState.lastBlockedCount = 0
				enforcementState.mu.Unlock()
			}
		}
	}

	// Check if sudoers lock state changed (or retry downward restore when disabled)
	if cfg.Focus.Sudoers {
		currentSudoersLocked := !IsSudoAllowed(cfg, now)
		if currentSudoersLocked != lastSudoersLocked || focusChanged {
			sudoersNeedsUpdate = true
		}
		sudoersRestoreFailed = false
	} else if sudoersRestoreFailed && !IsSudoForceLocked() {
		if sys := sudoplan.Default(); sudoplan.Active(sys) && cfg.Sudoers.AllowedSudoersLine != "" {
			if err := sudoplan.WriteLine(sys, cfg.Sudoers.AllowedSudoersLine); err != nil {
				log.Printf("ERROR retrying restore of allowed sudoers line: %v", err)
			} else if err := sudoplan.SyncPolkitAdmin(sys, cfg.User, true); err != nil {
				log.Printf("ERROR retrying restore of polkit admin rule: %v", err)
			} else {
				sudoersRestoreFailed = false
			}
		} else {
			sudoersRestoreFailed = false
		}
	}

	sudoersUpdateFailed := false
	if sudoersNeedsUpdate {
		log.Printf("Sudoers update needed: lock state changed")
		if err := UpdateSudoers(cfg, now, false, false); err != nil {
			log.Printf("ERROR updating sudoers: %v", err)
			if !errors.Is(err, sudoplan.ErrNotTakenOver) {
				sudoersUpdateFailed = true
			}
		} else if IsSudoAllowed(cfg, now) {
			SetSudoForceLocked(false)
		}
	}

	sudoersLocked := lastSudoersLocked
	if cfg.Focus.Sudoers && !sudoersUpdateFailed {
		sudoersLocked = !IsSudoAllowed(cfg, now)
	}

	enforcementState.mu.Lock()
	enforcementState.lastDomainsActive = nextLastDomainsActive
	enforcementState.domainsFailed = nextDomainsFailed
	enforcementState.sudoersRestoreFailed = sudoersRestoreFailed
	if cfg.Focus.Sudoers {
		enforcementState.lastSudoersLocked = sudoersLocked
	}
	enforcementState.lastEnforcement = now
	enforcementState.mu.Unlock()
}

// ForceEnforcement forces a full enforcement cycle, typically called after config reload or -block.
// It reloads the config from disk since cfg.Domains.List was cleared after initial enforcement.
func ForceEnforcement(cfg *config.Config) {
	log.Println("Forcing full enforcement cycle...")

	// Reload config from disk to get full domain list (cfg.Domains.List was cleared)
	freshCfg, err := config.LoadConfig()
	if err != nil {
		log.Printf("ERROR: Failed to reload config for force enforcement: %v", err)
		return
	}

	// Re-apply runtime-only additions that were never written to disk.
	mergeRuntimeDomains(freshCfg)

	InitialEnforcement(freshCfg)
}

// runtimeExtra holds config additions made at runtime (domains via
// `glocker -block`) that are kept ONLY in memory, never written to the config
// file. They are re-merged onto the freshly loaded config on every enforcement
// cycle, so they last for the life of the daemon but vanish on restart or
// reinstall — the config file (regenerated by `make full-install`) stays the
// single source of truth.
var runtimeExtra = struct {
	mu       sync.Mutex
	domains  []config.Domain
	programs []string // names added via `glocker -block-app`, for -status visibility
}{}

// AddRuntimeDomains registers domains to block for the life of this daemon
// without persisting them. Duplicates (by name) are ignored.
func AddRuntimeDomains(domains []config.Domain) {
	runtimeExtra.mu.Lock()
	defer runtimeExtra.mu.Unlock()
	seen := make(map[string]bool, len(runtimeExtra.domains))
	for _, d := range runtimeExtra.domains {
		seen[d.Name] = true
	}
	for _, d := range domains {
		if !seen[d.Name] {
			runtimeExtra.domains = append(runtimeExtra.domains, d)
			seen[d.Name] = true
		}
	}
}

// mergeRuntimeDomains appends the in-memory runtime domains onto cfg.Domains.List so
// they take effect alongside the on-disk ones.
func mergeRuntimeDomains(cfg *config.Config) {
	runtimeExtra.mu.Lock()
	defer runtimeExtra.mu.Unlock()
	cfg.Domains.List = append(cfg.Domains.List, runtimeExtra.domains...)
}

// GetRuntimeDomains returns the names of domains added at runtime via
// `glocker -block`, so -status can list them distinctly from config domains.
func GetRuntimeDomains() []string {
	runtimeExtra.mu.Lock()
	defer runtimeExtra.mu.Unlock()
	names := make([]string, len(runtimeExtra.domains))
	for i, d := range runtimeExtra.domains {
		names[i] = d.Name
	}
	return names
}

// AddRuntimePrograms records program names blocked at runtime via
// `glocker -block-app` so -status can surface them. Enforcement itself reads
// these from cfg.Programs.List (appended in ProcessBlockAppRequest); this list
// is display-only. Duplicates are ignored.
func AddRuntimePrograms(names []string) {
	runtimeExtra.mu.Lock()
	defer runtimeExtra.mu.Unlock()
	seen := make(map[string]bool, len(runtimeExtra.programs))
	for _, n := range runtimeExtra.programs {
		seen[n] = true
	}
	for _, n := range names {
		if !seen[n] {
			runtimeExtra.programs = append(runtimeExtra.programs, n)
			seen[n] = true
		}
	}
}

// GetRuntimePrograms returns the program names added at runtime via
// `glocker -block-app`.
func GetRuntimePrograms() []string {
	runtimeExtra.mu.Lock()
	defer runtimeExtra.mu.Unlock()
	out := make([]string, len(runtimeExtra.programs))
	copy(out, runtimeExtra.programs)
	return out
}

// SetSudoForceLocked records whether `glocker -lock` has force-blocked sudo, for
// -status. See the sudoForceLocked field.
func SetSudoForceLocked(v bool) {
	enforcementState.mu.Lock()
	defer enforcementState.mu.Unlock()
	enforcementState.sudoForceLocked = v
}

// IsSudoForceLocked reports whether sudo is currently force-locked by -lock.
func IsSudoForceLocked() bool {
	enforcementState.mu.RLock()
	defer enforcementState.mu.RUnlock()
	return enforcementState.sudoForceLocked
}

// isSudoersAllowed delegates to IsSudoAllowed so enforcement and status share
// one source of truth.
func isSudoersAllowed(cfg *config.Config, now time.Time) bool {
	return IsSudoAllowed(cfg, now)
}

// GetEnforcementState returns a copy of the current enforcement state for status reporting.
func GetEnforcementState() (lastEnforcement time.Time, blockedCount int, _ string) {
	enforcementState.mu.RLock()
	defer enforcementState.mu.RUnlock()
	return enforcementState.lastEnforcement, enforcementState.lastBlockedCount, ""
}
