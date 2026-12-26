package enforcement

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"os"
	"slices"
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

	// Hosts file state
	hostsChecksum     string
	expectedHostsHash string
	lastBlockedCount  int

	// Time window domains - cached list of domains that have time windows (not always_block)
	// This is a small list (typically <10) vs 800K always_block domains
	timeWindowDomains []config.Domain

	// Unblockable domains - cached set of domain names that can be temporarily unblocked
	// This is a small set (typically <50) vs 800K permanent domains
	unblockableDomains map[string]bool // domain name -> true if unblockable

	// Config domain names - cached set of ALL domain names from config
	// Used to distinguish between "in config but permanent" vs "not in config at all"
	configDomainNames map[string]bool // domain name -> true if in config

	// Time window state - tracks which domains are in blocking period
	lastTimeWindowState map[string]bool // domain -> was blocked by time window

	// Temp unblock state
	lastTempUnblockCount int

	// Sudoers state
	lastSudoersLocked bool
	lastDomainsActive bool

	// sudoForceLocked is set when `glocker -lock` force-blocks sudo outside the
	// normal window logic. It is NOT fed into the enforcement decision (that
	// stays window-driven); it exists so -status can show the forced lock, and
	// it clears when an allow window later reverts sudo to "allowed".
	sudoForceLocked bool

	// sudoersRestoreFailed is set when disabling focus.sudoers failed to write
	// AllowedSudoersLine so EnforcementCheck retries until it succeeds.
	sudoersRestoreFailed bool

	// Browser policy sync state
	lastBrowserPoliciesActive bool
	browserPoliciesFailed     bool

	// Last enforcement time
	lastEnforcement time.Time

	// Config checksum for detecting config changes
	configChecksum string
}

var (
	enforcementState = &EnforcementState{
		lastTimeWindowState: make(map[string]bool),
		unblockableDomains:  make(map[string]bool),
		configDomainNames:   make(map[string]bool),
	}
)

// InitialEnforcement performs the initial full enforcement on daemon startup.
// This builds the hosts file, applies all protections, and stores the initial state.
func InitialEnforcement(cfg *config.Config) {
	now := time.Now()
	log.Printf("Performing initial enforcement at %s", now.Format("2006-01-02 15:04:05"))

	// Clean up expired temporary unblocks and reconcile focus boundaries.
	CleanupExpiredUnblocks(now)
	state.ReconcileFocus(now)

	domainsActive := cfg.Focus.Domains && state.FocusActiveAt(now)
	policiesActive := cfg.Focus.BrowserPolicies && state.FocusActiveAt(now)
	lastDomainsActive := domainsActive
	var blockedForPolicies []string
	var timeWindowState map[string]bool
	if domainsActive {
		// Cache the list of domains with time windows (small list, typically <10)
		// Domains without time windows are always blocked by default, so we only cache time-windowed domains
		var timeWindowDomains []config.Domain
		unblockableDomains := make(map[string]bool)
		configDomainNames := make(map[string]bool)
		for _, domain := range cfg.Domains.List {
			configDomainNames[domain.Name] = true
			if len(domain.BlockWindows) > 0 {
				timeWindowDomains = append(timeWindowDomains, domain)
			}
			if domain.Unblockable {
				unblockableDomains[domain.Name] = true
			}
		}
		enforcementState.mu.Lock()
		enforcementState.timeWindowDomains = timeWindowDomains
		enforcementState.unblockableDomains = unblockableDomains
		enforcementState.configDomainNames = configDomainNames
		enforcementState.mu.Unlock()
		log.Printf("Cached %d domains with time windows for state tracking", len(timeWindowDomains))
		log.Printf("Cached %d unblockable domains", len(unblockableDomains))
		log.Printf("Cached %d total domain names from config", len(configDomainNames))

		// Get domains to block
		blockedDomains := GetDomainsToBlock(cfg, now)
		if policiesActive {
			blockedForPolicies = blockedDomains
		}
		log.Printf("Initial enforcement: %d domains to block", len(blockedDomains))

		// Build and write hosts file
		if err := UpdateHosts(cfg, blockedDomains, false); err != nil {
			log.Printf("ERROR updating hosts: %v", err)
			// Leave lastDomainsActive false so the next EnforcementCheck retries.
			lastDomainsActive = false
		} else {
			// Store the expected hash of the hosts file
			if hash, err := computeFileChecksum(cfg.Domains.HostsPath); err == nil {
				enforcementState.mu.Lock()
				enforcementState.expectedHostsHash = hash
				enforcementState.lastBlockedCount = len(blockedDomains)
				enforcementState.mu.Unlock()
				log.Printf("Hosts file checksum stored: %s", hash[:16])
			}
		}

		// Build time window state BEFORE acquiring lock to avoid deadlock
		// (buildTimeWindowState also acquires RLock on the same mutex)
		timeWindowState = buildTimeWindowState(now)

		// Clear the large domain list from config to free memory
		// We've cached time-window domains and have the hosts file checksum
		// If we need to rebuild, we'll reload config from disk
		domainCount := len(cfg.Domains.List)
		cfg.Domains.List = nil
		log.Printf("Cleared %d domains from memory (kept %d time-window domains cached)", domainCount, len(timeWindowDomains))
	} else {
		if policiesActive {
			blockedForPolicies = GetDomainsToBlock(cfg, now)
		}
		// Reconcile downward: strip any stale glocker block left in hosts when
		// domain blocking was turned off between restarts.
		if err := CleanupHostsFile(cfg); err != nil {
			log.Printf("ERROR cleaning hosts file while domains are disabled: %v", err)
			// Leave lastDomainsActive true so the next EnforcementCheck retries cleanup.
			lastDomainsActive = true
		}
		enforcementState.mu.Lock()
		enforcementState.timeWindowDomains = nil
		enforcementState.unblockableDomains = make(map[string]bool)
		enforcementState.configDomainNames = make(map[string]bool)
		enforcementState.expectedHostsHash = ""
		enforcementState.lastBlockedCount = 0
		enforcementState.mu.Unlock()
		timeWindowState = make(map[string]bool)
		cfg.Domains.List = nil
		log.Println("Initial enforcement: domain blocking disabled (hosts file cleaned)")
	}

	// Sync optional extension-free browser policies
	browserPoliciesFailed := false
	if policiesActive {
		if err := browserpolicy.Sync(blockedForPolicies); err != nil {
			log.Printf("ERROR syncing browser policies: %v", err)
			browserPoliciesFailed = true
		}
	} else {
		if err := browserpolicy.Remove(); err != nil {
			log.Printf("ERROR removing browser policies: %v", err)
			browserPoliciesFailed = true
		}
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
			}
		}
	}

	tempUnblockCount := len(state.GetTempUnblocks())

	// Store time window state
	enforcementState.mu.Lock()
	enforcementState.lastTimeWindowState = timeWindowState
	enforcementState.lastTempUnblockCount = tempUnblockCount
	enforcementState.lastSudoersLocked = sudoersLocked
	enforcementState.sudoersRestoreFailed = sudoersRestoreFailed
	enforcementState.lastBrowserPoliciesActive = policiesActive
	enforcementState.browserPoliciesFailed = browserPoliciesFailed
	enforcementState.lastDomainsActive = lastDomainsActive
	enforcementState.lastEnforcement = now
	enforcementState.mu.Unlock()

	log.Println("Initial enforcement completed")
}

// EnforcementCheck performs a lightweight check and only applies changes if needed.
// This is called periodically and avoids rewriting files unless something changed.
func EnforcementCheck(cfg *config.Config) {
	now := time.Now()

	// Clean up expired temporary unblocks and advance elapsed focus boundaries.
	CleanupExpiredUnblocks(now)
	_, focusChanged := state.ReconcileFocus(now)
	domainsActive := cfg.Focus.Domains && state.FocusActiveAt(now)
	policiesActive := cfg.Focus.BrowserPolicies && state.FocusActiveAt(now)

	// Check what changed
	hostsNeedsUpdate := false
	sudoersNeedsUpdate := false
	reason := ""

	enforcementState.mu.RLock()
	lastTimeWindowState := enforcementState.lastTimeWindowState
	lastTempUnblockCount := enforcementState.lastTempUnblockCount
	lastSudoersLocked := enforcementState.lastSudoersLocked
	lastDomainsActive := enforcementState.lastDomainsActive
	expectedHostsHash := enforcementState.expectedHostsHash
	sudoersRestoreFailed := enforcementState.sudoersRestoreFailed
	lastBrowserPoliciesActive := enforcementState.lastBrowserPoliciesActive
	browserPoliciesFailed := enforcementState.browserPoliciesFailed
	enforcementState.mu.RUnlock()

	cleanupFailed := false
	currentTempUnblocks := len(state.GetTempUnblocks())
	if domainsActive {
		if !lastDomainsActive {
			hostsNeedsUpdate = true
			reason = "focus domain blocking activated"
		}
		// 1. Check if temp unblocks changed
		if !hostsNeedsUpdate && currentTempUnblocks != lastTempUnblockCount {
			hostsNeedsUpdate = true
			reason = "temp unblocks changed"
		}

		// 2. Check if time window state changed for any domain
		if !hostsNeedsUpdate {
			currentTimeWindowState := buildTimeWindowState(now)
			for domain, wasBlocked := range lastTimeWindowState {
				if currentTimeWindowState[domain] != wasBlocked {
					hostsNeedsUpdate = true
					reason = "time window state changed for " + domain
					break
				}
			}
			// Also check for new domains in current state
			if !hostsNeedsUpdate {
				for domain := range currentTimeWindowState {
					if _, exists := lastTimeWindowState[domain]; !exists {
						hostsNeedsUpdate = true
						reason = "new domain in time window state"
						break
					}
				}
			}
		}

		// 3. Check if hosts file was tampered with
		if !hostsNeedsUpdate && expectedHostsHash != "" {
			currentHash, err := computeFileChecksum(cfg.Domains.HostsPath)
			if err != nil {
				log.Printf("Warning: couldn't compute hosts checksum: %v", err)
			} else if currentHash != expectedHostsHash {
				hostsNeedsUpdate = true
				reason = "hosts file tampered"
				log.Printf("TAMPER DETECTED: hosts file checksum mismatch")
			}
		}
	} else if expectedHostsHash != "" || lastDomainsActive {
		if err := CleanupHostsFile(cfg); err != nil {
			log.Printf("ERROR cleaning hosts file while domains are inactive: %v", err)
			cleanupFailed = true
		} else {
			enforcementState.mu.Lock()
			enforcementState.timeWindowDomains = nil
			enforcementState.unblockableDomains = make(map[string]bool)
			enforcementState.configDomainNames = make(map[string]bool)
			enforcementState.expectedHostsHash = ""
			enforcementState.lastBlockedCount = 0
			enforcementState.mu.Unlock()
		}
	}

	// 4. Check if sudoers lock state changed (or retry downward restore when disabled)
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
			} else {
				sudoersRestoreFailed = false
			}
		} else {
			sudoersRestoreFailed = false
		}
	}

	// Apply updates if needed
	hostsUpdateFailed := false
	var reloadedBlockedDomains []string
	haveReloadedDomains := false
	if hostsNeedsUpdate {
		log.Printf("Hosts update needed: %s", reason)

		// Reload config from disk to get full domain list
		freshCfg, err := config.LoadConfig()
		if err != nil {
			log.Printf("ERROR: Failed to reload config for hosts update: %v", err)
			hostsUpdateFailed = true
		} else {
			mergeRuntimeDomains(freshCfg) // re-apply in-memory `-block` additions
			// Refresh cached time-window domains when activating from idle/pause.
			if !lastDomainsActive {
				var twd []config.Domain
				unbl := make(map[string]bool)
				names := make(map[string]bool)
				for _, d := range freshCfg.Domains.List {
					names[d.Name] = true
					if len(d.BlockWindows) > 0 {
						twd = append(twd, d)
					}
					if d.Unblockable {
						unbl[d.Name] = true
					}
				}
				enforcementState.mu.Lock()
				enforcementState.timeWindowDomains = twd
				enforcementState.unblockableDomains = unbl
				enforcementState.configDomainNames = names
				enforcementState.mu.Unlock()
			}
			blockedDomains := GetDomainsToBlock(freshCfg, now)
			reloadedBlockedDomains = blockedDomains
			haveReloadedDomains = true

			if freshCfg.Focus.Domains && state.FocusActiveAt(now) {
				if err := UpdateHosts(freshCfg, blockedDomains, false); err != nil {
					log.Printf("ERROR updating hosts: %v", err)
					hostsUpdateFailed = true
				} else {
					// Update stored hash
					if hash, err := computeFileChecksum(freshCfg.Domains.HostsPath); err == nil {
						enforcementState.mu.Lock()
						enforcementState.expectedHostsHash = hash
						enforcementState.lastBlockedCount = len(blockedDomains)
						enforcementState.mu.Unlock()
					}
				}
			}

			// freshCfg goes out of scope here, freeing the domain list
		}
	}

	// Sync or remove optional extension-free browser policies.
	nextBrowserPoliciesFailed := browserPoliciesFailed
	policiesNeedUpdate := policiesActive != lastBrowserPoliciesActive || browserPoliciesFailed || (policiesActive && (hostsNeedsUpdate || focusChanged))
	if policiesNeedUpdate {
		if policiesActive {
			domains := reloadedBlockedDomains
			if !haveReloadedDomains {
				if freshCfg, err := config.LoadConfig(); err != nil {
					log.Printf("ERROR: Failed to reload config for browser policies: %v", err)
					nextBrowserPoliciesFailed = true
				} else {
					mergeRuntimeDomains(freshCfg)
					domains = GetDomainsToBlock(freshCfg, now)
					haveReloadedDomains = true
				}
			}
			if haveReloadedDomains {
				if err := browserpolicy.Sync(domains); err != nil {
					log.Printf("ERROR syncing browser policies: %v", err)
					nextBrowserPoliciesFailed = true
				} else {
					nextBrowserPoliciesFailed = false
				}
			}
		} else {
			if err := browserpolicy.Remove(); err != nil {
				log.Printf("ERROR removing browser policies: %v", err)
				nextBrowserPoliciesFailed = true
			} else {
				nextBrowserPoliciesFailed = false
			}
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

	// Build time window state BEFORE acquiring lock to avoid deadlock
	var timeWindowState map[string]bool
	nextTempUnblockCount := currentTempUnblocks
	nextLastDomainsActive := domainsActive
	if hostsUpdateFailed {
		// Leave state unlatched so the next tick retries the failed hosts apply.
		timeWindowState = lastTimeWindowState
		nextTempUnblockCount = lastTempUnblockCount
		nextLastDomainsActive = false
	} else if cleanupFailed {
		timeWindowState = make(map[string]bool)
		nextLastDomainsActive = true
	} else if domainsActive {
		timeWindowState = buildTimeWindowState(now)
	} else {
		timeWindowState = make(map[string]bool)
	}
	sudoersLocked := lastSudoersLocked
	if cfg.Focus.Sudoers && !sudoersUpdateFailed {
		sudoersLocked = !IsSudoAllowed(cfg, now)
	}

	// Update state
	enforcementState.mu.Lock()
	enforcementState.lastTimeWindowState = timeWindowState
	enforcementState.lastTempUnblockCount = nextTempUnblockCount
	enforcementState.lastDomainsActive = nextLastDomainsActive
	enforcementState.sudoersRestoreFailed = sudoersRestoreFailed
	enforcementState.lastBrowserPoliciesActive = policiesActive
	enforcementState.browserPoliciesFailed = nextBrowserPoliciesFailed
	if cfg.Focus.Sudoers {
		enforcementState.lastSudoersLocked = sudoersLocked
	}
	enforcementState.lastEnforcement = now
	enforcementState.mu.Unlock()
}

// ForceEnforcement forces a full enforcement cycle, typically called after config reload or unblock.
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
	freshCfg.Content.Keywords = cfg.Content.Keywords // may have been modified via -add-keyword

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

// buildTimeWindowState creates a map of domain -> isBlockedByTimeWindow for current time.
// Uses the cached timeWindowDomains list (typically <10 domains) instead of iterating 800K domains.
func buildTimeWindowState(now time.Time) map[string]bool {
	result := make(map[string]bool)
	currentDay := now.Weekday().String()[:3]
	currentTime := now.Format("15:04")

	enforcementState.mu.RLock()
	domains := enforcementState.timeWindowDomains
	enforcementState.mu.RUnlock()

	for _, domain := range domains {
		blocked := false
		for _, window := range domain.BlockWindows {
			// For midnight-crossing windows, check previous day for early morning times
			dayToCheck := currentDay
			if window.Start > window.End && currentTime <= window.End {
				dayToCheck = now.AddDate(0, 0, -1).Weekday().String()[:3]
			}

			if !containsDay(window.Days, dayToCheck) {
				continue
			}

			if isInTimeWindow(currentTime, window.Start, window.End) {
				blocked = true
				break
			}
		}
		result[domain.Name] = blocked
	}

	return result
}

// isSudoersAllowed delegates to IsSudoAllowed so enforcement and status share
// one source of truth.
func isSudoersAllowed(cfg *config.Config, now time.Time) bool {
	return IsSudoAllowed(cfg, now)
}

// containsDay checks if a day is in the list of days.
func containsDay(days []string, day string) bool {
	return slices.Contains(days, day)
}

// isInTimeWindow checks if current time is within a time window.
func isInTimeWindow(currentTime, start, end string) bool {
	if start <= end {
		// Normal window (e.g., 09:00 to 17:00)
		return currentTime >= start && currentTime <= end
	}
	// Midnight-crossing window (e.g., 22:00 to 05:00)
	return currentTime >= start || currentTime <= end
}

// computeFileChecksum computes SHA256 checksum of a file.
func computeFileChecksum(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}

// GetEnforcementState returns a copy of the current enforcement state for status reporting.
func GetEnforcementState() (lastEnforcement time.Time, blockedCount int, hostsHash string) {
	enforcementState.mu.RLock()
	defer enforcementState.mu.RUnlock()
	return enforcementState.lastEnforcement, enforcementState.lastBlockedCount, enforcementState.expectedHostsHash
}

// GetTimeWindowDomains returns the cached list of domains with time windows.
func GetTimeWindowDomains() []config.Domain {
	enforcementState.mu.RLock()
	defer enforcementState.mu.RUnlock()
	return enforcementState.timeWindowDomains
}

// IsUnblockable checks if a domain can be temporarily unblocked.
// Returns: (canUnblock bool, inConfig bool)
// - canUnblock: true if domain can be unblocked
// - inConfig: true if domain was in the original config
func IsUnblockable(domain string) (canUnblock bool, inConfig bool) {
	enforcementState.mu.RLock()
	defer enforcementState.mu.RUnlock()

	inConfig = enforcementState.configDomainNames[domain]
	canUnblock = enforcementState.unblockableDomains[domain]

	// If not in config at all, allow unblock (backward compat for automated lists)
	if !inConfig {
		canUnblock = true
	}

	return canUnblock, inConfig
}

// InitializeTestCache initializes the enforcement state cache for testing.
// This is used by tests to set up the cache without running full enforcement.
func InitializeTestCache(domains []config.Domain) {
	unblockableDomains := make(map[string]bool)
	configDomainNames := make(map[string]bool)
	for _, domain := range domains {
		configDomainNames[domain.Name] = true
		if domain.Unblockable {
			unblockableDomains[domain.Name] = true
		}
	}
	enforcementState.mu.Lock()
	enforcementState.unblockableDomains = unblockableDomains
	enforcementState.configDomainNames = configDomainNames
	enforcementState.mu.Unlock()
}
