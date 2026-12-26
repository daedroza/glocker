package cli

import (
	"fmt"
	"log"
	"log/slog"
	"sort"
	"strings"
	"time"

	"glocker/internal/config"
	"glocker/internal/enforcement"
	"glocker/internal/monitoring"
	"glocker/internal/schedule"
	"glocker/internal/state"
	"glocker/internal/sudoplan"
	"glocker/internal/syncer"
)

// ServiceState is what the caller knows about the daemon when rendering status.
type ServiceState int

const (
	// ServiceOnline: the daemon answered over the socket (server-side render).
	ServiceOnline ServiceState = iota
	// ServiceUnknown: the client couldn't reach the socket — almost always
	// because it isn't in the glocker group (or hasn't logged in again since
	// install), so the daemon may well be running; we can't query it from here.
	ServiceUnknown
	// ServiceDown: we had the rights to reach the socket but nothing was there.
	ServiceDown
)

// Version is the build version surfaced in -status. main stamps it from the
// binary's -ldflags value (git describe); it stays "dev" for a plain `go build`.
var Version = "dev"

// sudoTakenOver reports whether install recorded a sudo takeover — without
// one focus.sudoers restricts nothing. A var so tests can stand one in.
var sudoTakenOver = func() bool { return sudoplan.Active(sudoplan.Default()) }

// GetStatusResponse returns a formatted runtime status report. svc says what the
// caller knows about the daemon so the service line can't contradict reality
// (e.g. a non-root client that can't reach the socket must not claim "offline").
func GetStatusResponse(cfg *config.Config, svc ServiceState) string {
	now := time.Now()
	f := newFrame("glocker", " · runtime status")

	// Meta.
	f.spacer()
	f.row("time", now.Format("2006-01-02 15:04:05"))
	f.row("version", Version)
	switch svc {
	case ServiceOnline:
		f.row("service", good("●")+" online")
	case ServiceDown:
		f.row("service", alert("○")+" offline"+dim(" · daemon not running"))
	default: // ServiceUnknown
		f.row("service", accent("◌")+" unknown"+dim(" · can't reach the daemon — join the glocker group (log out and in after install) or use sudo"))
	}

	// Focus session state (controls domains, programs, sudo, and violations).
	focus := state.GetFocus()
	var enabledBlockers []string
	if cfg.Focus.Domains {
		enabledBlockers = append(enabledBlockers, "domains")
	}
	if cfg.Focus.Programs {
		enabledBlockers = append(enabledBlockers, "programs")
	}
	if cfg.Focus.Sudoers {
		enabledBlockers = append(enabledBlockers, "sudo")
	}
	if cfg.Focus.ViolationTracking {
		enabledBlockers = append(enabledBlockers, "violations")
	}
	f.head("focus")
	switch {
	case focus.Mode == state.FocusActive && state.FocusActiveAt(now):
		label := "permanent"
		if !focus.Permanent {
			label = fmt.Sprintf("%v remaining", focus.EndsAt.Sub(now).Round(time.Minute))
		}
		if len(enabledBlockers) > 0 {
			label += " · " + strings.Join(enabledBlockers, ", ")
		}
		f.row("state", good("active")+dim("   "+label))
	case focus.Mode == state.FocusPaused:
		rem := focus.PauseEndsAt.Sub(now).Round(time.Minute)
		if rem < 0 {
			rem = 0
		}
		extra := ""
		if !focus.Permanent && focus.PausedRemaining > 0 {
			extra = fmt.Sprintf(" · %v left after resume", focus.PausedRemaining.Round(time.Minute))
		}
		f.row("state", accent("paused")+dim(fmt.Sprintf("   resumes in %v%s", rem, extra)))
	default:
		if len(enabledBlockers) > 0 {
			f.row("state", dim("idle · configured: "+strings.Join(enabledBlockers, ", ")))
		} else {
			f.row("state", dim("idle · no blockers configured (run sudo glocker -edit)"))
		}
	}

	// Get blocked domain count from enforcement state
	_, blockedCount, _ := enforcement.GetEnforcementState()

	f.head("domains")
	if !cfg.Focus.Domains {
		f.row("blocking", alert("off"))
	} else {
		f.row("blocked", fmt.Sprintf("%d", blockedCount))
		// Domains added this session via `glocker -block` (in memory only). They're
		// already counted in "blocked" above; list them by name so the runtime block
		// is visible, not just a bumped number.
		if rt := enforcement.GetRuntimeDomains(); len(rt) > 0 {
			f.row("added", fmt.Sprintf("%d", len(rt))+dim("   this session"))
			for _, name := range rt {
				f.detail(name)
			}
		}
	}

	f.head("programs")
	if cfg.Focus.Programs {
		state.ProgramsMu.RLock()
		programCount := len(cfg.Programs.List)
		state.ProgramsMu.RUnlock()
		f.row("forbidden", good("enforced")+dim(fmt.Sprintf("   %d listed", programCount)))
	} else {
		f.row("forbidden", alert("off"))
	}
	// Programs added this session via `glocker -block-app` (killed during focus,
	// in memory only). Counted in "listed" above; name them so the runtime block shows.
	if rt := enforcement.GetRuntimePrograms(); len(rt) > 0 {
		f.row("added", fmt.Sprintf("%d", len(rt))+dim("   this session"))
		for _, name := range rt {
			f.detail(name)
		}
	}

	// Sudoers restriction state: whether sudo is gated, and if so whether it's
	// currently permitted or blocked (per focus state).
	f.head("sudo")
	forced := enforcement.IsSudoForceLocked()
	takenOver := sudoTakenOver()
	if !cfg.Focus.Sudoers && !forced {
		if takenOver {
			f.row("restriction", dim("managed · currently allowed (focus.sudoers off)"))
		} else {
			f.row("restriction", dim("unrestricted"))
		}
	} else if !takenOver {
		reason := sudoplan.LoadStatusReason(sudoplan.Default())
		if reason == "" {
			reason = "no sudo takeover on this system"
		}
		f.row("access", alert("not restricted")+dim(" · "+reason+" (run sudo glocker -edit)"))
	} else {
		if forced {
			// `glocker -lock` force-blocked sudo outside focus.
			f.row("access", alert("blocked")+dim(" now · forced by -lock"))
		} else if enforcement.IsSudoAllowed(cfg, now) {
			f.row("access", good("allowed")+dim(" now · managed (blocked during focus)"))
		} else {
			f.row("access", alert("blocked")+dim(" now · focus active"))
		}
	}

	// What's about to change (for example, a paused focus session resuming).
	f.section("upcoming", fmt.Sprintf(" · next %dm", int(schedule.DefaultHorizon.Minutes())))
	renderUpcoming(f, schedule.Upcoming(cfg, now, schedule.DefaultHorizon), now)

	// Show violation tracking status
	if cfg.Focus.ViolationTracking {
		violations := state.GetViolations()
		cutoff := now.Add(-time.Duration(cfg.ViolationTracking.TimeWindowMinutes) * time.Minute)
		recent := make([]state.Violation, 0)
		for _, v := range violations {
			if v.Timestamp.After(cutoff) {
				recent = append(recent, v)
			}
		}

		// Colour the recent count only when it has hit the threshold — otherwise
		// it's just a number.
		recentCount := fmt.Sprintf("%d / %d", len(recent), cfg.ViolationTracking.MaxViolations)
		if cfg.ViolationTracking.MaxViolations > 0 && len(recent) >= cfg.ViolationTracking.MaxViolations {
			recentCount = alertB(recentCount)
		}
		f.head("violations")
		f.row("recent", recentCount+dim(fmt.Sprintf("   %dm window", cfg.ViolationTracking.TimeWindowMinutes)))
		f.row("total", fmt.Sprintf("%d", len(violations)))

		// Show the most recent violations in the active window so the
		// user can see *what* tripped the counter, not just *how many*.
		if len(recent) > 0 {
			const maxShown = 5
			// Sort newest-first. We can't rely on slice order: RecordViolation
			// stamps time.Now() *before* taking the append lock, and violations
			// arrive from independent goroutines (the forbidden-program killer,
			// the /report web handler, content reports), so under a burst they
			// can land out of timestamp order.
			sort.Slice(recent, func(i, j int) bool {
				return recent[i].Timestamp.After(recent[j].Timestamp)
			})
			for i := 0; i < len(recent) && i < maxShown; i++ {
				v := recent[i]
				target := v.Host
				if target == "" {
					target = v.URL
				}
				f.detail(dim(v.Timestamp.Format("15:04:05")) + "  " + v.Type + dim("  "+target))
			}
			if len(recent) > maxShown {
				f.detail(dim(fmt.Sprintf("… and %d more", len(recent)-maxShown)))
			}
		}
	}

	// Show panic mode status
	panicUntil := state.GetPanicUntil()
	if !panicUntil.IsZero() && now.Before(panicUntil) {
		remaining := panicUntil.Sub(now)
		f.head("panic")
		f.row("state", alertB("active")+dim("  ")+alert(fmt.Sprintf("%v remaining", remaining.Round(time.Second))))
	}

	// Show glockpeek sync status.
	f.section("sync", " · glockpeek")
	if !cfg.Sync.Enabled {
		f.row("status", dim("disabled"))
	} else {
		ss := state.GetSyncSummary()
		// A `glocker -resync` backfill in flight — one large push that can take a
		// while; surface it so the status doesn't look idle mid-resync.
		if state.IsResyncing() {
			f.row("resync", good("backfilling…")+dim(" re-pushing local records"))
		}
		// Records sitting in the local logs that the next push will carry.
		pending := formatSyncCounts(syncer.PendingCounts(cfg, ss.Cursors))
		interval := cfg.Sync.Interval()
		if ss.LastSyncAt.IsZero() {
			f.row("status", "enabled"+dim(" — nothing pushed yet"))
			f.row("pending", pending)
		} else {
			f.row("status", "last push "+dim(fmt.Sprintf("%s ago", now.Sub(ss.LastSyncAt).Round(time.Second))))
			nextIn := ss.LastSyncAt.Add(interval).Sub(now).Round(time.Second)
			if nextIn > 0 {
				f.row("pending", pending+dim(fmt.Sprintf("   next in %s", nextIn)))
			} else {
				f.row("pending", pending+dim("   next imminent"))
			}
		}
		// Whether records are encrypted before upload (end-to-end) or sent as plaintext.
		if cfg.Sync.Encryption() {
			f.row("encryption", good("on")+dim(" — end-to-end before upload"))
		} else {
			f.row("encryption", alert("off")+dim(" — uploaded as plaintext"))
		}
		// Surface the most recent push failure (e.g. a require_encryption 422) so a
		// stuck sync is visible without digging through the journal.
		if ss.LastError != "" {
			f.row("error", alert(ss.LastError)+dim(fmt.Sprintf("   %s ago", now.Sub(ss.LastErrorAt).Round(time.Second))))
		}
	}

	return f.close() + "\nEND\n"
}

// renderUpcoming writes the near-future restrictions into the status frame: a
// count, then one line per change with its wall-clock time, how long away it is,
// and what it does. Everything listed is something being taken away, so every
// line is red — schedule.Upcoming reports no loosening (that's `-info`).
func renderUpcoming(f *frame, changes []schedule.Change, now time.Time) {
	if len(changes) == 0 {
		f.row("changes", dim("none scheduled"))
		return
	}
	f.row("changes", fmt.Sprintf("%d", len(changes)))

	const maxShown = 6
	for i, c := range changes {
		if i == maxShown {
			f.detail(dim(fmt.Sprintf("… and %d more", len(changes)-maxShown)))
			break
		}
		// Round the countdown UP: a change 6m20s away is "in 7m", never "in 6m",
		// so the number is never optimistic about how long you have. It sits in a
		// fixed column next to the wall clock, leaving the variable-length domain
		// or program name last where it can run long without breaking alignment.
		mins := int((c.At.Sub(now) + time.Minute - 1) / time.Minute)
		f.detail(dim(c.At.Format("15:04")) + dim(fmt.Sprintf("  in %2dm   ", mins)) + alert(padRight(c.Verb(), 7)) + c.Label())
	}
}

// formatSyncCounts renders per-source sync counts in a stable order, skipping
// zeros, with a total, e.g. "2 violations, 2 usage (4 records)".
func formatSyncCounts(m map[string]int) string {
	order := []string{"violations", "unblocks", "lifecycle", "usage", "heartbeat"}
	var parts []string
	total := 0
	for _, k := range order {
		if n := m[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
			total += n
		}
	}
	if total == 0 {
		return "0 records"
	}
	return fmt.Sprintf("%s (%d records)", strings.Join(parts, ", "), total)
}

// GetInfoResponse returns a formatted configuration information report in the
// same framed style as -status (see the frame helper in style.go).
func GetInfoResponse(cfg *config.Config) string {
	f := newFrame("glocker", " · configuration")

	// Domains: total count blocked during active focus.
	_, blockedCount, _ := enforcement.GetEnforcementState()
	f.head("domains")
	f.row("blocked", fmt.Sprintf("%d", blockedCount))

	// Forbidden programs killed during active focus.
	state.ProgramsMu.RLock()
	programs := make([]config.ForbiddenProgram, len(cfg.Programs.List))
	copy(programs, cfg.Programs.List)
	state.ProgramsMu.RUnlock()
	if cfg.Focus.Programs && len(programs) > 0 {
		names := make([]string, len(programs))
		for i, p := range programs {
			names[i] = p.Name
		}
		f.head("programs")
		f.row("killed in focus", strings.Join(names, ", "))
	}

	// Programs killed on `glocker -block` (browser DNS-cache flush).
	if len(cfg.Domains.KillOnBlock) > 0 {
		f.head("kill on block")
		f.row("programs", strings.Join(cfg.Domains.KillOnBlock, ", "))
		f.detail(dim("terminated on `glocker -block` to flush browser DNS caches"))
	}

	// Sudoers: sudo is blocked while focus is active.
	if cfg.Focus.Sudoers {
		f.head("sudo")
		f.row("user", cfg.User)
		f.row("mode", "blocked during active focus")
	}

	// Extension keywords.
	if len(cfg.Content.Keywords.URLKeywords) > 0 || len(cfg.Content.Keywords.ContentKeywords) > 0 {
		f.head("keywords")
		if n := len(cfg.Content.Keywords.URLKeywords); n > 0 {
			f.row(fmt.Sprintf("url (%d)", n), strings.Join(cfg.Content.Keywords.URLKeywords, ", "))
		}
		if n := len(cfg.Content.Keywords.ContentKeywords); n > 0 {
			f.row(fmt.Sprintf("content (%d)", n), strings.Join(cfg.Content.Keywords.ContentKeywords, ", "))
		}
		if n := len(cfg.Content.Keywords.Whitelist); n > 0 {
			f.row("whitelisted", fmt.Sprintf("%d domains", n))
		}
	}

	return f.close() + "\nEND\n"
}

// ProcessBlockRequest adds domains in memory to the block list for the active or next focus session.
func ProcessBlockRequest(cfg *config.Config, hostsStr string) {
	slog.Debug("Processing block request", "hosts", hostsStr)

	var validDomains []string
	hosts := strings.Split(hostsStr, ",")
	for _, host := range hosts {
		host = config.NormalizeHost(host)
		if host == "" {
			continue
		}
		if err := config.ValidateDomainName(host); err != nil {
			log.Printf("ERROR: Rejecting domain %q: %v", host, err)
			continue
		}
		validDomains = append(validDomains, host)
	}

	if len(validDomains) == 0 {
		log.Printf("No valid domains to block")
		return
	}

	// Register in memory only — never written to the config file (which
	// `make full-install` regenerates from conf/conf.yaml). ForceEnforcement
	// re-merges these onto the reloaded config on every enforcement cycle, so
	// they last for the life of the daemon but vanish on restart/reinstall.
	runtimeDomains := make([]config.Domain, 0, len(validDomains))
	for _, host := range validDomains {
		runtimeDomains = append(runtimeDomains, config.Domain{Name: host})
		log.Printf("BLOCKED (in-memory): %s", host)
	}
	enforcement.AddRuntimeDomains(runtimeDomains)

	// Force enforcement to apply changes immediately so /etc/hosts has the new
	// entries before we kill browsers — they re-resolve against the updated file.
	enforcement.ForceEnforcement(cfg)

	// Kill configured programs (typically browsers) only when blocking is live,
	// so their internal DNS caches drop and the new blocks take effect right away.
	if cfg.Focus.Domains && state.FocusActiveAt(time.Now()) {
		monitoring.KillOnBlock(cfg)
	} else {
		log.Printf("Queued in memory for next active focus session with domains enabled")
	}
}

// ProcessBlockAppRequest adds programs in memory to the forbidden-programs list
// so they are killed on sight during active focus sessions.
func ProcessBlockAppRequest(cfg *config.Config, programsStr string) {
	slog.Debug("Processing block-app request", "programs", programsStr)

	var validNames []string
	for _, name := range strings.Split(programsStr, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if err := config.ValidateProgramName(name); err != nil {
			log.Printf("ERROR: Rejecting program %q: %v", name, err)
			continue
		}
		validNames = append(validNames, name)
	}

	if len(validNames) == 0 {
		log.Printf("No valid programs to block")
		return
	}

	// Skip names already present in the in-memory config so we don't create
	// duplicate entries that the monitor would scan twice.
	// Append to the in-memory config the running monitor goroutine reads — this
	// is what makes newly blocked programs take effect. Kept in memory only,
	// never written to the config file (which `make full-install` regenerates),
	// so it lasts for the life of the daemon but vanishes on restart/reinstall.
	var added []string
	state.ProgramsMu.Lock()
	existing := make(map[string]bool, len(cfg.Programs.List))
	for _, p := range cfg.Programs.List {
		existing[p.Name] = true
	}
	for _, name := range validNames {
		if existing[name] {
			log.Printf("Program %s already blocked, skipping", name)
			continue
		}
		cfg.Programs.List = append(cfg.Programs.List, config.ForbiddenProgram{Name: name})
		existing[name] = true
		added = append(added, name)
		log.Printf("APP BLOCKED: %s (killed on sight)", name)
	}
	state.ProgramsMu.Unlock()
	// Record for -status visibility (enforcement reads cfg.Programs.List above;
	// this list is display-only, mirroring runtime -block domains).
	enforcement.AddRuntimePrograms(added)

	// Only kill matching processes immediately while program blocking is live.
	// Outside active focus (or when focus.programs is off), keep the additions in
	// memory so they take effect on the next active focus session.
	if cfg.Focus.Programs && state.FocusActiveAt(time.Now()) {
		monitoring.KillForbiddenNow(cfg, validNames)
	} else {
		log.Printf("Queued %d program(s) in memory for next active focus session", len(added))
	}
}

// ProcessPanicRequest activates panic mode for the specified duration.
func ProcessPanicRequest(cfg *config.Config) {
	if !cfg.Panic.Enabled {
		log.Printf("Panic mode is disabled (panic.enabled=false); ignoring -panic request")
		return
	}
	minutes := cfg.Panic.Duration
	if minutes <= 0 {
		minutes = 30 // sensible default when panic.duration is unset
	}

	panicUntil := time.Now().Add(time.Duration(minutes) * time.Minute)
	state.SetPanicUntil(panicUntil)

	log.Printf("⚠️  PANIC MODE ACTIVATED for %d minutes (until %s)", minutes, panicUntil.Format("15:04:05"))
	// The MonitorPanicMode goroutine handles the (re-)suspension.
}
