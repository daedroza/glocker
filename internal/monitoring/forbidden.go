package monitoring

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"glocker/internal/config"
	"glocker/internal/reports"
	"glocker/internal/state"
)

// Package-level hooks let tests exercise /proc scanning against a fake tree
// without sending real signals.
var (
	procDir    = "/proc"
	killSignal = syscall.Kill
	graceWait  = 10 * time.Second
	gracePoll  = 50 * time.Millisecond
)

// MonitorForbiddenPrograms continuously monitors and kills configured forbidden
// programs while focus mode is active.
func MonitorForbiddenPrograms(cfg *config.Config) {
	// Set default check interval if not specified
	checkInterval := cfg.Programs.CheckInterval
	if checkInterval == 0 {
		checkInterval = 5 // Default: check every 5 seconds
	}

	slog.Debug("Starting forbidden programs monitoring", "check_interval_seconds", checkInterval, "programs_count", len(cfg.Programs.List))

	ticker := time.NewTicker(time.Duration(checkInterval) * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now()
		if !cfg.Focus.Programs || !state.FocusActiveAt(now) {
			continue
		}

		slog.Debug("Checking for forbidden programs", "time", now.Format("15:04"))

		state.ProgramsMu.RLock()
		programs := make([]config.ForbiddenProgram, len(cfg.Programs.List))
		copy(programs, cfg.Programs.List)
		state.ProgramsMu.RUnlock()

		for _, program := range programs {
			killMatchingProcesses(cfg, program.Name)
		}
	}
}

// terminateMatching scans /proc for processes matching programName
// (case-insensitive substring of comm, /proc/<pid>/exe basename, or argv[0]
// basename), skipping PID 1, our own PID, systemd, and kernel tasks. It sends
// SIGTERM to all matches first, waits once for them to exit, and sends SIGKILL
// only to survivors. Returns descriptions of killed processes and match count.
func terminateMatching(programName string) (killed []string, matched int) {
	target := strings.ToLower(strings.TrimSpace(programName))
	if target == "" {
		return nil, 0
	}

	dir, err := os.Open(procDir)
	if err != nil {
		slog.Debug("Failed to open proc dir", "dir", procDir, "error", err)
		return nil, 0
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		slog.Debug("Failed to list proc dir", "dir", procDir, "error", err)
		return nil, 0
	}

	type procMatch struct {
		pid  int
		ppid int
		name string
	}
	selfPID := os.Getpid()
	buf := make([]byte, 8192)
	var matches []procMatch

	for _, entry := range names {
		pid, ok := parsePID(entry)
		if !ok || pid == 1 || pid == selfPID {
			continue
		}
		pidPath := procDir + "/" + entry
		commBytes, err := readProcFile(pidPath+"/comm", buf)
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commBytes))
		if comm == "" {
			continue
		}
		lowerComm := strings.ToLower(comm)
		if strings.Contains(lowerComm, "systemd") || strings.Contains(lowerComm, "kernel") {
			continue
		}

		isMatch := strings.Contains(lowerComm, target)
		if !isMatch {
			if exe, err := os.Readlink(pidPath + "/exe"); err == nil {
				base := strings.ToLower(filepath.Base(strings.TrimSuffix(exe, " (deleted)")))
				isMatch = strings.Contains(base, target)
			} else if cmdline, err := readProcFile(pidPath+"/cmdline", buf); err == nil && len(cmdline) > 0 {
				argv0 := cmdline
				if idx := bytes.IndexByte(cmdline, 0); idx >= 0 {
					argv0 = cmdline[:idx]
				}
				base := strings.ToLower(filepath.Base(string(argv0)))
				isMatch = strings.Contains(base, target)
			}
		}
		if !isMatch {
			continue
		}
		matches = append(matches, procMatch{pid: pid, ppid: readProcPPID(pidPath, buf), name: comm})
	}

	matched = len(matches)
	if matched == 0 {
		return nil, 0
	}

	// Send SIGTERM to root matched processes first so parents (e.g. Firefox's
	// main process) can cleanly flush state and shut down their children before
	// we signal survivors directly.
	matchSet := make(map[int]bool, len(matches))
	matchByPID := make(map[int]procMatch, len(matches))
	for _, m := range matches {
		matchSet[m.pid] = true
		matchByPID[m.pid] = m
	}

	var roots, children []procMatch
	for _, m := range matches {
		if !matchSet[m.ppid] {
			roots = append(roots, m)
		} else {
			children = append(children, m)
		}
	}
	if len(roots) == 0 {
		roots = matches
		children = nil
	}

	termed := make(map[int]bool, len(matches))
	rootSet := make(map[int]bool, len(roots))
	rootsTermed := 0
	for _, m := range roots {
		rootSet[m.pid] = true
		if err := killSignal(m.pid, syscall.SIGTERM); err == nil {
			termed[m.pid] = true
			rootsTermed++
			killed = append(killed, fmt.Sprintf("%s (PID: %d)", m.name, m.pid))
			log.Printf("KILLED PROGRAM: %s (PID: %d) - matched filter: %s", m.name, m.pid, programName)
		}
	}

	var pending []int
	if rootsTermed > 0 {
		for _, m := range matches {
			pending = append(pending, m.pid)
		}
	} else {
		for _, m := range children {
			pending = append(pending, m.pid)
		}
	}
	if len(pending) == 0 {
		return killed, matched
	}

	// Wait up to graceWait, returning early if all processes exit. Once no root
	// remains alive, send SIGTERM to any surviving child before escalating to SIGKILL.
	deadline := time.Now().Add(graceWait)
	for len(pending) > 0 {
		alive := pending[:0]
		rootAlive := false
		for _, pid := range pending {
			if killSignal(pid, 0) == nil {
				alive = append(alive, pid)
				if rootSet[pid] {
					rootAlive = true
				}
			}
		}
		pending = alive
		if len(pending) == 0 {
			break
		}
		if !rootAlive {
			for _, pid := range pending {
				if termed[pid] {
					continue
				}
				if err := killSignal(pid, syscall.SIGTERM); err == nil {
					termed[pid] = true
					m := matchByPID[pid]
					killed = append(killed, fmt.Sprintf("%s (PID: %d)", m.name, m.pid))
					log.Printf("KILLED PROGRAM: %s (PID: %d) - matched filter: %s", m.name, m.pid, programName)
				}
			}
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(gracePoll)
	}
	for _, pid := range pending {
		if err := killSignal(pid, syscall.SIGKILL); err == nil && !termed[pid] {
			termed[pid] = true
			m := matchByPID[pid]
			killed = append(killed, fmt.Sprintf("%s (PID: %d)", m.name, m.pid))
			log.Printf("KILLED PROGRAM: %s (PID: %d) - matched filter: %s", m.name, m.pid, programName)
		}
	}
	return killed, matched
}

// readProcPPID reads the parent PID from /proc/<pid>/stat, returning 0 on error
// so fake /proc trees without stat files remain compatible.
func readProcPPID(pidPath string, buf []byte) int {
	data, err := readProcFile(pidPath+"/stat", buf)
	if err != nil {
		return 0
	}
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+1 >= len(data) {
		return 0
	}
	fields := bytes.Fields(data[idx+1:])
	if len(fields) < 2 {
		return 0
	}
	ppid, ok := parsePID(string(fields[1]))
	if !ok {
		return 0
	}
	return ppid
}

func parsePID(name string) (int, bool) {
	if len(name) == 0 {
		return 0, false
	}
	pid := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		pid = pid*10 + int(c-'0')
	}
	return pid, true
}

// readProcFile reads a small /proc virtual file into buf without calling Stat.
func readProcFile(path string, buf []byte) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if n < len(buf) {
		return buf[:n], nil
	}
	rest, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if len(rest) == 0 {
		return buf[:n], nil
	}
	full := make([]byte, n+len(rest))
	copy(full, buf[:n])
	copy(full[n:], rest)
	return full, nil
}

// killMatchingProcesses finds and kills processes matching the given program
// name, recording a violation and sending accountability notifications.
func killMatchingProcesses(cfg *config.Config, programName string) {
	// Record violation only once per program name (not per subprocess). The
	// matched count is known before any kill is attempted, mirroring the
	// original behavior of recording on detection rather than success.
	_, matched := terminateMatching(programName)
	if matched > 0 {
		if cfg.Focus.ViolationTracking && state.FocusActiveAt(time.Now()) {
			RecordViolation(cfg, "forbidden_program", programName, fmt.Sprintf("Killed %d process(es)", matched))
		}
		// Persist so the kill reaches glockpeek — RecordViolation above is in-memory
		// only (feeds -status and the lock). The domain field carries the program name.
		if err := reports.AppendViolation(cfg.Content.Monitoring.LogFile, reports.ReportTypeForbiddenProgram, programName, programName, programName); err != nil {
			slog.Warn("failed to log forbidden-program kill to reports", "program", programName, "err", err)
		}
	}
}

// KillForbiddenNow immediately kills any processes matching the given program
// names, recording violations and sending accountability notifications just as
// the periodic monitor would. It is used by `glocker -block-app` so a freshly
// blocked program is terminated right away instead of waiting for the next
// monitor tick.
func KillForbiddenNow(cfg *config.Config, names []string) {
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		killMatchingProcesses(cfg, name)
	}
}

// KillOnBlock terminates the processes listed in cfg.Domains.KillOnBlock. It is meant to
// run right after a domain is blocked: browsers need to restart to reload
// updated managed policies. Unlike forbidden-program kills this is NOT recorded
// as a violation — closing a browser so it picks up updated policies is
// expected behavior, not an infraction.
func KillOnBlock(cfg *config.Config) {
	if len(cfg.Domains.KillOnBlock) == 0 {
		return
	}

	var allKilled []string
	for _, name := range cfg.Domains.KillOnBlock {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		killed, _ := terminateMatching(name)
		allKilled = append(allKilled, killed...)
	}

	if len(allKilled) > 0 {
		log.Printf("KILLED ON BLOCK: terminated %d process(es) to reload browser policies: %s",
			len(allKilled), strings.Join(allKilled, ", "))
	}
}
