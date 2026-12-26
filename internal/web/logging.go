package web

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"time"

	"glocker/internal/config"
	"glocker/internal/reports"
	"glocker/internal/state"
)

// LogBlockedAccess records a direct hit on a blocked domain to the reports log,
// in the exact format reports.ParseReportsLog reads, so blocked-site accesses
// (curl, a browser navigating to a blocked domain) reach glockpeek. Without this
// they were only counted in memory (for -status and the lock threshold) and never
// synced. The domain is the "keyword" field so the dashboard can show what was hit.
func LogBlockedAccess(cfg *config.Config, host, rawURL string) error {
	return reports.AppendViolation(cfg.Content.Monitoring.LogFile, reports.ReportTypeWebAccess, host, rawURL, host)
}

// LogContentReport logs a content monitoring report from the browser extension.
func LogContentReport(cfg *config.Config, report *state.ContentReport) error {
	logFile := cfg.Content.Monitoring.LogFile
	if logFile == "" {
		logFile = config.DefaultReportsLogFile
	}

	// Create log entry
	timestamp := time.Unix(report.Timestamp/1000, 0).Format("2006-01-02 15:04:05")
	logEntry := fmt.Sprintf("[%s] | %s | %s", timestamp, report.Trigger, report.URL)
	if report.Domain != "" {
		logEntry += fmt.Sprintf(" | %s", report.Domain)
	}
	logEntry += "\n"

	// Append to log file
	file, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}
	defer file.Close()

	_, err = file.WriteString(logEntry)
	if err != nil {
		return fmt.Errorf("failed to write to log file: %w", err)
	}

	return nil
}

// logLifecycleEntry logs an install, focus, pause, resume, or uninstall event.
func logLifecycleEntry(cfg *config.Config, entryType, reason, note string) error {
	logFile := cfg.Lifecycle.LogFile
	if logFile == "" {
		logFile = config.DefaultLifecycleLogFile
	}

	entry := state.LifecycleLogEntry{
		Timestamp: time.Now(),
		Type:      entryType,
		Reason:    reason,
		Note:      note,
	}

	// Convert to JSON
	jsonData, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("failed to marshal lifecycle entry: %w", err)
	}

	// Append to log file
	file, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("failed to open lifecycle log file: %w", err)
	}
	defer file.Close()

	// Write JSON entry with newline
	_, err = file.WriteString(string(jsonData) + "\n")
	if err != nil {
		return fmt.Errorf("failed to write to lifecycle log file: %w", err)
	}

	slog.Debug("Logged lifecycle entry", "type", entryType, "reason", reason, "note", note, "log_file", logFile)
	return nil
}

// LogLifecycleEvent appends a lifecycle event (e.g. pause, hard_pause, resume)
// to the lifecycle JSONL log.
func LogLifecycleEvent(cfg *config.Config, entryType, reason, note string) error {
	return logLifecycleEntry(cfg, entryType, reason, note)
}

// LogUninstallEntry logs an uninstall request with details.
func LogUninstallEntry(cfg *config.Config, reason, note string) error {
	return logLifecycleEntry(cfg, "uninstall", reason, note)
}

// LogInstallEntry logs an installation event.
func LogInstallEntry() error {
	// Use default log file since config may not be loaded yet during install
	entry := state.LifecycleLogEntry{
		Timestamp: time.Now(),
		Type:      "install",
	}

	jsonData, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("failed to marshal install entry: %w", err)
	}

	file, err := os.OpenFile(config.DefaultLifecycleLogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("failed to open lifecycle log file: %w", err)
	}
	defer file.Close()

	_, err = file.WriteString(string(jsonData) + "\n")
	if err != nil {
		return fmt.Errorf("failed to write to lifecycle log file: %w", err)
	}

	slog.Debug("Logged install entry", "log_file", config.DefaultLifecycleLogFile)
	return nil
}
