package enforcement

import (
	"bytes"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/google/renameio/v2"

	"glocker/internal/config"
)

// flushDNSCacheFn is a package hook so tests can assert cache-flush behavior
// without invoking resolvectl on the host.
var flushDNSCacheFn = flushDNSCache

// flushDNSCache clears systemd-resolved's stub cache on a best-effort basis so
// newly blocked or unblocked hosts take effect without waiting for TTL expiry.
func flushDNSCache() {
	path, err := exec.LookPath("resolvectl")
	if err != nil {
		return
	}
	if out, err := exec.Command(path, "flush-caches").CombinedOutput(); err != nil {
		slog.Debug("resolvectl flush-caches failed", "err", err, "output", strings.TrimSpace(string(out)))
	}
}

// stripWWWPrefix removes a leading www. only if at least two labels remain, so
// a real name like www.com is never collapsed to a bare TLD.
func stripWWWPrefix(host string) string {
	withoutWWW := strings.TrimPrefix(host, "www.")
	if strings.Contains(withoutWWW, ".") {
		return withoutWWW
	}
	return host
}

// splitManagedHosts splits lines into entries before HostsMarkerStart and
// entries after HostsMarkerEnd. Legacy files without an end marker are treated
// as running to EOF.
func splitManagedHosts(lines []string) (before, after []string, markerFound bool) {
	inBlock := false
	for _, line := range lines {
		if !inBlock {
			if strings.Contains(line, config.HostsMarkerStart) {
				markerFound = true
				inBlock = true
				continue
			}
			before = append(before, line)
			continue
		}
		if strings.Contains(line, config.HostsMarkerEnd) {
			inBlock = false
			// Only keep lines after the first end marker; stop scanning for
			// another start marker so user edits below remain intact.
			afterStart := len(before) + 1
			for i, l := range lines[afterStart:] {
				if strings.Contains(l, config.HostsMarkerEnd) {
					after = append([]string(nil), lines[afterStart+i+1:]...)
					break
				}
			}
			return before, after, true
		}
	}
	return before, nil, markerFound
}

// writeFileAtomicPreserve atomically writes data to filePath while preserving
// symlink targets, permissions, and ownership, and skips writing when the
// existing content is already identical. Reports whether the file changed.
func writeFileAtomicPreserve(filePath string, data []byte) (bool, error) {
	if target, err := filepath.EvalSymlinks(filePath); err == nil {
		filePath = target
	}
	if current, err := os.ReadFile(filePath); err == nil && bytes.Equal(current, data) {
		return false, nil
	}
	mode := os.FileMode(0o644)
	uid, gid := -1, -1
	if info, err := os.Stat(filePath); err == nil {
		mode = info.Mode().Perm()
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	}
	t, err := renameio.TempFile("", filePath)
	if err != nil {
		return false, err
	}
	defer t.Cleanup()
	if _, err := t.Write(data); err != nil {
		return false, err
	}
	if err := t.Chmod(mode); err != nil {
		return false, err
	}
	if uid >= 0 && (uid != os.Getuid() || gid != os.Getgid()) {
		if err := t.Chown(uid, gid); err != nil {
			return false, err
		}
	}
	if err := t.CloseAtomicallyReplace(); err != nil {
		return false, err
	}
	return true, nil
}

// UpdateHosts updates the /etc/hosts file with blocked domains.
// It replaces the glocker managed section while preserving entries outside
// HostsMarkerStart..HostsMarkerEnd, deduplicates domains, and avoids
// double-prefixing www.
func UpdateHosts(cfg *config.Config, domains []string, dryRun bool) error {
	hostsPath := cfg.Domains.HostsPath
	slog.Debug("Starting hosts file update", "hosts_path", hostsPath, "domains_count", len(domains), "dry_run", dryRun)

	// Check if hosts file exists and get current permissions
	fileInfo, err := os.Stat(hostsPath)
	if err != nil && !os.IsNotExist(err) {
		slog.Debug("Failed to stat hosts file", "error", err)
		return fmt.Errorf("checking hosts file: %w", err)
	}
	if fileInfo != nil {
		slog.Debug("Hosts file info", "size", fileInfo.Size(), "mode", fileInfo.Mode(), "mod_time", fileInfo.ModTime())
	}

	// Read current hosts file
	content, err := os.ReadFile(hostsPath)
	if err != nil && !os.IsNotExist(err) {
		slog.Debug("Failed to read hosts file", "error", err)
		return fmt.Errorf("reading hosts file: %w", err)
	}
	slog.Debug("Read hosts file", "size_bytes", len(content), "exists", err == nil)

	lines := strings.Split(string(content), "\n")
	originalLines, trailingLines, markerFound := splitManagedHosts(lines)
	if markerFound {
		slog.Debug("Removed old glocker block", "remaining_before", len(originalLines), "remaining_after", len(trailingLines))
	}

	if dryRun {
		slog.Debug("Dry run mode - would write hosts file", "original_lines", len(originalLines)+len(trailingLines), "domains_to_add", len(domains))
		return nil
	}

	// Drop trailing blank lines from preserved content above our block.
	for len(originalLines) > 0 && strings.TrimSpace(originalLines[len(originalLines)-1]) == "" {
		originalLines = originalLines[:len(originalLines)-1]
	}
	// Drop leading blank lines from preserved content below our block.
	for len(trailingLines) > 0 && strings.TrimSpace(trailingLines[0]) == "" {
		trailingLines = trailingLines[1:]
	}

	// One-time backup of the original (pre-glocker) hosts, so cleanup can restore
	// it even if our markers are later lost.
	backupOriginalLines := make([]string, 0, len(originalLines)+len(trailingLines))
	backupOriginalLines = append(backupOriginalLines, originalLines...)
	backupOriginalLines = append(backupOriginalLines, trailingLines...)
	backupOriginalHosts(backupOriginalLines)

	// Build the whole new file in memory, then replace atomically so an
	// interrupted write cannot leave a truncated or NUL-holed hosts file.
	var buf bytes.Buffer
	if s := strings.Join(originalLines, "\n"); s != "" {
		buf.WriteString(s)
		buf.WriteByte('\n')
	}
	buf.WriteString("\n" + config.HostsMarkerStart + "\n")
	// Local alias for the /stats dashboard (http://glocker.localhost), inside the
	// managed block so it's removed on uninstall.
	buf.WriteString("127.0.0.1 glocker.localhost\n::1 glocker.localhost\n")

	seen := make(map[string]bool, len(domains))
	written := 0
	for _, domain := range domains {
		d := strings.ToLower(strings.TrimSpace(domain))
		if d == "" {
			continue
		}
		if err := config.ValidateDomainName(d); err != nil {
			slog.Warn("Skipping invalid domain before writing hosts file", "domain", domain, "err", err)
			continue
		}
		base := stripWWWPrefix(d)
		if seen[base] {
			continue
		}
		seen[base] = true
		if strings.HasPrefix(base, "www.") {
			fmt.Fprintf(&buf, "127.0.0.1 %s\n::1 %s\n", base, base)
		} else if strings.Contains(base, ".") {
			fmt.Fprintf(&buf, "127.0.0.1 %s\n127.0.0.1 www.%s\n::1 %s\n::1 www.%s\n", base, base, base, base)
		} else {
			fmt.Fprintf(&buf, "127.0.0.1 %s\n::1 %s\n", base, base)
		}
		written++
	}
	buf.WriteString(config.HostsMarkerEnd + "\n")

	if s := strings.Join(trailingLines, "\n"); s != "" {
		buf.WriteByte('\n')
		buf.WriteString(s)
		if !strings.HasSuffix(s, "\n") {
			buf.WriteByte('\n')
		}
	}

	changed, err := writeFileAtomicPreserve(hostsPath, buf.Bytes())
	if err != nil {
		slog.Debug("Failed to write hosts file", "error", err, "path", hostsPath)
		return fmt.Errorf("writing hosts file: %w", err)
	}
	if changed {
		flushDNSCacheFn()
	}
	log.Printf("Hosts file update completed: %d domains written", written)

	return nil
}

// CleanupHostsFile removes all glocker entries from the hosts file.
// This is used during uninstallation and when focus domain blocking is inactive.
func CleanupHostsFile(cfg *config.Config) error {
	hostsPath := cfg.Domains.HostsPath
	if hostsPath == "" {
		hostsPath = "/etc/hosts"
	}

	content, err := os.ReadFile(hostsPath)
	if err != nil {
		return fmt.Errorf("reading hosts file: %w", err)
	}

	lines := strings.Split(string(content), "\n")
	before, after, markerFound := splitManagedHosts(lines)

	var out []byte
	switch {
	case markerFound:
		// Normal path: drop our managed block, keeping user entries above and below.
		for len(before) > 0 && strings.TrimSpace(before[len(before)-1]) == "" {
			before = before[:len(before)-1]
		}
		for len(after) > 0 && strings.TrimSpace(after[0]) == "" {
			after = after[1:]
		}
		kept := append(append([]string(nil), before...), after...)
		s := strings.Join(kept, "\n")
		if s != "" && !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		out = []byte(s)
	default:
		// No marker — e.g. the file was corrupted and lost it. Rather than leave the
		// whole blocklist behind, restore the original we backed up at install time.
		backup, berr := os.ReadFile(config.HostsBackupPath)
		if berr != nil {
			log.Printf("hosts cleanup: no marker and no backup (%v); leaving %s unchanged", berr, hostsPath)
			return nil
		}
		log.Printf("hosts cleanup: no marker found; restoring original from %s", config.HostsBackupPath)
		out = backup
	}

	changed, err := writeFileAtomicPreserve(hostsPath, out)
	if err != nil {
		return fmt.Errorf("writing cleaned hosts file: %w", err)
	}
	if changed {
		flushDNSCacheFn()
	}
	// Remove the backup after a clean restore so a later idle start can never
	// overwrite newer user edits to /etc/hosts with a stale snapshot.
	if err := os.Remove(config.HostsBackupPath); err != nil && !os.IsNotExist(err) {
		slog.Debug("hosts cleanup: failed to remove backup", "path", config.HostsBackupPath, "error", err)
	}
	log.Printf("Cleaned up hosts file: restored original entries")
	return nil
}

// backupOriginalHosts saves the pre-glocker hosts content once, so uninstall can
// recover the user's original even if our in-file markers are later lost. No-op
// if the backup already exists.
func backupOriginalHosts(originalLines []string) {
	if _, err := os.Stat(config.HostsBackupPath); err == nil {
		return // already captured
	}
	if err := os.MkdirAll(filepath.Dir(config.HostsBackupPath), 0o755); err != nil {
		slog.Debug("hosts backup: mkdir failed", "error", err)
		return
	}
	content := strings.Join(originalLines, "\n")
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if err := renameio.WriteFile(config.HostsBackupPath, []byte(content), 0o644); err != nil {
		slog.Debug("hosts backup: write failed", "error", err)
		return
	}
	slog.Debug("hosts backup: saved original", "path", config.HostsBackupPath, "lines", len(originalLines))
}
