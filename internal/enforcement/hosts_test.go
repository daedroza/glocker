package enforcement

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"glocker/internal/config"
)

func hostsCfg(path string) *config.Config {
	c := &config.Config{}
	c.Domains.HostsPath = path
	return c
}

// UpdateHosts writes an uncorrupted file (no NUL bytes), captures a one-time
// backup of the original, and CleanupHostsFile restores the original both via
// the marker and, when the marker is lost, via the backup.
func TestHostsAtomicWriteBackupAndRestore(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	original := "127.0.0.1 localhost\n::1 localhost\n# my own entry\n10.0.0.5 nas\n"
	if err := os.WriteFile(hostsPath, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	// Redirect the backup into the temp dir.
	old := config.HostsBackupPath
	config.HostsBackupPath = filepath.Join(dir, "hosts.orig")
	t.Cleanup(func() { config.HostsBackupPath = old })

	cfg := hostsCfg(hostsPath)
	if err := UpdateHosts(cfg, []string{"example.com", "foo.test"}, false); err != nil {
		t.Fatalf("UpdateHosts: %v", err)
	}

	got, _ := os.ReadFile(hostsPath)
	if bytes.IndexByte(got, 0) != -1 {
		t.Fatal("hosts file contains NUL bytes — not written cleanly")
	}
	for _, want := range []string{"127.0.0.1 localhost", "10.0.0.5 nas", config.HostsMarkerStart,
		"127.0.0.1 example.com", "::1 www.foo.test"} {
		if !strings.Contains(string(got), want) {
			t.Fatalf("hosts missing %q", want)
		}
	}
	// Backup captured the pre-glocker original (no marker, no blocked domains).
	bak, err := os.ReadFile(config.HostsBackupPath)
	if err != nil {
		t.Fatalf("backup not written: %v", err)
	}
	if strings.Contains(string(bak), config.HostsMarkerStart) || strings.Contains(string(bak), "example.com") {
		t.Fatalf("backup should be the clean original, got:\n%s", bak)
	}

	// Corruption case (marker lost while backup still exists): cleanup restores
	// the backup rather than leaving a stray blocklist behind.
	corrupt := "127.0.0.1 localhost\n127.0.0.1 example.com\n127.0.0.1 spam.test\n"
	if err := os.WriteFile(hostsPath, []byte(corrupt), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CleanupHostsFile(cfg); err != nil {
		t.Fatalf("CleanupHostsFile (corrupt): %v", err)
	}
	restored, _ := os.ReadFile(hostsPath)
	if string(restored) != string(bak) {
		t.Fatalf("corrupt cleanup should restore the backup.\n got: %q\nwant: %q", restored, bak)
	}
	if _, err := os.Stat(config.HostsBackupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup %s to be removed after cleanup", config.HostsBackupPath)
	}

	// Re-apply and test normal cleanup (marker present) → original restored, block & backup gone.
	if err := UpdateHosts(cfg, []string{"example.com", "foo.test"}, false); err != nil {
		t.Fatalf("UpdateHosts (second): %v", err)
	}
	if err := CleanupHostsFile(cfg); err != nil {
		t.Fatalf("CleanupHostsFile: %v", err)
	}
	after, _ := os.ReadFile(hostsPath)
	if strings.Contains(string(after), config.HostsMarkerStart) || strings.Contains(string(after), "example.com") {
		t.Fatalf("cleanup left glocker entries:\n%s", after)
	}
	if !strings.Contains(string(after), "10.0.0.5 nas") {
		t.Fatal("cleanup dropped the user's own entry")
	}
	if _, err := os.Stat(config.HostsBackupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup %s to be removed after clean cleanup", config.HostsBackupPath)
	}
}

func TestUpdateHosts_EndMarkerWWWAndDedupAndPreserve(t *testing.T) {
	dir := t.TempDir()
	realHosts := filepath.Join(dir, "hosts.real")
	linkHosts := filepath.Join(dir, "hosts.link")
	initial := "127.0.0.1 localhost\n\n" + config.HostsMarkerStart + "\n127.0.0.1 old.example\n" + config.HostsMarkerEnd + "\n\n10.0.0.9 tail-entry\n"
	if err := os.WriteFile(realHosts, []byte(initial), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realHosts, linkHosts); err != nil {
		t.Fatal(err)
	}
	old := config.HostsBackupPath
	config.HostsBackupPath = filepath.Join(dir, "hosts.orig")
	t.Cleanup(func() { config.HostsBackupPath = old })

	cfg := hostsCfg(linkHosts)
	if err := UpdateHosts(cfg, []string{"www.example.com", "example.com", "www.com"}, false); err != nil {
		t.Fatalf("UpdateHosts: %v", err)
	}
	info, err := os.Lstat(linkHosts)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink to remain intact, mode=%v err=%v", info.Mode(), err)
	}
	realInfo, err := os.Stat(realHosts)
	if err != nil || realInfo.Mode().Perm() != 0o640 {
		t.Fatalf("expected mode 0640 preserved, got %o err=%v", realInfo.Mode().Perm(), err)
	}
	got, _ := os.ReadFile(realHosts)
	s := string(got)
	if strings.Contains(s, "www.www.example.com") {
		t.Fatalf("double www prefix emitted:\n%s", s)
	}
	if strings.Count(s, "127.0.0.1 example.com\n") != 1 {
		t.Fatalf("expected deduplicated example.com entry:\n%s", s)
	}
	if !strings.Contains(s, "127.0.0.1 www.com\n") {
		t.Fatalf("expected www.com kept intact:\n%s", s)
	}
	if !strings.Contains(s, "10.0.0.9 tail-entry") {
		t.Fatalf("expected entry after end marker preserved:\n%s", s)
	}
	if err := CleanupHostsFile(cfg); err != nil {
		t.Fatalf("CleanupHostsFile: %v", err)
	}
	cleaned, _ := os.ReadFile(realHosts)
	if !strings.Contains(string(cleaned), "10.0.0.9 tail-entry") || strings.Contains(string(cleaned), config.HostsMarkerStart) {
		t.Fatalf("cleanup broke tail entry or left marker:\n%s", cleaned)
	}
}

func TestHostsFlushesDNSCacheOnlyOnChange(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origBackup := config.HostsBackupPath
	origFlush := flushDNSCacheFn
	config.HostsBackupPath = filepath.Join(dir, "hosts.orig")
	flushes := 0
	flushDNSCacheFn = func() { flushes++ }
	t.Cleanup(func() {
		config.HostsBackupPath = origBackup
		flushDNSCacheFn = origFlush
	})

	cfg := hostsCfg(hostsPath)
	if err := UpdateHosts(cfg, []string{"example.com"}, false); err != nil {
		t.Fatal(err)
	}
	if flushes != 1 {
		t.Fatalf("flushes after UpdateHosts = %d, want 1", flushes)
	}
	// Identical rewrite skips write and cache flush.
	if err := UpdateHosts(cfg, []string{"example.com"}, false); err != nil {
		t.Fatal(err)
	}
	if flushes != 1 {
		t.Fatalf("flushes after identical UpdateHosts = %d, want 1", flushes)
	}
	if err := CleanupHostsFile(cfg); err != nil {
		t.Fatal(err)
	}
	if flushes != 2 {
		t.Fatalf("flushes after CleanupHostsFile = %d, want 2", flushes)
	}
}
