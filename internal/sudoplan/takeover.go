package sudoplan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"glocker/internal/config"
	"glocker/internal/precheck"
	"glocker/internal/utils"
)

// DropInName is glocker's file under sudoers.d. Prefixed with "zz-" so it loads
// last under @includedir /etc/sudoers.d (last-match-wins), overriding %sudo,
// %wheel, and earlier per-user drop-ins without editing /etc/group.
const DropInName = "zz-glocker"

// PolkitRuleName is glocker's focus-only polkit rules drop-in, ordered before
// distro rules (e.g. 49-ubuntu-admin.rules, 50-default.rules).
const PolkitRuleName = "00-glocker.rules"

// Legacy drop-in names from the pre-zz-glocker gpasswd -d model, cleaned up
// during MigrateLegacy, ClearBlocked, SyncPolkitAdmin, and Restore.
const (
	legacyDropInName     = "glocker"
	legacyPolkitRuleName = "40-glocker.rules"
)

// ErrNotTakenOver means no takeover is recorded, so glocker isn't the user's
// sudo path and writing the drop-in would restrict nothing.
var ErrNotTakenOver = errors.New("sudo control not active: no sudo takeover recorded (run sudo glocker -edit)")

// System holds the paths and command runner the takeover works against, so
// tests can point it at a fake root.
type System struct {
	OSRelease      string
	Sudoers        string
	SudoersDir     string
	PolkitRulesDir string
	GroupFile      string
	Shadow         string
	StateDir       string // takeover.json + moved/ (mutable state, so under /var)
	// Run executes gpasswd and visudo.
	Run func(name string, args ...string) error
}

// Default is the real system.
func Default() System {
	return System{
		OSRelease:      "/etc/os-release",
		Sudoers:        config.SudoersPath,
		SudoersDir:     "/etc/sudoers.d",
		PolkitRulesDir: "/etc/polkit-1/rules.d",
		GroupFile:      "/etc/group",
		Shadow:         "/etc/shadow",
		StateDir:       "/var/lib/glocker/sudo",
		Run: func(name string, args ...string) error {
			out, err := exec.Command(name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	}
}

func (s System) dropIn() string           { return filepath.Join(s.SudoersDir, DropInName) }
func (s System) legacyDropIn() string     { return filepath.Join(s.SudoersDir, legacyDropInName) }
func (s System) polkitRule() string       { return filepath.Join(s.PolkitRulesDir, PolkitRuleName) }
func (s System) legacyPolkitRule() string { return filepath.Join(s.PolkitRulesDir, legacyPolkitRuleName) }
func (s System) recordPath() string       { return filepath.Join(s.StateDir, "takeover.json") }
func (s System) movedDir() string         { return filepath.Join(s.StateDir, "moved") }

// Record is what a takeover changed, so Restore can undo exactly that.
type Record struct {
	User          string   `json:"user"`
	Plan          string   `json:"plan"`
	RemovedGroups []string `json:"removed_groups,omitempty"`
	// MovedFiles are sudoers.d file names, kept under StateDir/moved/.
	MovedFiles []string `json:"moved_files,omitempty"`
	// Fallback is set when the user had no sudo of their own at takeover and
	// root is locked: an exact restore would leave no way to root, so Restore
	// writes FallbackFile (password sudo) instead.
	Fallback bool `json:"fallback,omitempty"`
}

// FallbackFile is the sudoers.d file Restore leaves when Record.Fallback is set.
func FallbackFile(s System, user string) string {
	return filepath.Join(s.SudoersDir, "glocker-restored-"+strings.ReplaceAll(user, ".", "_"))
}

// NeedsFallback reports whether a takeover with these actions would leave user
// without root after uninstall, so Restore will write FallbackFile.
func NeedsFallback(s System, a Actions) bool {
	return len(a.Groups) == 0 && len(a.Files) == 0 && precheck.RootLocked(s.Shadow)
}

// Actions is what a takeover would do on this system right now.
type Actions struct {
	Groups     []string // remove the user from these
	Files      []string // move these sudoers.d files aside
	LegacyLine bool     // strip glocker's old managed line from /etc/sudoers
}

// Empty reports whether there's nothing to take over.
func (a Actions) Empty() bool { return len(a.Groups) == 0 && len(a.Files) == 0 && !a.LegacyLine }

// Describe lists the actions as shell-ish lines for the install prompt.
func (a Actions) Describe(s System, user string) []string {
	var out []string
	if a.LegacyLine {
		out = append(out, "remove the old "+config.SudoersMarker+" line from "+s.Sudoers)
	}
	return append(out, "manage "+s.dropIn()+" (blocks sudo for "+user+" during active focus via !ALL)")
}

var includedirRE = regexp.MustCompile(`(?m)^\s*[@#]includedir\s+/etc/sudoers\.d\s*$`)

// Survey checks that /etc/sudoers includes /etc/sudoers.d and that no grant
// after @includedir (or drop-in sorting after zz-glocker) would override
// glocker's last-match-wins !ALL negation drop-in. It never modifies /etc/group
// or moves existing sudoers.d files.
func Survey(s System, _ Plan, user string) (Actions, error) {
	var a Actions
	main, err := os.ReadFile(s.Sudoers)
	if err != nil {
		return a, fmt.Errorf("reading %s: %w", s.Sudoers, err)
	}
	if !includedirRE.Match(main) {
		return a, fmt.Errorf("%s doesn't include /etc/sudoers.d; add `@includedir /etc/sudoers.d` with visudo", s.Sudoers)
	}
	groups := userGroups(s.GroupFile, user)
	afterInclude := false
	for _, line := range strings.Split(string(main), "\n") {
		if strings.Contains(line, config.SudoersMarker) {
			a.LegacyLine = true
			continue
		}
		if includedirRE.MatchString(line) {
			afterInclude = true
			continue
		}
		if !afterInclude {
			continue
		}
		if userBlanket(line, user) {
			return a, fmt.Errorf("%s grants %s sudo after @includedir /etc/sudoers.d (%q), which would override %s — move or remove it with visudo",
				s.Sudoers, user, strings.TrimSpace(line), DropInName)
		}
		for _, g := range groups {
			if groupBlanket(line, g) {
				return a, fmt.Errorf("%s grants %%%s sudo after @includedir /etc/sudoers.d (%q), which would override %s — move or remove it with visudo",
					s.Sudoers, g, strings.TrimSpace(line), DropInName)
			}
		}
	}

	for _, name := range activeDropIns(s.SudoersDir) {
		if name == DropInName || name == legacyDropInName {
			continue
		}
		if name > DropInName {
			return a, fmt.Errorf("%s sorts after %s and would override it — rename it to sort before %s",
				filepath.Join(s.SudoersDir, name), DropInName, DropInName)
		}
	}
	return a, nil
}

func groupBlanket(line, group string) bool {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return false
	}
	fields := strings.Fields(t)
	if len(fields) < 2 || fields[0] != "%"+group {
		return false
	}
	return precheck.GrantIsBlanket(t)
}

// MigrateLegacy restores any RemovedGroups/MovedFiles from an older gpasswd -d
// takeover and removes legacy glocker / 40-glocker.rules files while keeping
// the takeover record active under the zz-glocker model.
func MigrateLegacy(s System) ([]string, error) {
	rec, err := loadRecord(s)
	if errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(s.legacyDropIn())
		if s.PolkitRulesDir != "" {
			_ = os.Remove(s.legacyPolkitRule())
		}
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if len(rec.RemovedGroups) == 0 && len(rec.MovedFiles) == 0 {
		_ = os.Remove(s.legacyDropIn())
		if s.PolkitRulesDir != "" {
			_ = os.Remove(s.legacyPolkitRule())
		}
		return nil, nil
	}

	var errs []error
	for _, f := range rec.MovedFiles {
		dst := filepath.Join(s.SudoersDir, f)
		if _, statErr := os.Stat(dst); statErr == nil {
			continue
		}
		if merr := moveFile(filepath.Join(s.movedDir(), f), dst); merr != nil {
			errs = append(errs, merr)
		}
	}
	var restored []string
	groupFailed := false
	for _, g := range rec.RemovedGroups {
		if gerr := s.Run("gpasswd", "-a", rec.User, g); gerr != nil {
			groupFailed = true
			errs = append(errs, gerr)
			continue
		}
		restored = append(restored, g)
	}
	// Do not remove the legacy drop-in if restoring admin group membership
	// failed, so the user never loses sudo on a partial migration.
	if !groupFailed {
		if rerr := os.Remove(s.legacyDropIn()); rerr != nil && !os.IsNotExist(rerr) {
			errs = append(errs, rerr)
		}
		if s.PolkitRulesDir != "" {
			if rerr := os.Remove(s.legacyPolkitRule()); rerr != nil && !os.IsNotExist(rerr) {
				errs = append(errs, rerr)
			}
		}
	}
	if len(errs) > 0 {
		return restored, errors.Join(errs...)
	}
	_ = os.Remove(s.movedDir())
	rec.RemovedGroups = nil
	rec.MovedFiles = nil
	rec.Fallback = false
	if err := saveRecord(s, rec); err != nil {
		return restored, err
	}
	return restored, nil
}

// Takeover records glocker's management of user's sudo via zz-glocker without
// editing /etc/group or moving existing sudoers.d files. If a legacy takeover
// is present, MigrateLegacy restores it first. When line is non-empty, callers
// apply the blocked/allowed drop-in state via WriteBlocked/ClearBlocked.
func Takeover(s System, p Plan, user, _ string, a Actions) error {
	if _, err := MigrateLegacy(s); err != nil {
		return err
	}
	if a.LegacyLine {
		if err := stripLegacyLine(s); err != nil {
			return err
		}
	}
	if err := os.Remove(s.legacyDropIn()); err != nil && !os.IsNotExist(err) {
		return err
	}
	if s.PolkitRulesDir != "" {
		if err := os.Remove(s.legacyPolkitRule()); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	rec := Record{User: user, Plan: p.Name}
	return saveRecord(s, rec)
}

// WriteBlocked writes /etc/sudoers.d/zz-glocker to negate all prior sudo
// grants for user via !ALL, followed by blockedLine (if non-empty and not
// already a !ALL negation for user). Validated by visudo before replacing.
func WriteBlocked(s System, user, blockedLine string) error {
	var b strings.Builder
	b.WriteString("# Managed by glocker: block sudo during active focus (last-match-wins).\n")
	b.WriteString(user + " ALL=(ALL:ALL) !ALL " + config.SudoersMarker + "\n")
	trimmed := strings.TrimSpace(blockedLine)
	if trimmed != "" && !strings.Contains(trimmed, "!ALL") {
		b.WriteString(trimmed + " " + config.SudoersMarker + "\n")
	}
	return writeValidated(s, s.dropIn(), b.String())
}

// ClearBlocked removes glocker's zz-glocker (and any legacy glocker) drop-in
// so the user's native distro sudo applies untouched.
func ClearBlocked(s System) error {
	var errs []error
	for _, p := range []string{s.dropIn(), s.legacyDropIn()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("removing %s: %w", p, err))
		}
	}
	return errors.Join(errs...)
}

// Restore undoes a recorded takeover: moved files go back, groups are rejoined,
// and glocker's drop-in and record are removed. It's a no-op when nothing is
// recorded.
func Restore(s System) error {
	rec, err := loadRecord(s)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var errs []error
	for _, f := range rec.MovedFiles {
		dst := filepath.Join(s.SudoersDir, f)
		if _, err := os.Stat(dst); err == nil {
			errs = append(errs, fmt.Errorf("%s exists again; left the original in %s", dst, s.movedDir()))
			continue
		}
		if err := moveFile(filepath.Join(s.movedDir(), f), dst); err != nil {
			errs = append(errs, err)
		}
	}
	groupFailed := false
	for _, g := range rec.RemovedGroups {
		if err := s.Run("gpasswd", "-a", rec.User, g); err != nil {
			groupFailed = true
			errs = append(errs, err)
		}
	}
	fallbackFailed := false
	if rec.Fallback {
		if err := writeValidated(s, FallbackFile(s, rec.User), rec.User+" ALL=(ALL) ALL\n"); err != nil {
			fallbackFailed = true
			errs = append(errs, fmt.Errorf("leaving password sudo for %s: %w", rec.User, err))
		}
	}
	// Do not remove our drop-in or polkit rule if restoring sudo access failed
	// (group restore failed with no fallback, or fallback write failed) so the
	// user keeps admin access.
	if !fallbackFailed && (!groupFailed || rec.Fallback) {
		for _, p := range []string{s.dropIn(), s.legacyDropIn()} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
		}
		if err := RemovePolkitAdmin(s); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...) // keep the record so a retry knows what's left
	}
	_ = os.Remove(s.statusPath())
	_ = os.Remove(s.movedDir())
	if err := os.Remove(s.recordPath()); err != nil {
		return err
	}
	_ = os.Remove(s.StateDir)
	return nil
}

// Active reports whether a takeover is recorded.
func Active(s System) bool {
	_, err := os.Stat(s.recordPath())
	return err == nil
}

// WriteLine puts line in glocker's drop-in, validated by visudo first.
func WriteLine(s System, line string) error {
	return writeValidated(s, s.dropIn(),
		"# The glocker sudo window. Rewritten on schedule; removed by glocker -uninstall.\n"+
			line+" "+config.SudoersMarker+"\n")
}

// SyncPolkitAdmin writes or removes glocker's focus-only polkit rule
// (00-glocker.rules) and always cleans up the legacy 40-glocker.rules file.
// Outside active focus (allowed=true), 00-glocker.rules is removed so native
// distro polkit handles everything identically to before glocker was installed.
// During active focus (allowed=false), it denies root-escalation and service-
// control actions and returns ["unix-user:root"] from addAdminRule with zero
// desktop allowlist. No-op when PolkitRulesDir does not exist.
func SyncPolkitAdmin(s System, user string, allowed bool) error {
	if s.PolkitRulesDir == "" {
		return nil
	}
	if _, err := os.Stat(s.PolkitRulesDir); os.IsNotExist(err) {
		return nil
	}
	if err := os.Remove(s.legacyPolkitRule()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing legacy %s: %w", s.legacyPolkitRule(), err)
	}
	rulePath := s.polkitRule()
	if allowed || strings.TrimSpace(user) == "" {
		if err := os.Remove(rulePath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing %s: %w", rulePath, err)
		}
		return nil
	}
	quotedUser, err := json.Marshal(user)
	if err != nil {
		return fmt.Errorf("encoding polkit user: %w", err)
	}
	content := "// Managed by glocker: block polkit privilege escalation during active focus.\n" +
		"polkit.addRule(function(action, subject) {\n" +
		"    if (subject.user === " + string(quotedUser) + " && (\n" +
		"        action.id === \"org.freedesktop.policykit.exec\" ||\n" +
		"        action.id === \"org.freedesktop.systemd1.manage-units\" ||\n" +
		"        action.id === \"org.freedesktop.systemd1.manage-unit-files\" ||\n" +
		"        action.id === \"org.freedesktop.udisks2.filesystem-fstab\" ||\n" +
		"        action.id === \"org.debian.apt.upgrade-packages\"\n" +
		"    )) {\n" +
		"        return polkit.Result.NO;\n" +
		"    }\n" +
		"});\n\n" +
		"polkit.addAdminRule(function(action, subject) {\n" +
		"    return [\"unix-user:root\"];\n" +
		"});\n"

	if cur, err := os.ReadFile(rulePath); err == nil && string(cur) == content {
		return nil
	}
	tmp := rulePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, rulePath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replacing %s: %w", rulePath, err)
	}
	return nil
}

// RemovePolkitAdmin removes glocker's polkit admin drop-in if present.
func RemovePolkitAdmin(s System) error {
	return SyncPolkitAdmin(s, "", false)
}

// writeValidated writes a sudoers.d file via a temp copy that visudo checks
// first. The temp name has a '.', so sudo ignores it while it exists.
func writeValidated(s System, path, content string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0440); err != nil {
		return fmt.Errorf("writing %s: %w", tmp, err)
	}
	defer os.Remove(tmp)
	if err := s.Run("visudo", "-c", "-f", tmp); err != nil {
		return fmt.Errorf("sudoers validation failed: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	return nil
}

// stripLegacyLine removes the GLOCKER-MANAGED line older versions kept in the
// main sudoers file.
func stripLegacyLine(s System) error {
	data, err := os.ReadFile(s.Sudoers)
	if err != nil {
		return err
	}
	var kept []string
	for _, l := range strings.Split(string(data), "\n") {
		if !strings.Contains(l, config.SudoersMarker) {
			kept = append(kept, l)
		}
	}
	tmp := s.Sudoers + ".tmp"
	if err := os.WriteFile(tmp, []byte(utils.JoinFileLines(kept)), 0440); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := s.Run("visudo", "-c", "-f", tmp); err != nil {
		return fmt.Errorf("sudoers validation failed: %w", err)
	}
	return os.Rename(tmp, s.Sudoers)
}

// userBlanket reports whether a sudoers line gives user (by name, not group)
// every command. glocker's own marked line doesn't count.
func userBlanket(line, user string) bool {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") || strings.Contains(t, config.SudoersMarker) {
		return false
	}
	f := strings.Fields(t)
	return len(f) > 1 && f[0] == user && precheck.GrantIsBlanket(t)
}

// userGroups lists the supplementary groups /etc/group puts user in.
func userGroups(groupFile, user string) []string {
	data, err := os.ReadFile(groupFile)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		parts := strings.Split(l, ":")
		if len(parts) < 4 {
			continue
		}
		if slices.Contains(strings.Split(parts[3], ","), user) {
			out = append(out, parts[0])
		}
	}
	return out
}

// activeDropIns lists the sudoers.d files sudo reads: not glocker's own, and
// not names with '.' or a trailing '~', which sudo skips.
func activeDropIns(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || n == DropInName || strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
			continue
		}
		out = append(out, n)
	}
	return out
}

// moveFile copies then removes, since /etc and /var may be on different
// filesystems.
func moveFile(src, dst string) error {
	if err := utils.CopyFile(src, dst); err != nil {
		return fmt.Errorf("moving %s: %w", src, err)
	}
	return os.Remove(src)
}

func loadRecord(s System) (Record, error) {
	var rec Record
	data, err := os.ReadFile(s.recordPath())
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, fmt.Errorf("reading %s: %w", s.recordPath(), err)
	}
	return rec, nil
}

// LoadRecord exposes the recorded takeover state so callers can verify user
// ownership and lines before skipping a takeover.
func LoadRecord(s System) (Record, error) {
	return loadRecord(s)
}

func (s System) statusPath() string { return filepath.Join(s.StateDir, "status") }

// SaveStatusReason records why sudo takeover is not active (for example
// "takeover declined", "missing visudo", or "unsupported distro") so
// `glocker -status` can surface the exact reason. Empty clears the file.
func SaveStatusReason(s System, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		if err := os.Remove(s.statusPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(s.StateDir, 0o755); err != nil {
		return err
	}
	return writeFileAtomic(s.statusPath(), []byte(reason+"\n"), 0o644)
}

// LoadStatusReason returns the last recorded takeover skip/failure reason, or
// "" when none is stored.
func LoadStatusReason(s System) string {
	data, err := os.ReadFile(s.statusPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func saveRecord(s System, rec Record) error {
	if err := os.MkdirAll(s.StateDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.recordPath(), append(data, '\n'), 0o644)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
