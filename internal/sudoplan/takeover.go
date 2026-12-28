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

// DropInName is glocker's file under sudoers.d. No '.' in it: sudo skips such
// names, which is also why the temp file used while writing it is ignored.
const DropInName = "glocker"

// PolkitRuleName is glocker's polkit rules drop-in, ordered before distro
// defaults (e.g. 49-ubuntu-admin.rules, 50-default.rules).
const PolkitRuleName = "40-glocker.rules"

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

func (s System) dropIn() string     { return filepath.Join(s.SudoersDir, DropInName) }
func (s System) polkitRule() string { return filepath.Join(s.PolkitRulesDir, PolkitRuleName) }
func (s System) recordPath() string { return filepath.Join(s.StateDir, "takeover.json") }
func (s System) movedDir() string   { return filepath.Join(s.StateDir, "moved") }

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
	for _, g := range a.Groups {
		out = append(out, fmt.Sprintf("gpasswd -d %s %s", user, g))
	}
	for _, f := range a.Files {
		out = append(out, fmt.Sprintf("mv %s %s/", filepath.Join(s.SudoersDir, f), s.movedDir()))
	}
	if a.LegacyLine {
		out = append(out, "remove the old "+config.SudoersMarker+" line from "+s.Sudoers)
	}
	return append(out, "write "+s.dropIn()+" (the sudo window)")
}

var includedirRE = regexp.MustCompile(`(?m)^\s*[@#]includedir\s+/etc/sudoers\.d\s*$`)

// Survey works out what a takeover needs to do for user under plan, or why it
// can't be done.
func Survey(s System, p Plan, user string) (Actions, error) {
	var a Actions
	main, err := os.ReadFile(s.Sudoers)
	if err != nil {
		return a, fmt.Errorf("reading %s: %w", s.Sudoers, err)
	}
	if !includedirRE.Match(main) {
		return a, fmt.Errorf("%s doesn't include /etc/sudoers.d; add `@includedir /etc/sudoers.d` with visudo", s.Sudoers)
	}
	for _, line := range strings.Split(string(main), "\n") {
		if strings.Contains(line, config.SudoersMarker) {
			a.LegacyLine = true
		} else if userBlanket(line, user) {
			return a, fmt.Errorf("%s grants %s sudo directly (%q); glocker doesn't edit that file — remove the line with visudo", s.Sudoers, user, strings.TrimSpace(line))
		}
	}

	blanket := precheck.BlanketSudoGroups(s.Sudoers, s.SudoersDir)
	for _, g := range userGroups(s.GroupFile, user) {
		if !blanket[g] {
			continue
		}
		if !slices.Contains(p.AdminGroups, g) {
			return a, fmt.Errorf("group %q gives %s blanket sudo, which the %s plan doesn't expect; remove %s from it (gpasswd -d %s %s)", g, user, p.Name, user, user, g)
		}
		a.Groups = append(a.Groups, g)
	}

	for _, name := range activeDropIns(s.SudoersDir) {
		data, err := os.ReadFile(filepath.Join(s.SudoersDir, name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if userBlanket(line, user) {
				a.Files = append(a.Files, name)
				break
			}
		}
	}
	return a, nil
}

// Takeover makes glocker's drop-in the user's only sudo path: it writes the
// drop-in first (so sudo never goes away mid-way), then applies a, recording
// each step. If any other path survives, everything is rolled back.
func Takeover(s System, p Plan, user, line string, a Actions) error {
	prevDropIn, prevErr := os.ReadFile(s.dropIn())
	hadDropIn := prevErr == nil
	if err := WriteLine(s, line); err != nil {
		return err
	}
	rec, err := loadRecord(s)
	hadRecord := true
	if errors.Is(err, os.ErrNotExist) {
		hadRecord = false
		rec = Record{User: user, Plan: p.Name, Fallback: NeedsFallback(s, a)}
	} else if err != nil {
		return err
	}
	origRec := rec
	if err := saveRecord(s, rec); err != nil {
		return err
	}

	var addedGroups, movedFiles []string
	fail := func(err error) error {
		if !hadRecord {
			if rerr := Restore(s); rerr != nil {
				return fmt.Errorf("%w (rollback also failed: %v)", err, rerr)
			}
			return err
		}
		// Re-run on an existing takeover: undo only what this call changed
		// instead of tearing down the previously active takeover.
		var rerrs []error
		for _, f := range movedFiles {
			if merr := moveFile(filepath.Join(s.movedDir(), f), filepath.Join(s.SudoersDir, f)); merr != nil {
				rerrs = append(rerrs, merr)
			}
		}
		for _, g := range addedGroups {
			if gerr := s.Run("gpasswd", "-a", user, g); gerr != nil {
				rerrs = append(rerrs, gerr)
			}
		}
		if serr := saveRecord(s, origRec); serr != nil {
			rerrs = append(rerrs, serr)
		}
		if hadDropIn {
			if derr := writeValidated(s, s.dropIn(), string(prevDropIn)); derr != nil {
				rerrs = append(rerrs, derr)
			}
		} else if derr := os.Remove(s.dropIn()); derr != nil && !os.IsNotExist(derr) {
			rerrs = append(rerrs, derr)
		}
		if len(rerrs) > 0 {
			return fmt.Errorf("%w (partial rollback failed: %v)", err, errors.Join(rerrs...))
		}
		return err
	}
	for _, g := range a.Groups {
		if err := s.Run("gpasswd", "-d", user, g); err != nil {
			return fail(err)
		}
		addedGroups = append(addedGroups, g)
		if !slices.Contains(rec.RemovedGroups, g) {
			rec.RemovedGroups = append(rec.RemovedGroups, g)
		}
		if err := saveRecord(s, rec); err != nil {
			return fail(err)
		}
	}
	if len(a.Files) > 0 {
		if err := os.MkdirAll(s.movedDir(), 0700); err != nil {
			return fail(err)
		}
	}
	for _, f := range a.Files {
		if err := moveFile(filepath.Join(s.SudoersDir, f), filepath.Join(s.movedDir(), f)); err != nil {
			return fail(err)
		}
		movedFiles = append(movedFiles, f)
		if !slices.Contains(rec.MovedFiles, f) {
			rec.MovedFiles = append(rec.MovedFiles, f)
		}
		if err := saveRecord(s, rec); err != nil {
			return fail(err)
		}
	}
	if a.LegacyLine {
		// glocker's own old line; nothing of the user's to give back later.
		if err := stripLegacyLine(s); err != nil {
			return fail(err)
		}
	}

	left, err := Survey(s, p, user)
	if err != nil {
		return fail(err)
	}
	if len(left.Groups) > 0 || len(left.Files) > 0 {
		return fail(fmt.Errorf("%s can still sudo outside glocker after the takeover (groups %v, files %v)", user, left.Groups, left.Files))
	}
	return nil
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
		if err := os.Remove(s.dropIn()); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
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

// SyncPolkitAdmin writes or removes glocker's polkit rule so taken-over users
// keep Ubuntu's passwordless desktop actions (Wi-Fi, GNOME Settings, mounts,
// Thunderbolt, printers) even during focus, while admin prompts and
// root-adjacent actions (apt/PackageKit, fwupd, GVfs admin, fstab) are only
// allowed outside active focus. No-op when PolkitRulesDir does not exist.
func SyncPolkitAdmin(s System, user string, allowed bool) error {
	if s.PolkitRulesDir == "" {
		return nil
	}
	if _, err := os.Stat(s.PolkitRulesDir); os.IsNotExist(err) {
		return nil
	}
	rulePath := s.polkitRule()
	if strings.TrimSpace(user) == "" {
		if err := os.Remove(rulePath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing %s: %w", rulePath, err)
		}
		return nil
	}
	quotedUser, err := json.Marshal(user)
	if err != nil {
		return fmt.Errorf("encoding polkit user: %w", err)
	}
	quotedAdmin, err := json.Marshal("unix-user:" + user)
	if err != nil {
		return fmt.Errorf("encoding polkit admin user: %w", err)
	}

	var b strings.Builder
	b.WriteString("// Managed by glocker: preserve desktop polkit rules for the taken-over user.\n")
	if allowed {
		b.WriteString("polkit.addAdminRule(function(action, subject) {\n")
		b.WriteString("    return [" + string(quotedAdmin) + "];\n")
		b.WriteString("});\n\n")
	}
	b.WriteString("polkit.addRule(function(action, subject) {\n")
	b.WriteString("    if (subject.local && subject.active && subject.user === " + string(quotedUser) + ") {\n")
	b.WriteString("        if (action.id === \"org.freedesktop.NetworkManager.settings.modify.system\" ||\n")
	b.WriteString("            action.id === \"org.gnome.controlcenter.datetime.configure\" ||\n")
	b.WriteString("            action.id === \"com.canonical.controlcenter.datetime.configure\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.timedate1.set-time\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.timedate1.set-timezone\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.timedate1.set-local-rtc\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.timedate1.set-ntp\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.locale1.set-locale\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.locale1.set-keyboard\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.hostname1.set-static-hostname\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.hostname1.set-hostname\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.ModemManager1.Device.Control\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.udisks2.filesystem-mount-system\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.udisks2.encrypted-unlock-system\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.bolt.enroll\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.bolt.authorize\" ||\n")
	b.WriteString("            action.id === \"org.freedesktop.bolt.manage\" ||\n")
	b.WriteString("            action.id === \"org.gnome.cpufreqselector\" ||\n")
	b.WriteString("            action.id === \"com.ubuntu.whoopsiepreferences.change\" ||\n")
	b.WriteString("            action.id.indexOf(\"org.opensuse.cupspkhelper.mechanism.\") === 0) {\n")
	b.WriteString("            return polkit.Result.YES;\n")
	b.WriteString("        }\n")
	if allowed {
		b.WriteString("        if (action.id === \"org.debian.apt.upgrade-packages\" ||\n")
		b.WriteString("            action.id === \"org.freedesktop.packagekit.upgrade-system\" ||\n")
		b.WriteString("            action.id === \"org.freedesktop.packagekit.trigger-offline-update\" ||\n")
		b.WriteString("            action.id === \"org.freedesktop.fwupd.update-internal\" ||\n")
		b.WriteString("            action.id === \"org.gtk.vfs.file-operations-helper\" ||\n")
		b.WriteString("            action.id === \"org.freedesktop.udisks2.filesystem-fstab\") {\n")
		b.WriteString("            return polkit.Result.YES;\n")
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
	b.WriteString("});\n")

	content := b.String()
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
