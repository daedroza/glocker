package sudoplan

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeSystem builds a fake root. Its Run edits the fake group file for gpasswd
// and, like sudo-rs's visudo, rejects a file without a trailing newline.
func fakeSystem(t *testing.T, osRelease, sudoers, group string, dropIns map[string]string) System {
	t.Helper()
	dir := t.TempDir()
	s := System{
		OSRelease:      filepath.Join(dir, "os-release"),
		Sudoers:        filepath.Join(dir, "sudoers"),
		SudoersDir:     filepath.Join(dir, "sudoers.d"),
		PolkitRulesDir: filepath.Join(dir, "polkit-rules.d"),
		GroupFile:      filepath.Join(dir, "group"),
		Shadow:         filepath.Join(dir, "shadow"),
		StateDir:       filepath.Join(dir, "var", "sudo"),
	}
	write := func(p, c string) {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(s.OSRelease, osRelease)
	write(s.Sudoers, sudoers)
	write(s.GroupFile, group)
	write(s.Shadow, "root:!:20000:0:99999:7:::\n") // locked, as most installers leave it
	if err := os.MkdirAll(s.SudoersDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.PolkitRulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	for n, c := range dropIns {
		write(filepath.Join(s.SudoersDir, n), c)
	}
	s.Run = func(name string, args ...string) error {
		switch name {
		case "visudo":
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				return err
			}
			if !strings.HasSuffix(string(data), "\n") {
				return errors.New("missing line terminator at end of file")
			}
			return nil
		case "gpasswd":
			op, user, grp := args[0], args[1], args[2]
			data, _ := os.ReadFile(s.GroupFile)
			var out []string
			for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
				p := strings.Split(l, ":")
				if p[0] == grp {
					var members []string
					if p[3] != "" {
						members = strings.Split(p[3], ",")
					}
					members = slices.DeleteFunc(members, func(m string) bool { return m == user })
					if op == "-a" {
						members = append(members, user)
					}
					p[3] = strings.Join(members, ",")
				}
				out = append(out, strings.Join(p, ":"))
			}
			return os.WriteFile(s.GroupFile, []byte(strings.Join(out, "\n")+"\n"), 0644)
		}
		return errors.New("unexpected command " + name)
	}
	return s
}

const (
	ubuntuRelease  = "ID=ubuntu\nID_LIKE=debian\n"
	fedoraRelease  = "ID=fedora\n"
	omarchyRelease = "ID=omarchy\nID_LIKE=arch\n"
	archRelease    = "ID=arch\n"
	debianRelease  = "ID=debian\n"
)

func plan(t *testing.T, name string) Plan {
	t.Helper()
	for _, p := range Plans {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no plan %q", name)
	return Plan{}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDetect(t *testing.T) {
	for rel, want := range map[string]string{
		ubuntuRelease: "ubuntu",
		"ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n": "ubuntu",
		fedoraRelease:                "fedora",
		omarchyRelease:               "omarchy",
		archRelease:                  "arch",
		"ID=manjaro\nID_LIKE=arch\n": "arch",
	} {
		s := fakeSystem(t, rel, "", "", nil)
		p, _, ok := Detect(s)
		if !ok || p.Name != want {
			t.Errorf("Detect(%q) = %q, %v; want %q", rel, p.Name, ok, want)
		}
	}
	for _, rel := range []string{"ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n", ""} {
		if p, _, ok := Detect(fakeSystem(t, rel, "", "", nil)); ok {
			t.Errorf("Detect(%q) = %q, want unsupported", rel, p.Name)
		}
	}
}

// Each distro's default first-user setup is taken over and then restored to
// exactly what it was.
func TestTakeoverAndRestorePerDistro(t *testing.T) {
	cases := []struct {
		name, release, sudoers, group string
		dropIns                       map[string]string
		wantGroups, wantFiles         []string
	}{
		{
			name:    "ubuntu cloud image",
			release: ubuntuRelease,
			sudoers: "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
			group:   "sudo:x:27:alice\nadm:x:4:alice\n",
			dropIns: map[string]string{
				"90-cloud-init-users": "alice ALL=(ALL) NOPASSWD:ALL\n",
				"README":              "# docs\n",
			},
			wantGroups: []string{"sudo"},
			wantFiles:  []string{"90-cloud-init-users"},
		},
		{
			name:       "debian, root left empty at install",
			release:    debianRelease,
			sudoers:    "root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
			group:      "sudo:x:27:alice\n",
			wantGroups: []string{"sudo"},
		},
		{
			name:       "fedora",
			release:    fedoraRelease,
			sudoers:    "root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n",
			group:      "wheel:x:10:alice\n",
			wantGroups: []string{"wheel"},
		},
		{
			name:    "omarchy",
			release: omarchyRelease,
			sudoers: "root ALL=(ALL:ALL) ALL\n# %wheel ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
			group:   "wheel:x:998:alice\n",
			dropIns: map[string]string{
				"04_alice":     "alice ALL=(ALL) ALL\n",
				"omarchy-dns":  "%wheel ALL=(root) NOPASSWD: /usr/bin/omarchy-dns DHCP\n",
				"ignored.conf": "alice ALL=(ALL) ALL\n", // sudo skips names with '.'
			},
			wantFiles: []string{"04_alice"}, // wheel is scoped here, so it stays
		},
		{
			name:       "arch, hand install",
			release:    archRelease,
			sudoers:    "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
			group:      "wheel:x:998:alice\n",
			wantGroups: []string{"wheel"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := fakeSystem(t, c.release, c.sudoers, c.group, c.dropIns)
			p, _, ok := Detect(s)
			if !ok {
				t.Fatal("unsupported")
			}
			a, err := Survey(s, p, "alice")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(a.Groups, c.wantGroups) || !slices.Equal(a.Files, c.wantFiles) {
				t.Fatalf("survey = groups %v files %v; want %v %v", a.Groups, a.Files, c.wantGroups, c.wantFiles)
			}
			groupBefore := read(t, s.GroupFile)
			if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", a); err != nil {
				t.Fatal(err)
			}
			if !Active(s) {
				t.Fatal("not active after takeover")
			}
			if got := read(t, s.dropIn()); !strings.Contains(got, "alice ALL=(ALL) ALL # GLOCKER-MANAGED\n") {
				t.Fatalf("drop-in = %q", got)
			}
			for _, f := range c.wantFiles {
				if _, err := os.Stat(filepath.Join(s.SudoersDir, f)); !os.IsNotExist(err) {
					t.Errorf("%s still in sudoers.d", f)
				}
			}
			if left, err := Survey(s, p, "alice"); err != nil || len(left.Groups)+len(left.Files) > 0 {
				t.Fatalf("after takeover: %+v %v", left, err)
			}
			if c.sudoers != read(t, s.Sudoers) {
				t.Error("main sudoers was edited")
			}

			if err := Restore(s); err != nil {
				t.Fatal(err)
			}
			if Active(s) {
				t.Error("still active after restore")
			}
			if _, err := os.Stat(s.StateDir); !os.IsNotExist(err) {
				t.Error("state dir left behind")
			}
			if _, err := os.Stat(s.dropIn()); !os.IsNotExist(err) {
				t.Error("drop-in left behind")
			}
			if got := userGroups(s.GroupFile, "alice"); !slices.Equal(got, userGroups(writeTemp(t, groupBefore), "alice")) {
				t.Errorf("groups after restore = %v, before %q", got, groupBefore)
			}
			for n, content := range c.dropIns {
				if got := read(t, filepath.Join(s.SudoersDir, n)); got != content {
					t.Errorf("%s after restore = %q, want %q", n, got, content)
				}
			}
		})
	}
}

func writeTemp(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSurveyRefuses(t *testing.T) {
	ubuntu := func(sudoers, group string) System { return fakeSystem(t, ubuntuRelease, sudoers, group, nil) }
	p := plan(t, "ubuntu")
	cases := map[string]System{
		"no includedir":          ubuntu("root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n", "sudo:x:27:alice\n"),
		"direct line in sudoers": ubuntu("alice ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n", ""),
		"unexpected group":       ubuntu("%admins ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n", "admins:x:5:alice\n"),
	}
	for name, s := range cases {
		if _, err := Survey(s, p, "alice"); err == nil {
			t.Errorf("%s: survey succeeded, want refusal", name)
		}
	}
}

// An upgrade from the old /etc/sudoers rewriting strips glocker's own line.
func TestTakeoverStripsLegacyLine(t *testing.T) {
	s := fakeSystem(t, fedoraRelease,
		"root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\nalice ALL=(ALL) NOPASSWD:ALL # GLOCKER-MANAGED",
		"wheel:x:10:alice\n", nil)
	a, err := Survey(s, plan(t, "fedora"), "alice")
	if err != nil || !a.LegacyLine {
		t.Fatalf("survey = %+v, %v; want LegacyLine", a, err)
	}
	if err := Takeover(s, plan(t, "fedora"), "alice", "alice ALL=(ALL) ALL", a); err != nil {
		t.Fatal(err)
	}
	if got := read(t, s.Sudoers); strings.Contains(got, "GLOCKER-MANAGED") || !strings.HasSuffix(got, "\n") {
		t.Fatalf("sudoers = %q", got)
	}
}

// A failure part-way rolls back to the starting state.
func TestTakeoverRollsBack(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", "sudo:x:27:alice\n",
		map[string]string{"90-cloud-init-users": "alice ALL=(ALL) NOPASSWD:ALL\n"})
	a, err := Survey(s, plan(t, "ubuntu"), "alice")
	if err != nil {
		t.Fatal(err)
	}
	run := s.Run
	s.Run = func(name string, args ...string) error {
		if name == "gpasswd" && args[0] == "-d" {
			return errors.New("gpasswd: boom")
		}
		return run(name, args...)
	}
	if err := Takeover(s, plan(t, "ubuntu"), "alice", "alice ALL=(ALL) ALL", a); err == nil {
		t.Fatal("takeover succeeded, want error")
	}
	if Active(s) {
		t.Error("record left after rollback")
	}
	if _, err := os.Stat(s.dropIn()); !os.IsNotExist(err) {
		t.Error("drop-in left after rollback")
	}
	if !slices.Contains(userGroups(s.GroupFile, "alice"), "sudo") {
		t.Error("alice lost sudo group")
	}
}

func TestWriteLineValidates(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "", "", nil)
	s.Run = func(string, ...string) error { return errors.New("syntax error") }
	if err := WriteLine(s, "alice ALL=(ALL) ALL"); err == nil {
		t.Fatal("want validation error")
	}
	if _, err := os.Stat(s.dropIn()); !os.IsNotExist(err) {
		t.Error("invalid drop-in was installed")
	}
}

// Debian where the user's only sudo is glocker's old line (they left the sudo
// group): with root locked, uninstall must not leave them without root.
func TestRestoreFallbackWhenNoOwnSudo(t *testing.T) {
	s := fakeSystem(t, debianRelease,
		"root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\nalice  ALL=(ALL) NOPASSWD:ALL # GLOCKER-MANAGED\n",
		"sudo:x:27:\n", nil)
	p := plan(t, "debian")
	a, err := Survey(s, p, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !NeedsFallback(s, a) {
		t.Fatal("want NeedsFallback with no own sudo and root locked")
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", a); err != nil {
		t.Fatal(err)
	}
	if err := Restore(s); err != nil {
		t.Fatal(err)
	}
	if got := read(t, FallbackFile(s, "alice")); got != "alice ALL=(ALL) ALL\n" {
		t.Fatalf("fallback = %q", got)
	}
	if strings.Contains(read(t, s.Sudoers), "GLOCKER-MANAGED") {
		t.Error("legacy line not stripped")
	}

	// A reinstall treats the fallback as the user's own sudo, and gives it back.
	a, err = Survey(s, p, "alice")
	if err != nil || !slices.Equal(a.Files, []string{filepath.Base(FallbackFile(s, "alice"))}) || NeedsFallback(s, a) {
		t.Fatalf("reinstall survey = %+v, %v", a, err)
	}
}

// With a root password set (Debian's other installer path), su still works, so
// an exact restore — no sudo — is right.
func TestRestoreNoFallbackWithRootPassword(t *testing.T) {
	s := fakeSystem(t, debianRelease, "root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", "sudo:x:27:\n", nil)
	if err := os.WriteFile(s.Shadow, []byte("root:$y$j9T$abc:20000:0:99999:7:::\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := plan(t, "debian")
	a, _ := Survey(s, p, "alice")
	if NeedsFallback(s, a) {
		t.Fatal("no fallback when root has a password")
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", a); err != nil {
		t.Fatal(err)
	}
	if err := Restore(s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(FallbackFile(s, "alice")); !os.IsNotExist(err) {
		t.Error("fallback written despite root password")
	}
}

func TestRestoreKeepsDropInWhenGroupAddFails(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", "sudo:x:27:alice\n", nil)
	p := plan(t, "ubuntu")
	a, err := Survey(s, p, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", a); err != nil {
		t.Fatal(err)
	}
	origRun := s.Run
	s.Run = func(name string, args ...string) error {
		if name == "gpasswd" && len(args) > 0 && args[0] == "-a" {
			return os.ErrPermission
		}
		return origRun(name, args...)
	}
	if err := Restore(s); err == nil {
		t.Fatal("expected Restore error when gpasswd -a fails")
	}
	if _, err := os.Stat(s.dropIn()); err != nil {
		t.Fatalf("drop-in must be kept when group restore fails and no fallback exists: %v", err)
	}
	if !Active(s) {
		t.Fatal("takeover record must stay present for retry")
	}
}

func TestStatusReasonRoundTrip(t *testing.T) {
	s := System{StateDir: t.TempDir()}
	if err := SaveStatusReason(s, "takeover declined"); err != nil {
		t.Fatal(err)
	}
	if got := LoadStatusReason(s); got != "takeover declined" {
		t.Fatalf("LoadStatusReason = %q, want %q", got, "takeover declined")
	}
	if err := SaveStatusReason(s, ""); err != nil {
		t.Fatal(err)
	}
	if got := LoadStatusReason(s); got != "" {
		t.Fatalf("expected cleared reason, got %q", got)
	}
}

func TestRestoreKeepsDropInWhenFallbackWriteFails(t *testing.T) {
	s := fakeSystem(t, debianRelease,
		"root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\nalice  ALL=(ALL) NOPASSWD:ALL # GLOCKER-MANAGED\n",
		"sudo:x:27:\n", nil)
	p := plan(t, "debian")
	a, err := Survey(s, p, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", a); err != nil {
		t.Fatal(err)
	}
	origRun := s.Run
	s.Run = func(name string, args ...string) error {
		if name == "visudo" && len(args) >= 3 && strings.Contains(args[2], "glocker-restored-") {
			return errors.New("visudo rejected fallback")
		}
		return origRun(name, args...)
	}
	if err := Restore(s); err == nil {
		t.Fatal("expected Restore error when fallback write fails")
	}
	if _, err := os.Stat(s.dropIn()); err != nil {
		t.Fatalf("drop-in must be kept when fallback write fails: %v", err)
	}
	if !Active(s) {
		t.Fatal("takeover record must stay present for retry")
	}
}

func TestTakeoverRerunDedupsAndKeepsExistingOnFailure(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
		"sudo:x:27:alice\n", map[string]string{"90-local": "alice ALL=(ALL) ALL\n"})
	p := plan(t, "ubuntu")
	a, err := Survey(s, p, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", a); err != nil {
		t.Fatal(err)
	}

	// Re-run with a new failing group action: existing takeover must survive.
	origRun := s.Run
	s.Run = func(name string, args ...string) error {
		if name == "gpasswd" && len(args) >= 3 && args[0] == "-d" && args[2] == "bogus" {
			return errors.New("boom")
		}
		return origRun(name, args...)
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) NOPASSWD:ALL", Actions{Groups: []string{"bogus"}}); err == nil {
		t.Fatal("expected re-run error")
	}
	if !Active(s) {
		t.Fatal("existing takeover record was torn down on re-run failure")
	}
	if got := read(t, s.dropIn()); !strings.Contains(got, "alice ALL=(ALL) ALL # GLOCKER-MANAGED\n") {
		t.Fatalf("previous drop-in not restored: %q", got)
	}

	// Re-run with already-recorded entries: slices must not duplicate.
	s.Run = origRun
	if err := os.WriteFile(filepath.Join(s.SudoersDir, "90-local"), []byte("alice ALL=(ALL) ALL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", Actions{Groups: []string{"sudo"}, Files: []string{"90-local"}}); err != nil {
		t.Fatal(err)
	}
	rec, err := loadRecord(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.RemovedGroups) != 1 || len(rec.MovedFiles) != 1 {
		t.Fatalf("record duplicated entries: groups=%v files=%v", rec.RemovedGroups, rec.MovedFiles)
	}
}

func TestSyncPolkitAdminAndRestore(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", "sudo:x:27:alice\n", nil)

	// Allowed writes 40-glocker.rules with mode 0644, admin rule, safe desktop actions,
	// and root-adjacent actions.
	if err := SyncPolkitAdmin(s, "alice", true); err != nil {
		t.Fatalf("SyncPolkitAdmin(true): %v", err)
	}
	info, err := os.Stat(s.polkitRule())
	if err != nil {
		t.Fatalf("expected polkit rule created: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("polkit rule mode = %o, want 0644", info.Mode().Perm())
	}
	allowedContent := read(t, s.polkitRule())
	for _, want := range []string{
		`return ["unix-user:alice"];`,
		`org.freedesktop.NetworkManager.settings.modify.system`,
		`org.freedesktop.packagekit.upgrade-system`,
		`org.gtk.vfs.file-operations-helper`,
	} {
		if !strings.Contains(allowedContent, want) {
			t.Fatalf("allowed polkit rule missing %q:\n%s", want, allowedContent)
		}
	}

	// Disallowed keeps safe desktop actions passwordless, while dropping admin rule
	// and root-adjacent actions.
	if err := SyncPolkitAdmin(s, "alice", false); err != nil {
		t.Fatalf("SyncPolkitAdmin(false): %v", err)
	}
	lockedContent := read(t, s.polkitRule())
	if !strings.Contains(lockedContent, `org.freedesktop.NetworkManager.settings.modify.system`) {
		t.Fatalf("locked polkit rule missing safe desktop action:\n%s", lockedContent)
	}
	for _, gone := range []string{
		`addAdminRule`,
		`org.freedesktop.packagekit.upgrade-system`,
		`org.gtk.vfs.file-operations-helper`,
	} {
		if strings.Contains(lockedContent, gone) {
			t.Fatalf("locked polkit rule must omit %q:\n%s", gone, lockedContent)
		}
	}

	// RemovePolkitAdmin deletes 40-glocker.rules completely.
	if err := RemovePolkitAdmin(s); err != nil {
		t.Fatalf("RemovePolkitAdmin: %v", err)
	}
	if _, err := os.Stat(s.polkitRule()); !os.IsNotExist(err) {
		t.Fatalf("expected polkit rule removed by RemovePolkitAdmin, err=%v", err)
	}

	// Missing PolkitRulesDir is a no-op and does not create the directory.
	missingDir := filepath.Join(t.TempDir(), "no-polkit")
	noPolkit := System{PolkitRulesDir: missingDir}
	if err := SyncPolkitAdmin(noPolkit, "alice", true); err != nil {
		t.Fatalf("SyncPolkitAdmin with missing dir: %v", err)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("must not create missing PolkitRulesDir")
	}

	// Restore removes the polkit rule on success, and keeps it when gpasswd -a fails without fallback.
	p := plan(t, "ubuntu")
	a, err := Survey(s, p, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := Takeover(s, p, "alice", "alice ALL=(ALL) ALL", a); err != nil {
		t.Fatal(err)
	}
	if err := SyncPolkitAdmin(s, "alice", true); err != nil {
		t.Fatal(err)
	}

	origRun := s.Run
	s.Run = func(name string, args ...string) error {
		if name == "gpasswd" && len(args) > 0 && args[0] == "-a" {
			return os.ErrPermission
		}
		return origRun(name, args...)
	}
	if err := Restore(s); err == nil {
		t.Fatal("expected Restore error when gpasswd -a fails")
	}
	if _, err := os.Stat(s.polkitRule()); err != nil {
		t.Fatalf("polkit rule must be kept when group restore fails without fallback: %v", err)
	}

	s.Run = origRun
	if err := Restore(s); err != nil {
		t.Fatalf("Restore retry failed: %v", err)
	}
	if _, err := os.Stat(s.polkitRule()); !os.IsNotExist(err) {
		t.Fatalf("expected polkit rule removed after successful Restore, err=%v", err)
	}
}
