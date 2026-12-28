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
		wantLegacyLine bool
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
		},
		{
			name:    "debian, root left empty at install",
			release: debianRelease,
			sudoers: "root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
			group:   "sudo:x:27:alice\n",
		},
		{
			name:    "fedora",
			release: fedoraRelease,
			sudoers: "root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n",
			group:   "wheel:x:10:alice\n",
		},
		{
			name:    "omarchy",
			release: omarchyRelease,
			sudoers: "root ALL=(ALL:ALL) ALL\n# %wheel ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
			group:   "wheel:x:998:alice\n",
			dropIns: map[string]string{
				"04_alice":     "alice ALL=(ALL) ALL\n",
				"omarchy-dns":  "%wheel ALL=(root) NOPASSWD: /usr/bin/omarchy-dns DHCP\n",
				"ignored.conf": "alice ALL=(ALL) ALL\n",
			},
		},
		{
			name:    "arch, hand install",
			release: archRelease,
			sudoers: "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
			group:   "wheel:x:998:alice\n",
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
			if a.LegacyLine != c.wantLegacyLine || len(a.Groups) != 0 || len(a.Files) != 0 {
				t.Fatalf("survey = %+v; want no group/file edits", a)
			}
			groupBefore := read(t, s.GroupFile)
			if err := Takeover(s, p, "alice", "", a); err != nil {
				t.Fatal(err)
			}
			if !Active(s) {
				t.Fatal("not active after takeover")
			}
			if read(t, s.GroupFile) != groupBefore {
				t.Error("group file was modified")
			}
			if c.sudoers != read(t, s.Sudoers) {
				t.Error("main sudoers was edited")
			}
			if err := WriteBlocked(s, "alice", "alice ALL=(ALL) NOPASSWD: /usr/bin/true"); err != nil {
				t.Fatal(err)
			}
			gotDropIn := read(t, s.dropIn())
			if !strings.Contains(gotDropIn, "alice ALL=(ALL:ALL) !ALL # GLOCKER-MANAGED\n") ||
				!strings.Contains(gotDropIn, "alice ALL=(ALL) NOPASSWD: /usr/bin/true # GLOCKER-MANAGED\n") {
				t.Fatalf("drop-in = %q", gotDropIn)
			}
			if err := ClearBlocked(s); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(s.dropIn()); !os.IsNotExist(err) {
				t.Error("zz-glocker not removed by ClearBlocked")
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
			for n, content := range c.dropIns {
				if got := read(t, filepath.Join(s.SudoersDir, n)); got != content {
					t.Errorf("%s after restore = %q, want %q", n, got, content)
				}
			}
		})
	}
}

func TestSurveyRefuses(t *testing.T) {
	ubuntu := func(sudoers, group string, dropIns map[string]string) System {
		return fakeSystem(t, ubuntuRelease, sudoers, group, dropIns)
	}
	p := plan(t, "ubuntu")
	cases := map[string]System{
		"no includedir":            ubuntu("root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n", "sudo:x:27:alice\n", nil),
		"user grant after include": ubuntu("@includedir /etc/sudoers.d\nalice ALL=(ALL) ALL\n", "", nil),
		"grp grant after include":  ubuntu("@includedir /etc/sudoers.d\n%sudo ALL=(ALL:ALL) ALL\n", "sudo:x:27:alice\n", nil),
		"drop-in after zz-glocker": ubuntu("%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", "sudo:x:27:alice\n", map[string]string{"zzz-override": "alice ALL=(ALL) ALL\n"}),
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
	if err := Takeover(s, plan(t, "fedora"), "alice", "", a); err != nil {
		t.Fatal(err)
	}
	if got := read(t, s.Sudoers); strings.Contains(got, "GLOCKER-MANAGED") || !strings.HasSuffix(got, "\n") {
		t.Fatalf("sudoers = %q", got)
	}
}

func TestWriteBlockedValidates(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "", "", nil)
	s.Run = func(string, ...string) error { return errors.New("syntax error") }
	if err := WriteBlocked(s, "alice", ""); err == nil {
		t.Fatal("want validation error")
	}
	if _, err := os.Stat(s.dropIn()); !os.IsNotExist(err) {
		t.Error("invalid drop-in was installed")
	}
}

func TestMigrateLegacyRestoresGroupsAndFiles(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease,
		"root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
		"sudo:x:27:\n", nil)
	if err := os.MkdirAll(s.movedDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.movedDir(), "90-local"), []byte("alice ALL=(ALL) ALL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.legacyDropIn(), []byte("alice ALL=(ALL) ALL # GLOCKER-MANAGED\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.legacyPolkitRule(), []byte("// old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := saveRecord(s, Record{User: "alice", Plan: "ubuntu", RemovedGroups: []string{"sudo"}, MovedFiles: []string{"90-local"}, Fallback: true}); err != nil {
		t.Fatal(err)
	}

	// On gpasswd -a failure, legacy drop-in must remain so user doesn't lose sudo.
	origRun := s.Run
	s.Run = func(name string, args ...string) error {
		if name == "gpasswd" && len(args) > 0 && args[0] == "-a" {
			return os.ErrPermission
		}
		return origRun(name, args...)
	}
	if _, err := MigrateLegacy(s); err == nil {
		t.Fatal("expected MigrateLegacy error on gpasswd -a failure")
	}
	if _, err := os.Stat(s.legacyDropIn()); err != nil {
		t.Fatalf("legacy drop-in must stay when group restore fails: %v", err)
	}

	s.Run = origRun
	restored, err := MigrateLegacy(s)
	if err != nil {
		t.Fatalf("MigrateLegacy: %v", err)
	}
	if !slices.Equal(restored, []string{"sudo"}) {
		t.Fatalf("restored groups = %v, want [sudo]", restored)
	}
	if !slices.Contains(userGroups(s.GroupFile, "alice"), "sudo") {
		t.Fatal("alice was not restored to sudo group")
	}
	if got := read(t, filepath.Join(s.SudoersDir, "90-local")); got != "alice ALL=(ALL) ALL\n" {
		t.Fatalf("moved file not restored: %q", got)
	}
	for _, gone := range []string{s.legacyDropIn(), s.legacyPolkitRule()} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("legacy file %s still exists", gone)
		}
	}
	if !Active(s) {
		t.Fatal("takeover record should remain active after migration")
	}
	rec, err := loadRecord(s)
	if err != nil || len(rec.RemovedGroups) != 0 || len(rec.MovedFiles) != 0 || rec.Fallback {
		t.Fatalf("record not cleaned after migration: %+v %v", rec, err)
	}
}

func TestRestoreLegacyKeepsDropInWhenGroupAddFails(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", "sudo:x:27:\n", nil)
	if err := os.WriteFile(s.dropIn(), []byte("alice ALL=(ALL:ALL) !ALL # GLOCKER-MANAGED\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.polkitRule(), []byte("// focus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := saveRecord(s, Record{User: "alice", Plan: "ubuntu", RemovedGroups: []string{"sudo"}}); err != nil {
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
		"root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
		"sudo:x:27:\n", nil)
	if err := os.WriteFile(s.dropIn(), []byte("alice ALL=(ALL) ALL # GLOCKER-MANAGED\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := saveRecord(s, Record{User: "alice", Plan: "debian", Fallback: true}); err != nil {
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

func TestSyncPolkitAdminFocusOnly(t *testing.T) {
	s := fakeSystem(t, ubuntuRelease, "root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", "sudo:x:27:alice\n", nil)
	if err := os.WriteFile(s.legacyPolkitRule(), []byte("// legacy 40-glocker\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Allowed removes both 00-glocker.rules and legacy 40-glocker.rules.
	if err := SyncPolkitAdmin(s, "alice", true); err != nil {
		t.Fatalf("SyncPolkitAdmin(true): %v", err)
	}
	for _, gone := range []string{s.polkitRule(), s.legacyPolkitRule()} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed when allowed, err=%v", gone, err)
		}
	}

	// Disallowed writes 00-glocker.rules (mode 0644) with deny rules and root admin rule,
	// and NO desktop allowlist.
	if err := SyncPolkitAdmin(s, "alice", false); err != nil {
		t.Fatalf("SyncPolkitAdmin(false): %v", err)
	}
	info, err := os.Stat(s.polkitRule())
	if err != nil {
		t.Fatalf("expected 00-glocker.rules created: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("polkit rule mode = %o, want 0644", info.Mode().Perm())
	}
	content := read(t, s.polkitRule())
	for _, want := range []string{
		`org.freedesktop.policykit.exec`,
		`org.freedesktop.systemd1.manage-units`,
		`org.freedesktop.systemd1.manage-unit-files`,
		`org.freedesktop.udisks2.filesystem-fstab`,
		`org.debian.apt.upgrade-packages`,
		`return polkit.Result.NO;`,
		`return ["unix-user:root"];`,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("focus polkit rule missing %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "NetworkManager") || strings.Contains(content, "polkit.Result.YES") {
		t.Fatalf("focus polkit rule must not carry a desktop allowlist:\n%s", content)
	}

	// Missing PolkitRulesDir is a no-op and does not create the directory.
	missingDir := filepath.Join(t.TempDir(), "no-polkit")
	noPolkit := System{PolkitRulesDir: missingDir}
	if err := SyncPolkitAdmin(noPolkit, "alice", false); err != nil {
		t.Fatalf("SyncPolkitAdmin with missing dir: %v", err)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("must not create missing PolkitRulesDir")
	}
}
