package editor

import (
	"os"
	"path/filepath"
	"testing"
)

// Rendering every section (including stanzas missing from the file) must not
// add anything to the config.
func TestViewingDoesNotEdit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "conf.yaml")
	must(t, os.WriteFile(p, []byte("user: \"tester\"\n"), 0o644))
	d, err := Load(p)
	must(t, err)
	a := newApp(d, ".new")
	for i := range a.sections {
		a.sec = i
		_ = a.View()
		a.focusSide = false
		_ = a.View()
	}
	ch, err := d.Changes()
	must(t, err)
	if len(ch) != 0 {
		t.Fatalf("viewing changed the config:\n%s", ch[0].New)
	}
}

func TestSectionLayoutAndReasonsPath(t *testing.T) {
	secs := sections()
	var sudoSec, mindfulSec, focusSec *section
	for _, s := range secs {
		if s.title == "Lifecycle" {
			t.Fatal("Lifecycle section should be hidden from the editor UI")
		}
		if s.title == "Content" {
			t.Fatal("Content section should be hidden from the editor UI")
		}
		if s.title == "Unblocking" {
			t.Fatal("Unblocking section should be hidden from the editor UI")
		}
		if s.title == "Sudo" {
			sudoSec = s
		}
		if s.title == "Mindful" {
			mindfulSec = s
		}
		if s.title == "Focus" {
			focusSec = s
		}
	}
	if focusSec == nil {
		t.Fatal("missing Focus section")
	}
	if sudoSec == nil {
		t.Fatal("missing Sudo section")
	}
	for _, f := range sudoSec.fields {
		if f.key == "allow_windows" || f.label == "Sudo allowed" {
			t.Fatalf("Sudo section should not expose %q (%s)", f.label, f.key)
		}
	}
	if mindfulSec == nil {
		t.Fatal("missing Mindful section")
	}

	p := filepath.Join(t.TempDir(), "conf.yaml")
	raw := "lifecycle:\n  log_file: \"/var/log/glocker/lifecycle.log\"\n  reasons: [\"maintenance\"]\n"
	must(t, os.WriteFile(p, []byte(raw), 0o644))
	d, err := Load(p)
	must(t, err)
	a := newApp(d, ".new")

	var reasonsField *field
	for i := range mindfulSec.fields {
		if mindfulSec.fields[i].key == "reasons" {
			reasonsField = &mindfulSec.fields[i]
			break
		}
	}
	if reasonsField == nil {
		t.Fatal("Mindful uninstall section should contain Uninstall reasons")
	}
	rows := a.fieldRows(mindfulSec, *reasonsField)
	if len(rows) != 1 || rows[0].label != "Uninstall reasons" || rows[0].value != "maintenance" {
		t.Fatalf("unexpected Uninstall reasons row: %+v", rows)
	}
	if len(reasonsField.path) != 1 || reasonsField.path[0] != "lifecycle" {
		t.Fatalf("Uninstall reasons path = %v, want [lifecycle]", reasonsField.path)
	}

	// Domain and program details must not expose schedule, unblockable, or extendible rows.
	domRaw := "domains:\n  list:\n    - name: \"example.com\"\nprograms:\n  list:\n    - name: \"steam\"\n"
	must(t, os.WriteFile(p, []byte(domRaw), 0o644))
	d2, err := Load(p)
	must(t, err)
	a2 := newApp(d2, ".new")
	for _, r := range a2.domainDetail(d2.Domains()[0]).build() {
		if r.label == "Unblockable" || r.label == "Blocked" {
			t.Fatalf("domainDetail should not expose %q row", r.label)
		}
	}
	progNode := path(d2.cfg(), "programs", "list").Content[0]
	for _, r := range a2.programDetail(progNode).build() {
		if r.label == "Extendible" || r.label == "Killed" {
			t.Fatalf("programDetail should not expose %q row", r.label)
		}
	}
}

func TestAddDomainAndProgramStayOnListAndDefaultLogBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "conf.yaml")
	must(t, os.WriteFile(p, []byte("user: \"tester\"\n"), 0o644))
	d, err := Load(p)
	must(t, err)
	a := newApp(d, ".new")

	// Simulate completing "+ Add domain".
	var addDom row
	for _, r := range a.domainRows() {
		if r.label == "+ Add domain" {
			addDom = r
			break
		}
	}
	addDom.act("enter")
	fs := a.stack[len(a.stack)-1].(*formScreen)
	// Mimic huh completing the form: pop then invoke done.
	a.pop()
	fs.done()
	if len(a.stack) != 0 {
		t.Fatalf("expected no detail screen pushed after adding domain, stack=%d", len(a.stack))
	}
	if got := d.Domains(); len(got) != 1 || !getBool(got[0].Node, "log_blocking") {
		t.Fatalf("expected 1 domain added with log_blocking=true, got %+v", got)
	}

	// Verify "+ Add program" does not push programDetail on completion.
	var addProg row
	for _, r := range a.programRows() {
		if r.label == "+ Add program" {
			addProg = r
			break
		}
	}
	addProg.act("enter")
	progForm := a.stack[len(a.stack)-1].(*formScreen)
	a.pop()
	progForm.done()
	if len(a.stack) != 0 {
		t.Fatalf("expected no detail screen pushed after adding program, stack=%d", len(a.stack))
	}
	list := path(d.cfg(), "programs", "list")
	if list == nil || len(list.Content) != 1 {
		t.Fatalf("expected 1 program added, got %+v", list)
	}
}
