package editor

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"gopkg.in/yaml.v3"

	"glocker/internal/config"
)

// ── formatting ───────────────────────────────────────────────────────────────

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func commas(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func isToggle(k string) bool { return k == "enter" || k == " " }

func isDelete(k string) bool { return k == "d" || k == "delete" || k == "backspace" }

// ── forms ────────────────────────────────────────────────────────────────────

func validInt(s string) error {
	if n, err := strconv.Atoi(s); err != nil || n < 0 {
		return errors.New("enter a whole number")
	}
	return nil
}

func notEmpty(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("required")
	}
	return nil
}

func (a *app) textForm(title, initial, help string, validate func(string) error, save func(string)) tea.Cmd {
	if validate == nil {
		validate = func(string) error { return nil }
	}
	v := initial
	return a.push(newForm(help, func() { save(strings.TrimSpace(v)) },
		huh.NewInput().Title(title).Value(&v).Validate(validate)))
}

func flagRow(label, help string, m *yaml.Node, key string) row {
	return row{label: label, value: yesNo(getBool(m, key)), help: help, keys: "space toggle", act: func(k string) tea.Cmd {
		if isToggle(k) {
			setFlag(m, key, !getBool(m, key))
		}
		return nil
	}}
}

func (a *app) nameRow(m *yaml.Node, title, help string, validate func(string) error) row {
	return row{label: "Name", value: getStr(m, "name"), help: help, keys: "enter edit", act: func(k string) tea.Cmd {
		if k != "enter" {
			return nil
		}
		return a.textForm(title, getStr(m, "name"), help, validate, func(v string) {
			if n := mapGet(m, "name"); n != nil {
				n.Value = v
			} else {
				mapSet(m, "name", strNode(v))
			}
		})
	}}
}

// ── domains ──────────────────────────────────────────────────────────────────

func domainSummary(m *yaml.Node) string {
	if getBool(m, "log_blocking") {
		return "focus · logged"
	}
	return "focus"
}

func (a *app) domainRows() []row {
	rows := []row{header("Your domains")}
	for _, e := range a.doc.Domains() {
		rows = append(rows, row{label: getStr(e.Node, "name"), value: domainSummary(e.Node),
			help: "In " + filepath.Base(e.File.Path) + ".", keys: "enter open · d delete", nav: true,
			act: func(k string) tea.Cmd {
				switch {
				case k == "enter":
					return a.push(a.domainDetail(e))
				case isDelete(k):
					e.Delete()
				}
				return nil
			}})
	}
	rows = append(rows, row{label: "+ Add domain", help: "Subdomains are blocked too.", keys: "enter add", act: func(k string) tea.Cmd {
		if k != "enter" {
			return nil
		}
		return a.textForm("Domain", "", "e.g. youtube.com", config.ValidateDomainName, func(v string) {
			a.push(a.domainDetail(a.doc.AddDomain(v)))
		})
	}})
	if len(a.doc.Packs) > 0 {
		rows = append(rows, header("Blocklists"))
	}
	for _, p := range a.doc.Packs {
		box := "[ ]"
		if p.Enabled {
			box = "[x]"
		}
		rows = append(rows, row{label: box + " " + p.Name, value: commas(p.Count) + " domains",
			help: "Generated list in " + p.Rel + ", blocked during focus.", keys: "space toggle",
			act: func(k string) tea.Cmd {
				if isToggle(k) {
					a.doc.TogglePack(p)
				}
				return nil
			}})
	}
	return rows
}

func (a *app) domainDetail(e DomainEntry) *listScreen {
	return &listScreen{title: "Domain", build: func() []row {
		n := e.Node
		return []row{
			a.nameRow(n, "Domain", "In "+filepath.Base(e.File.Path)+".", config.ValidateDomainName),
			flagRow("Log blocking", "Log every blocked visit to this domain.", n, "log_blocking"),
		}
	}}
}

// ── programs ─────────────────────────────────────────────────────────────────

func (a *app) programRows() []row {
	rows := []row{header("Programs")}
	list := path(a.doc.cfg(), "programs", "list")
	if list != nil {
		for _, n := range list.Content {
			rows = append(rows, row{label: getStr(n, "name"), value: "killed in focus", keys: "enter open · d delete", nav: true,
				act: func(k string) tea.Cmd {
					switch {
					case k == "enter":
						return a.push(a.programDetail(n))
					case isDelete(k):
						if i := indexOf(list, n); i >= 0 {
							removeAt(list, i)
						}
					}
					return nil
				}})
		}
	}
	return append(rows, row{label: "+ Add program", help: "Matched against the process name.", keys: "enter add", act: func(k string) tea.Cmd {
		if k != "enter" {
			return nil
		}
		return a.textForm("Program", "", "Process name, e.g. steam.", config.ValidateProgramName, func(v string) {
			n := &yaml.Node{Kind: yaml.MappingNode}
			mapSet(n, "name", strNode(v))
			l := ensure(ensurePath(a.doc.cfg(), "programs"), "list", yaml.SequenceNode)
			l.Style = 0
			l.Content = append(l.Content, n)
			a.push(a.programDetail(n))
		})
	}})
}

func (a *app) programDetail(n *yaml.Node) *listScreen {
	return &listScreen{title: "Program", build: func() []row {
		return []row{
			a.nameRow(n, "Program", "Process name.", config.ValidateProgramName),
		}
	}}
}
