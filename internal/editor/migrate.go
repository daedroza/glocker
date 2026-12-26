package editor

// Config format migrations. config_version in the main file names the format a
// config is in (absent = 0). Step i converts a version-i config to version i+1
// on the node tree, so comments and layout survive; Migrate stamps the new
// version after each step. -install runs them on upgrade. A nil step means
// there's no automatic conversion from that version.

import (
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"

	"glocker/internal/config"
)

const versionKey = "config_version"

var migrations = []func(*Doc) error{
	0: func(*Doc) error { return nil }, // v1 only adds config_version itself
	1: migrateV1ToV2,
	2: migrateV2ToV3,
	3: migrateV3ToV4,
}

// migrateV3ToV4 retires /etc/hosts blocking and external blocklist packs in
// favor of managing configured domains via browser policies under focus.domains.
func migrateV3ToV4(d *Doc) error {
	root := d.cfg()
	if root == nil {
		return nil
	}
	if focus := mapGet(root, "focus"); focus != nil {
		if bp := mapGet(focus, "browser_policies"); bp != nil {
			if bp.Value == "true" {
				mapSet(focus, "domains", boolNode(true))
			}
			mapDel(focus, "browser_policies")
		}
	}
	if doms := mapGet(root, "domains"); doms != nil {
		mapDel(doms, "hosts_path")
		if list := mapGet(doms, "list"); list != nil && list.Kind == yaml.SequenceNode {
			kept := list.Content[:0]
			for _, item := range list.Content {
				if item.Tag == "!include" && isGeneratedPackInclude(item.Value) {
					continue
				}
				kept = append(kept, item)
			}
			list.Content = kept
		}
	}
	return nil
}

func isGeneratedPackInclude(val string) bool {
	base := val
	if idx := len(val) - 1; idx >= 0 {
		for i := idx; i >= 0; i-- {
			if val[i] == '/' {
				base = val[i+1:]
				break
			}
		}
	}
	return len(base) > len("domains-") && base[:len("domains-")] == "domains-" &&
		len(base) > len(".yaml") && base[len(base)-len(".yaml"):] == ".yaml"
}

// migrateV2ToV3 removes retired temp-unblock, program-extension, and weekly
// schedule keys superseded by session-based focus mode.
func migrateV2ToV3(d *Doc) error {
	root := d.cfg()
	if root == nil {
		return nil
	}
	if doms := mapGet(root, "domains"); doms != nil {
		mapDel(doms, "unblocking")
	}
	for _, e := range d.Domains() {
		mapDel(e.Node, "unblockable")
		mapDel(e.Node, "block_windows")
	}
	if list := path(root, "programs", "list"); list != nil {
		for _, n := range list.Content {
			if n.Kind == yaml.MappingNode {
				mapDel(n, "kill_windows")
				mapDel(n, "allow_windows")
				mapDel(n, "extendible")
			}
		}
	}
	if sudoers := mapGet(root, "sudoers"); sudoers != nil {
		mapDel(sudoers, "allow_windows")
	}
	return nil
}

// migrateV1ToV2 moves per-blocker `enabled` flags into `focus.*` and renames
// `mindful_uninstall` to the commonized `mindful` stanza.
func migrateV1ToV2(d *Doc) error {
	root := d.cfg()
	if root == nil {
		return nil
	}
	pairs := [][2]string{
		{"domains", "domains"},
		{"programs", "programs"},
		{"sudoers", "sudoers"},
		{"violation_tracking", "violation_tracking"},
	}
	for _, p := range pairs {
		sec := mapGet(root, p[0])
		if sec == nil {
			continue
		}
		en := mapGet(sec, "enabled")
		if en == nil {
			continue
		}
		focus := ensure(root, "focus", yaml.MappingNode)
		if mapGet(focus, p[1]) == nil {
			mapSet(focus, p[1], boolNode(en.Value == "true"))
		}
		mapDel(sec, "enabled")
	}
	if old := mapGet(root, "mindful_uninstall"); old != nil && mapGet(root, "mindful") == nil {
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "mindful_uninstall" {
				root.Content[i].Value = "mindful"
				break
			}
		}
	}
	return nil
}

// Version is the config's config_version (0 when absent).
func (d *Doc) Version() (int, error) {
	n := mapGet(d.cfg(), versionKey)
	if n == nil {
		return 0, nil
	}
	v, err := strconv.Atoi(n.Value)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%s %q is not a version number", versionKey, n.Value)
	}
	return v, nil
}

// setVersion updates config_version, adding it as the first key if absent.
func (d *Doc) setVersion(v int) {
	m := d.cfg()
	if n := mapGet(m, versionKey); n != nil {
		n.Value = strconv.Itoa(v)
		return
	}
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: versionKey}
	m.Content = append([]*yaml.Node{key, intNode(v)}, m.Content...)
}

// Migrate converts the config to config.CurrentConfigVersion in memory and
// returns the version it started at. Changes then lists what to write.
func (d *Doc) Migrate() (int, error) {
	from, err := d.Version()
	if err != nil {
		return 0, err
	}
	if from > config.CurrentConfigVersion {
		return from, fmt.Errorf("config version %d is newer than this glocker (%d)", from, config.CurrentConfigVersion)
	}
	for v := from; v < config.CurrentConfigVersion; v++ {
		if v >= len(migrations) || migrations[v] == nil {
			return from, fmt.Errorf("no automatic conversion from config version %d to %d", v, v+1)
		}
		if err := migrations[v](d); err != nil {
			return from, fmt.Errorf("converting config version %d to %d: %w", v, v+1, err)
		}
		d.setVersion(v + 1)
	}
	return from, nil
}
