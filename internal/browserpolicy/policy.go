// Package browserpolicy manages optional, extension-free managed URL block
// policies for Firefox and Chromium-family browsers during active focus.
package browserpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/google/renameio/v2"

	"glocker/internal/config"
)

// Package-level vars allow tests to redirect policy and state paths.
var (
	firefoxPolicyPath = "/etc/firefox/policies/policies.json"
	firefoxStatePath  = "/var/lib/glocker/firefox-focus-policy.json"

	// Each entry maps an installed browser config root to its managed policy dir.
	// We only write glocker-focus.json when the root exists, avoiding stray dirs
	// for browsers the user has not installed.
	chromiumBrowsers = []struct {
		rootDir   string
		policyDir string
	}{
		{"/etc/opt/chrome", "/etc/opt/chrome/policies/managed"},
		{"/etc/chromium", "/etc/chromium/policies/managed"},
		{"/etc/brave", "/etc/brave/policies/managed"},
		{"/etc/opt/edge", "/etc/opt/edge/policies/managed"},
	}
)

const chromiumPolicyFile = "glocker-focus.json"

// Levels of the Firefox policy document, from Block outward to the file.
const (
	levelNone = iota
	levelBlock
	levelWebsiteFilter
	levelPolicies
	levelFile
)

type firefoxState struct {
	Owned   []string `json:"owned"`
	Created int      `json:"created"`
}

type firefoxDoc struct {
	root     map[string]any
	policies map[string]any
	filter   map[string]any
}

func (d *firefoxDoc) block() ([]any, bool) {
	v, ok := d.filter["Block"]
	list, _ := v.([]any)
	return list, ok
}

// Sync updates Firefox and installed Chromium-family managed policies to block
// domains. Passing an empty slice removes all glocker-owned policy entries.
func Sync(domains []string) error {
	var errs []error
	ffPatterns := firefoxPatterns(domains)
	if len(ffPatterns) > 1000 {
		slog.Warn("Firefox WebsiteFilter.Block exceeds 1,000 patterns; consider trimming domains.list", "patterns", len(ffPatterns))
	}
	if err := syncFirefoxPolicy(ffPatterns); err != nil {
		errs = append(errs, err)
	}
	chFilters := chromiumFilters(domains)
	for _, b := range chromiumBrowsers {
		path := filepath.Join(b.policyDir, chromiumPolicyFile)
		if len(chFilters) == 0 {
			if err := removeFile(path); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		// Only manage policies for browsers that appear installed.
		if _, err := os.Stat(b.rootDir); err != nil {
			continue
		}
		if err := writeJSONAtomic(path, map[string]any{"URLBlocklist": chFilters}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Remove deletes every glocker-owned browser policy entry and empty container
// it created.
func Remove() error {
	return Sync(nil)
}

// stripWWWPrefix removes a leading www. only if at least two labels remain, so
// a real name like www.com is never collapsed to com.
func stripWWWPrefix(host string) string {
	withoutWWW := strings.TrimPrefix(host, "www.")
	if strings.Contains(withoutWWW, ".") {
		return withoutWWW
	}
	return host
}

func cleanDomain(raw string) (string, bool) {
	d := config.NormalizeHost(raw)
	if d == "" {
		return "", false
	}
	if err := config.ValidateDomainName(d); err != nil {
		slog.Warn("Skipping invalid domain for browser policy", "domain", raw, "err", err)
		return "", false
	}
	return d, true
}

func firefoxPatterns(domains []string) []string {
	set := make(map[string]bool)
	for _, raw := range domains {
		host, ok := cleanDomain(raw)
		if !ok {
			continue
		}
		set[fmt.Sprintf("*://%s/*", host)] = true
		base := stripWWWPrefix(host)
		set[fmt.Sprintf("*://*.%s/*", base)] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func chromiumFilters(domains []string) []string {
	set := make(map[string]bool)
	for _, raw := range domains {
		host, ok := cleanDomain(raw)
		if !ok {
			continue
		}
		set[stripWWWPrefix(host)] = true
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func syncFirefoxPolicy(patterns []string) error {
	if len(patterns) == 0 {
		if _, err := os.Stat(firefoxStatePath); os.IsNotExist(err) {
			return nil
		}
	}
	unlock, err := lockFirefoxState()
	if err != nil {
		return err
	}
	defer unlock()

	st, err := readFirefoxState()
	if err != nil {
		return err
	}
	if len(st.Owned) == 0 && st.Created == levelNone && len(patterns) == 0 {
		return nil
	}

	doc, err := readFirefoxPolicy()
	if err != nil {
		return err
	}
	before, err := encodeJSON(doc.root)
	if err != nil {
		return err
	}

	// Step 1: drop one occurrence of each owned entry no longer requested.
	desired := stringSet(patterns)
	block, _ := doc.block()
	var owned []string
	for _, o := range st.Owned {
		if desired[o] {
			owned = append(owned, o)
		} else {
			block = removeOne(block, o)
		}
	}

	// Step 2: add missing patterns without claiming pre-existing third-party entries.
	present := stringSet(extractStrings(block))
	for _, p := range patterns {
		if present[p] {
			continue
		}
		block = append(block, p)
		present[p] = true
		if !slices.Contains(owned, p) {
			owned = append(owned, p)
		}
	}
	sort.Strings(owned)

	// Step 3: store updated Block and prune empty containers we created.
	claimed := max(st.Created, doc.setBlock(block))
	next := firefoxState{Owned: owned, Created: doc.prune(claimed)}

	after, err := encodeJSON(doc.root)
	if err != nil {
		return err
	}
	fileChanged := !bytes.Equal(before, after)
	if !fileChanged && reflect.DeepEqual(st, next) {
		return nil
	}

	// Step 4: persist interim union before mutating policies.json so a crash
	// cannot orphan entries we added.
	if fileChanged {
		interim := firefoxState{Owned: union(st.Owned, owned), Created: claimed}
		if err := writeFirefoxState(interim); err != nil {
			return err
		}
		if doc.root == nil {
			err = removeFile(firefoxPolicyPath)
		} else {
			err = writeFileAtomicPreserve(firefoxPolicyPath, after)
		}
		if err != nil {
			return err
		}
	}
	return writeFirefoxState(next)
}

func readFirefoxPolicy() (*firefoxDoc, error) {
	content, err := os.ReadFile(firefoxPolicyPath)
	if os.IsNotExist(err) {
		return &firefoxDoc{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", firefoxPolicyPath, err)
	}
	doc := &firefoxDoc{root: map[string]any{}}
	if len(bytes.TrimSpace(content)) == 0 {
		return doc, nil
	}

	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON, leaving untouched: %w", firefoxPolicyPath, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s has trailing data after JSON object, leaving untouched", firefoxPolicyPath)
	}
	root, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s does not contain a JSON object, leaving untouched", firefoxPolicyPath)
	}
	doc.root = root
	if doc.policies, err = jsonObject(root, "policies"); err != nil {
		return nil, err
	}
	if doc.filter, err = jsonObject(doc.policies, "WebsiteFilter"); err != nil {
		return nil, err
	}
	if v, ok := doc.filter["Block"]; ok {
		if _, ok := v.([]any); !ok {
			return nil, fmt.Errorf("WebsiteFilter.Block in %s is not a list, leaving untouched", firefoxPolicyPath)
		}
	}
	return doc, nil
}

func jsonObject(parent map[string]any, key string) (map[string]any, error) {
	v, ok := parent[key]
	if !ok {
		return nil, nil
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%q in %s is not a JSON object, leaving untouched", key, firefoxPolicyPath)
	}
	return obj, nil
}

func (d *firefoxDoc) setBlock(block []any) int {
	if block == nil {
		block = []any{}
	}
	if _, ok := d.block(); ok {
		d.filter["Block"] = block
		return levelNone
	}
	if len(block) == 0 {
		return levelNone
	}
	created := levelBlock
	if d.root == nil {
		d.root = map[string]any{}
		created = levelFile
	}
	if d.policies == nil {
		d.policies = map[string]any{}
		d.root["policies"] = d.policies
		created = max(created, levelPolicies)
	}
	if d.filter == nil {
		d.filter = map[string]any{}
		d.policies["WebsiteFilter"] = d.filter
		created = max(created, levelWebsiteFilter)
	}
	d.filter["Block"] = block
	return created
}

func (d *firefoxDoc) prune(created int) int {
	if block, ok := d.block(); ok && created >= levelBlock && len(block) == 0 {
		delete(d.filter, "Block")
	}
	if d.filter != nil && created >= levelWebsiteFilter && len(d.filter) == 0 {
		delete(d.policies, "WebsiteFilter")
		d.filter = nil
	}
	if d.policies != nil && created >= levelPolicies && len(d.policies) == 0 {
		delete(d.root, "policies")
		d.policies = nil
	}
	if d.root != nil && created >= levelFile && len(d.root) == 0 {
		d.root = nil
	}

	var exists bool
	switch created {
	case levelBlock:
		_, exists = d.block()
	case levelWebsiteFilter:
		exists = d.filter != nil
	case levelPolicies:
		exists = d.policies != nil
	case levelFile:
		exists = d.root != nil
	}
	if !exists {
		return levelNone
	}
	return created
}

func readFirefoxState() (firefoxState, error) {
	var st firefoxState
	content, err := os.ReadFile(firefoxStatePath)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("read %s: %w", firefoxStatePath, err)
	}
	if err := json.Unmarshal(content, &st); err != nil {
		return st, fmt.Errorf("%s is not valid JSON: %w", firefoxStatePath, err)
	}
	sort.Strings(st.Owned)
	return st, nil
}

func writeFirefoxState(st firefoxState) error {
	if len(st.Owned) == 0 && st.Created == levelNone {
		return removeFile(firefoxStatePath)
	}
	return writeJSONAtomic(firefoxStatePath, st)
}

func lockFirefoxState() (func(), error) {
	dir := filepath.Dir(firefoxStatePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	f, err := os.OpenFile(firefoxStatePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open firefox policy lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock firefox policy: %w", err)
	}
	return func() { f.Close() }, nil
}

func encodeJSON(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func writeJSONAtomic(path string, v any) error {
	data, err := encodeJSON(v)
	if err != nil {
		return err
	}
	return writeFileAtomicPreserve(path, data)
}

func writeFileAtomicPreserve(filePath string, data []byte) error {
	if target, err := filepath.EvalSymlinks(filePath); err == nil {
		filePath = target
	}
	if current, err := os.ReadFile(filePath); err == nil && bytes.Equal(current, data) {
		return nil
	}
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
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
		return err
	}
	defer t.Cleanup()
	if _, err := t.Write(data); err != nil {
		return err
	}
	if err := t.Chmod(mode); err != nil {
		return err
	}
	if uid >= 0 && (uid != os.Getuid() || gid != os.Getgid()) {
		if err := t.Chown(uid, gid); err != nil {
			return err
		}
	}
	return t.CloseAtomicallyReplace()
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

func extractStrings(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func removeOne(list []any, s string) []any {
	if i := slices.Index(list, any(s)); i >= 0 {
		return slices.Concat(list[:i], list[i+1:])
	}
	return list
}

func union(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

func stringSet(list []string) map[string]bool {
	s := make(map[string]bool, len(list))
	for _, item := range list {
		s[item] = true
	}
	return s
}
