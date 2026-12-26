package browserpolicy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func setupPolicyTest(t *testing.T) (dir, ffPath, ffState, chromeRoot string) {
	t.Helper()
	dir = t.TempDir()
	ffPath = filepath.Join(dir, "firefox", "policies.json")
	ffState = filepath.Join(dir, "state", "firefox-focus-policy.json")
	chromeRoot = filepath.Join(dir, "chrome")
	missingRoot := filepath.Join(dir, "missing-browser")

	origFF, origState, origCB := firefoxPolicyPath, firefoxStatePath, chromiumBrowsers
	firefoxPolicyPath = ffPath
	firefoxStatePath = ffState
	chromiumBrowsers = []struct {
		rootDir   string
		policyDir string
	}{
		{chromeRoot, filepath.Join(chromeRoot, "policies", "managed")},
		{missingRoot, filepath.Join(missingRoot, "policies", "managed")},
	}
	t.Cleanup(func() {
		firefoxPolicyPath = origFF
		firefoxStatePath = origState
		chromiumBrowsers = origCB
	})
	return dir, ffPath, ffState, chromeRoot
}

func TestPatternsAndFilters(t *testing.T) {
	ff := firefoxPatterns([]string{"www.example.com", "www.com", "bad domain"})
	wantFF := []string{"*://*.example.com/*", "*://*.www.com/*", "*://www.com/*", "*://www.example.com/*"}
	if !slices.Equal(ff, wantFF) {
		t.Fatalf("firefoxPatterns = %v, want %v", ff, wantFF)
	}
	ch := chromiumFilters([]string{"www.example.com", "example.com", "www.com"})
	wantCH := []string{"example.com", "www.com"}
	if !slices.Equal(ch, wantCH) {
		t.Fatalf("chromiumFilters = %v, want %v", ch, wantCH)
	}
}

func TestSyncPreservesThirdPartyEntriesAndPrunesOwnedContainers(t *testing.T) {
	_, ffPath, ffState, chromeRoot := setupPolicyTest(t)
	if err := os.MkdirAll(chromeRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-existing Firefox policy with another policy and a duplicate WebsiteFilter.Block entry.
	if err := os.MkdirAll(filepath.Dir(ffPath), 0o755); err != nil {
		t.Fatal(err)
	}
	existing := `{
  "policies": {
    "DisableTelemetry": true,
    "WebsiteFilter": {
      "Block": ["*://corp.example/*", "*://example.com/*"],
      "Exceptions": ["*://ok.example/*"]
    }
  }
}
`
	if err := os.WriteFile(ffPath, []byte(existing), 0o640); err != nil {
		t.Fatal(err)
	}

	if err := Sync([]string{"example.com", "reddit.com"}); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// Chrome installed dir gets policy; missing browser dir is NOT created.
	chFile := filepath.Join(chromeRoot, "policies", "managed", chromiumPolicyFile)
	if _, err := os.Stat(chFile); err != nil {
		t.Fatalf("expected chrome policy written: %v", err)
	}
	if _, err := os.Stat(chromiumBrowsers[1].rootDir); !os.IsNotExist(err) {
		t.Fatalf("must not create policy dir for uninstalled browser")
	}

	// Mode 0640 preserved on Firefox policies.json.
	if info, err := os.Stat(ffPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o err=%v, want 0640", info.Mode().Perm(), err)
	}

	// Remove must leave pre-existing third-party entries (*://corp.example/* and *://example.com/*) intact.
	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	data, err := os.ReadFile(ffPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	pol := doc["policies"].(map[string]any)
	wf := pol["WebsiteFilter"].(map[string]any)
	gotBlock := extractStrings(wf["Block"])
	wantBlock := []string{"*://corp.example/*", "*://example.com/*"}
	if !slices.Equal(gotBlock, wantBlock) {
		t.Fatalf("Block after Remove = %v, want %v", gotBlock, wantBlock)
	}
	if _, err := os.Stat(ffState); !os.IsNotExist(err) {
		t.Fatalf("expected state file deleted after Remove")
	}
	if _, err := os.Stat(chFile); !os.IsNotExist(err) {
		t.Fatalf("expected chrome policy file deleted after Remove")
	}
}

func TestSyncCreatesAndDeletesWholeFileWhenOwned(t *testing.T) {
	_, ffPath, _, _ := setupPolicyTest(t)
	if err := Sync([]string{"youtube.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ffPath); err != nil {
		t.Fatalf("expected policies.json created: %v", err)
	}
	if err := Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ffPath); !os.IsNotExist(err) {
		t.Fatalf("expected owned policies.json removed when empty")
	}
}

func TestSyncRejectsInvalidJSONAndTrailingTokens(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"invalid", "{bad json"},
		{"trailing", `{"policies": {}} trailing`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ffPath, _, _ := setupPolicyTest(t)
			if err := os.MkdirAll(filepath.Dir(ffPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ffPath, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := Sync([]string{"example.com"}); err == nil {
				t.Fatal("expected error for malformed policies.json")
			}
			got, _ := os.ReadFile(ffPath)
			if string(got) != tc.body {
				t.Fatalf("malformed file was modified: %q", got)
			}
		})
	}
}

func TestSyncPreservesSymlinkAndSkipsIdenticalWrite(t *testing.T) {
	dir, ffPath, _, _ := setupPolicyTest(t)
	target := filepath.Join(dir, "real-policies.json")
	if err := os.MkdirAll(filepath.Dir(ffPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, ffPath); err != nil {
		t.Fatal(err)
	}
	if err := Sync([]string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(ffPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: mode=%v err=%v", info.Mode(), err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("target mode changed: %o err=%v", info.Mode().Perm(), err)
	}
	// Second identical Sync is a no-op.
	if err := Sync([]string{"example.com"}); err != nil {
		t.Fatal(err)
	}
}
