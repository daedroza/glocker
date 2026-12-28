package install

import (
	"path/filepath"
	"testing"
)

func chromeDirs(t *testing.T) []string {
	root := t.TempDir()
	return []string{filepath.Join(root, "chrome", "managed"), filepath.Join(root, "chromium", "managed")}
}

func TestChromePolicies_RemoveOnlyGlockerFile(t *testing.T) {
	dirs := chromeDirs(t)
	other := filepath.Join(dirs[1], "corp.json")
	writePolicies(t, other, `{"HomepageLocation": "https://intranet"}`)
	for _, d := range dirs {
		writePolicies(t, filepath.Join(d, chromePolicyFile), `{"DnsOverHttpsMode": "off"}`)
	}

	if err := removeChromePolicies(dirs); err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if fileExists(filepath.Join(d, chromePolicyFile)) {
			t.Errorf("%s: glocker.json not removed", d)
		}
	}
	if !fileExists(other) {
		t.Error("another policy file was removed")
	}
	// Uninstalling again or against missing dirs is a no-op.
	missing := filepath.Join(t.TempDir(), "absent")
	if err := removeChromePolicies(append(dirs, missing)); err != nil {
		t.Errorf("second uninstall: %v", err)
	}
}
