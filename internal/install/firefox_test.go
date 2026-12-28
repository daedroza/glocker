package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func policyPaths(t *testing.T) (policies, state string) {
	dir := t.TempDir()
	return filepath.Join(dir, "etc", "policies.json"), filepath.Join(dir, "var", "firefox-policies.json")
}

func writePolicies(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readPolicies(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]map[string]any
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatalf("invalid JSON written: %v\n%s", err, data)
	}
	return top["policies"]
}

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Uninstall of a recorded install restores prior values and removes glocker's entry.
func TestFirefoxPolicies_UnmergeRestoresPrior(t *testing.T) {
	pol, st := policyPaths(t)
	writePolicies(t, pol, `{"policies": {
		"DisableTelemetry": true,
		"DisablePrivateBrowsing": true,
		"Homepage": {"URL": "https://example.com/?a=1&b=2"},
		"ExtensionSettings": {
			"other@ext": {"installation_mode": "allowed"},
			"glocker@nibrahim.net.in": {"installation_mode": "force_installed"}
		}
	}}`)
	writePolicies(t, st, `{"prior": {"DisablePrivateBrowsing": false}}`)

	if err := unmergeFirefoxPolicies(pol, st); err != nil {
		t.Fatal(err)
	}
	want := decode(t, `{
		"DisableTelemetry": true,
		"DisablePrivateBrowsing": false,
		"Homepage": {"URL": "https://example.com/?a=1&b=2"},
		"ExtensionSettings": {"other@ext": {"installation_mode": "allowed"}}
	}`)
	if got := readPolicies(t, pol); !reflect.DeepEqual(got, want) {
		t.Errorf("after uninstall:\n got %v\nwant %v", got, want)
	}
	if fileExists(st) {
		t.Error("state file should be removed")
	}
}

// Uninstall when glocker created the whole file deletes it cleanly.
func TestFirefoxPolicies_UnmergeDeletesOwnedFile(t *testing.T) {
	pol, st := policyPaths(t)
	writePolicies(t, pol, `{"policies": {
		"ExtensionSettings": {"glocker@nibrahim.net.in": {}},
		"ExtensionUpdate": false,
		"DisablePrivateBrowsing": true
	}}`)
	if err := unmergeFirefoxPolicies(pol, st); err != nil {
		t.Fatal(err)
	}
	if fileExists(pol) || fileExists(st) {
		t.Error("file held only glocker's policies; both should be removed")
	}
}

// Uninstall of a legacy install that kept no state removes glocker's keys.
func TestFirefoxPolicies_LegacyUninstall(t *testing.T) {
	pol, st := policyPaths(t)
	writePolicies(t, pol, `{"policies": {
		"ExtensionSettings": {"glocker@nibrahim.net.in": {}},
		"ExtensionUpdate": false,
		"DisablePrivateBrowsing": true,
		"DisableTelemetry": true
	}}`)
	if err := unmergeFirefoxPolicies(pol, st); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"DisableTelemetry": true}
	if got := readPolicies(t, pol); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// An unparseable file is left untouched rather than overwritten.
func TestFirefoxPolicies_InvalidFileUntouched(t *testing.T) {
	pol, st := policyPaths(t)
	bad := `{"policies": {"DisableTelemetry": true,}}`
	writePolicies(t, pol, bad)

	if err := unmergeFirefoxPolicies(pol, st); err == nil {
		t.Fatal("expected an error for invalid JSON")
	}
	if data, _ := os.ReadFile(pol); string(data) != bad {
		t.Error("invalid file was modified")
	}
}

// Uninstall with the policies file already gone just clears the state.
func TestFirefoxPolicies_UninstallWithoutFile(t *testing.T) {
	pol, st := policyPaths(t)
	writePolicies(t, st, `{"prior": {}}`)
	if err := unmergeFirefoxPolicies(pol, st); err != nil {
		t.Fatal(err)
	}
	if fileExists(st) {
		t.Error("state should be removed")
	}
}
