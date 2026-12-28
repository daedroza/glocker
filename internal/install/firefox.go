package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/renameio/v2"
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Legacy Firefox extension policy paths kept so uninstall cleans up older
// installs without disturbing other system policies.
var (
	firefoxPoliciesPath    = "/etc/firefox/policies/policies.json"
	firefoxPolicyStatePath = "/var/lib/glocker/firefox-policies.json"
)

const firefoxExtensionID = "glocker@nibrahim.net.in"

// firefoxPolicies are the top-level keys older versions merged into policies.json.
var firefoxPolicies = map[string]json.RawMessage{
	"DisablePrivateBrowsing": json.RawMessage(`true`),
}

// firefoxPolicyState is what older installs recorded. Prior holds the value each
// key glocker set had before install; a key missing from it didn't exist and is
// deleted on uninstall. glocker's ExtensionSettings entry is keyed
// "ExtensionSettings/<id>".
type firefoxPolicyState struct {
	Prior map[string]json.RawMessage `json:"prior"`
}

const firefoxEntryKey = "ExtensionSettings/" + firefoxExtensionID

// UninstallFirefoxExtension removes glocker's legacy Firefox extension policies
// (restoring what they replaced) and the XPI file.
func UninstallFirefoxExtension() error {
	// The XPI goes even if the policies can't be unmerged (an unparseable file is
	// left for its owner): a dangling install_url is harmless.
	policyErr := unmergeFirefoxPolicies(firefoxPoliciesPath, firefoxPolicyStatePath)

	// Remove XPI file
	xpiPath := "/usr/local/share/glocker/glocker.xpi"
	if err := os.Remove(xpiPath); err != nil && !os.IsNotExist(err) {
		return errors.Join(policyErr, fmt.Errorf("failed to remove XPI file: %w", err))
	}

	// Remove glocker directory if empty
	glockerDir := "/usr/local/share/glocker"
	if err := os.Remove(glockerDir); err != nil && !os.IsNotExist(err) {
		// Directory might not be empty, that's okay
	}

	return policyErr
}

func unmergeFirefoxPolicies(policiesPath, statePath string) error {
	if !fileExists(policiesPath) {
		return removeIfExists(statePath)
	}
	top, policies, settings, err := readFirefoxPolicies(policiesPath)
	if err != nil {
		return err
	}
	state, err := readFirefoxPolicyState(statePath)
	if err != nil {
		return err
	}
	if state == nil {
		// Installed by a glocker that kept no state: nothing to restore.
		state = &firefoxPolicyState{}
		dropLegacyExtensionUpdate(policies)
	}

	for name := range firefoxPolicies {
		restoreOrDelete(policies, name, state.Prior)
	}
	if v, ok := state.Prior[firefoxEntryKey]; ok {
		settings[firefoxExtensionID] = v
	} else {
		delete(settings, firefoxExtensionID)
	}
	if len(settings) == 0 {
		delete(policies, "ExtensionSettings")
	} else if err := setRaw(policies, "ExtensionSettings", settings); err != nil {
		return err
	}

	if len(policies) == 0 && len(top) == 1 {
		if err := os.Remove(policiesPath); err != nil {
			return fmt.Errorf("remove %s: %w", policiesPath, err)
		}
		os.Remove(filepath.Dir(policiesPath)) // only succeeds if empty
	} else {
		if err := setRaw(top, "policies", policies); err != nil {
			return err
		}
		if err := writeJSONAtomic(policiesPath, top); err != nil {
			return fmt.Errorf("write %s: %w", policiesPath, err)
		}
	}
	return removeIfExists(statePath)
}

// readFirefoxPolicies returns the file's top level, its "policies" object and
// that object's ExtensionSettings, each empty if absent. A file that isn't valid
// policy JSON is an error rather than something to overwrite: it's the machine's.
func readFirefoxPolicies(path string) (top, policies, settings map[string]json.RawMessage, err error) {
	top, policies, settings = map[string]json.RawMessage{}, map[string]json.RawMessage{}, map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return top, policies, settings, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	bad := func(what string, err error) error {
		return fmt.Errorf("%s: %s is not valid JSON (%v); fix or remove it, glocker won't overwrite it", path, what, err)
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, nil, nil, bad("file", err)
	}
	if raw, ok := top["policies"]; ok {
		if err := json.Unmarshal(raw, &policies); err != nil {
			return nil, nil, nil, bad(`"policies"`, err)
		}
	}
	if raw, ok := policies["ExtensionSettings"]; ok {
		if err := json.Unmarshal(raw, &settings); err != nil {
			return nil, nil, nil, bad(`"ExtensionSettings"`, err)
		}
	}
	return top, policies, settings, nil
}

// readFirefoxPolicyState returns nil when install recorded nothing.
func readFirefoxPolicyState(path string) (*firefoxPolicyState, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s firefoxPolicyState
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.Prior == nil {
		s.Prior = map[string]json.RawMessage{}
	}
	return &s, nil
}

// dropLegacyExtensionUpdate removes the global ExtensionUpdate=false that
// glockers before the merge wrote.
func dropLegacyExtensionUpdate(policies map[string]json.RawMessage) {
	if string(policies["ExtensionUpdate"]) == "false" {
		delete(policies, "ExtensionUpdate")
	}
}

func restoreOrDelete(m map[string]json.RawMessage, name string, prior map[string]json.RawMessage) {
	if v, ok := prior[name]; ok {
		m[name] = v
	} else {
		delete(m, name)
	}
}

func setRaw(m map[string]json.RawMessage, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	m[key] = raw
	return nil
}

// writeJSONAtomic writes v indented, via a temp file + rename, so a crash never
// leaves a truncated file behind.
func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	return renameio.WriteFile(path, buf.Bytes(), 0o644)
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
