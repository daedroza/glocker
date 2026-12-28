package install

import (
	"errors"
	"path/filepath"
)

// chromePolicyDirs are the managed-policy dirs of the Chromium-family browsers.
var chromePolicyDirs = []string{
	"/etc/opt/chrome/policies/managed", // Google Chrome
	"/etc/chromium/policies/managed",   // Chromium
	"/etc/brave/policies/managed",      // Brave
	"/etc/opt/edge/policies/managed",   // Microsoft Edge
}

const chromePolicyFile = "glocker.json"

// UninstallChromeExtension removes glocker's legacy extension policy files; the
// browsers then remove the extension.
func UninstallChromeExtension() error {
	return removeChromePolicies(chromePolicyDirs)
}

// removeChromePolicies removes only glocker's file. The dirs stay: some ship with
// the browser package, and empty ones are harmless.
func removeChromePolicies(dirs []string) error {
	var errs []error
	for _, dir := range dirs {
		if err := removeIfExists(filepath.Join(dir, chromePolicyFile)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
