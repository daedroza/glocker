package config

import (
	"errors"
	"fmt"
)

// Common validation errors
var (
	ErrEmptyDomainName  = errors.New("domain name cannot be empty")
	ErrEmptyProgramName = errors.New("forbidden program name cannot be empty")
)

// ValidateConfig validates the entire configuration structure.
// Returns an error if any configuration field is invalid or missing required values.
func ValidateConfig(config *Config) error {
	// The sample ships `user: "yourusername"` as a stub. Installing with it
	// unchanged would point sudoers restriction and desktop/usage tracking at a
	// user that doesn't exist — the single most-missed edit — so refuse it outright.
	if config.User == PlaceholderUser {
		return fmt.Errorf("the top-level `user` is still the sample placeholder %q — set it to your Linux login name (try `glocker -init`)", config.User)
	}

	// Validate domains
	for _, domain := range config.Domains.List {
		if domain.Name == "" {
			return ErrEmptyDomainName
		}
	}

	// Validate sudoers config
	if config.Focus.Sudoers {
		if config.User == "" {
			return fmt.Errorf("the top-level `user` cannot be empty when focus.sudoers is enabled")
		}
		if config.Sudoers.AllowedSudoersLine == "" {
			return fmt.Errorf("sudoers.allowed_sudoers_line cannot be empty when focus.sudoers is enabled")
		}
		if config.Sudoers.BlockedSudoersLine == "" {
			return fmt.Errorf("sudoers.blocked_sudoers_line cannot be empty when focus.sudoers is enabled")
		}
	}

	// Validate forbidden programs config
	if config.Focus.Programs {
		for _, program := range config.Programs.List {
			if program.Name == "" {
				return ErrEmptyProgramName
			}
		}
	}

	// Encryption is a deliberate, explicit choice: when sync is enabled you must
	// state sync.encrypt (true or false). Refusing an unset value prevents the
	// footgun of silently shipping plaintext to a hosted glockpeek because the key
	// was forgotten.
	if config.Sync.Enabled && config.Sync.Encrypt == nil {
		return fmt.Errorf("sync.encrypt is required when sync is enabled: set it to true (encrypt records before upload — required for a hosted glockpeek) or false (plaintext — only for a local/loopback glockpeek)")
	}

	return nil
}
