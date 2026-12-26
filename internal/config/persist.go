package config

// Input validation for names accepted over the socket protocol. Runtime
// commands (-block, -block-app, -add-keyword) apply their changes in memory
// only; nothing here writes the config file, so the installed config
// (/etc/glocker/config.yaml) stays the single source of truth.

import (
	"fmt"
	"net/url"
	"strings"
)

// NormalizeHost strips surrounding whitespace, URL schemes, userinfo, paths,
// queries, fragments, ports, and trailing dots, returning a lowercased host.
// It is idempotent for valid hostnames and URLs.
func NormalizeHost(input string) string {
	s := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(input), ". \t\r\n"))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else if !strings.ContainsAny(s, " \t\r\n") && strings.ContainsAny(s, "/?#:@") {
		if u, err := url.Parse("https://" + s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	return strings.TrimSpace(strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), ". \t\r\n"))
}

// ValidateDomainName checks that a domain name is strict ASCII hostname syntax
// (alphanumeric, dots, hyphens; no underscores, Unicode, whitespace, or '#'),
// at most 253 bytes total, with each label 1..63 bytes and not starting or
// ending with '-'.
func ValidateDomainName(name string) error {
	if name == "" {
		return ErrEmptyDomainName
	}
	if len(name) > 253 {
		return fmt.Errorf("domain name too long: %d characters (max 253)", len(name))
	}
	labelLen := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '.' {
			if labelLen == 0 || name[i-1] == '-' {
				return fmt.Errorf("invalid domain name %q: must contain only alphanumeric characters, dots, and hyphens", name)
			}
			labelLen = 0
			continue
		}
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' {
			return fmt.Errorf("invalid domain name %q: must contain only alphanumeric characters, dots, and hyphens", name)
		}
		if labelLen == 0 && c == '-' {
			return fmt.Errorf("invalid domain name %q: must contain only alphanumeric characters, dots, and hyphens", name)
		}
		labelLen++
		if labelLen > 63 {
			return fmt.Errorf("invalid domain name %q: label exceeds 63 characters", name)
		}
	}
	if labelLen == 0 || name[len(name)-1] == '-' {
		return fmt.Errorf("invalid domain name %q: must contain only alphanumeric characters, dots, and hyphens", name)
	}
	return nil
}

// ValidateProgramName checks that a forbidden-program name is safe to embed in
// the socket protocol (colon/comma are delimiters). Program names are matched as
// a case-insensitive substring against each process's `comm`, so we only need to
// keep out control characters and our delimiters.
func ValidateProgramName(name string) error {
	if name == "" {
		return fmt.Errorf("program name cannot be empty")
	}
	if len(name) > 64 {
		return fmt.Errorf("program name too long: %d characters (max 64)", len(name))
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid program name %q: contains a control character", name)
		}
		if r == ':' || r == ',' {
			return fmt.Errorf("invalid program name %q: ':' and ',' are not allowed", name)
		}
	}
	return nil
}
