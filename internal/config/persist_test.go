package config

import (
	"strings"
	"testing"
)

func TestValidateDomainName(t *testing.T) {
	tests := []struct {
		name    string
		domain  string
		wantErr bool
	}{
		{"valid simple", "example.com", false},
		{"valid subdomain", "www.example.com", false},
		{"valid with hyphen", "my-site.example.com", false},
		{"valid single label", "localhost", false},
		{"valid 63-byte label", strings.Repeat("a", 63) + ".com", false},
		{"empty", "", true},
		{"too long", strings.Repeat("a", 254), true},
		{"label too long", strings.Repeat("a", 64) + ".com", true},
		{"trailing dot", "example.com.", true},
		{"leading dot", ".example.com", true},
		{"empty label", "example..com", true},
		{"has hash", "example.com#comment", true},
		{"has space", "example .com", true},
		{"has newline", "example.com\nevil: true", true},
		{"has colon", "example.com:8080", true},
		{"has slash", "example.com/path", true},
		{"starts with hyphen", "-example.com", true},
		{"ends with hyphen", "example-.com", true},
		{"has underscore", "ex_ample.com", true},
		{"has unicode", "exämple.com", true},
		{"yaml injection attempt", "evil.com}\ndomains: []", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateDomainName(tt.domain)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateDomainName(%q) error = %v, wantErr %v", tt.domain, err, tt.wantErr)
			}
		})
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://Example.COM/foo?bar=1#baz", "example.com"},
		{"http://sub.example.com:8080/path", "sub.example.com"},
		{"example.com.", "example.com"},
		{"  EXAMPLE.COM/login  ", "example.com"},
		{"0 .", "0"},
		{"0:.", "0"},
		{"", ""},
		{"   ", ""},
	}
	for _, tt := range tests {
		got := NormalizeHost(tt.in)
		if got != tt.want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if again := NormalizeHost(got); again != got {
			t.Errorf("NormalizeHost not idempotent: %q -> %q -> %q", tt.in, got, again)
		}
	}
}

func FuzzNormalizeHostIsIdempotent(f *testing.F) {
	for _, seed := range []string{
		"",
		"example.com",
		"https://Example.COM:443/path?a=b#c",
		"example.com.",
		"invalid host\n127.0.0.1 evil",
		strings.Repeat("a", 70) + ".com",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		once := NormalizeHost(s)
		twice := NormalizeHost(once)
		if once != twice {
			t.Fatalf("NormalizeHost not idempotent: %q -> %q -> %q", s, once, twice)
		}
	})
}

func TestValidateProgramName(t *testing.T) {
	tests := []struct {
		name    string
		program string
		wantErr bool
	}{
		{"valid simple", "steam", false},
		{"valid with dash", "mullvad-browser", false},
		{"valid binary basename", "FTL.amd64", false},
		{"empty", "", true},
		{"too long", strings.Repeat("a", 65), true},
		{"has colon", "fire:fox", true},
		{"has comma", "firefox,steam", true},
		{"has newline", "firefox\nevil: true", true},
		{"has tab", "fire\tfox", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateProgramName(tt.program)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateProgramName(%q) error = %v, wantErr %v", tt.program, err, tt.wantErr)
			}
		})
	}
}
