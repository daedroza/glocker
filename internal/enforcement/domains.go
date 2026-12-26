package enforcement

import (
	"log"
	"log/slog"
	"time"

	"glocker/internal/config"
)

// GetDomainsToBlock returns all configured domain names to block during an
// active focus session.
func GetDomainsToBlock(cfg *config.Config, now time.Time) []string {
	blocked := make([]string, 0, len(cfg.Domains.List))
	loggedBlocked := 0

	slog.Debug("Evaluating domains for blocking", "time", now.Format("2006-01-02 15:04:05"), "total_domains", len(cfg.Domains.List))

	for _, domain := range cfg.Domains.List {
		blocked = append(blocked, domain.Name)
		if domain.LogBlocking {
			slog.Debug("Domain marked for blocking", "domain", domain.Name)
			log.Printf("DOMAIN STATUS: %s -> blocked during focus", domain.Name)
			loggedBlocked++
		}
	}

	slog.Debug("Domain blocking evaluation complete",
		"total_blocked", len(blocked),
		"logged_domains_count", loggedBlocked)

	return blocked
}

// GetBlockingReason returns a human-readable string explaining why a domain is blocked.
func GetBlockingReason(cfg *config.Config, domain string, _ time.Time) string {
	for _, configDomain := range cfg.Domains.List {
		if configDomain.Name == domain {
			return "always blocked (focus mode)"
		}
	}

	return "unknown blocking rule"
}
