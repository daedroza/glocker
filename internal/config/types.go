package config

// Constants used throughout the glocker application
const (
	InstallPath          = "/usr/local/bin/glocker"
	GlocklockInstallPath = "/usr/local/bin/glocklock"
	GlockpeekInstallPath = "/usr/local/bin/glockpeek"
	GlockdocInstallPath  = "/usr/local/bin/glockdoc"
	// LockBackgroundInstallPath is where the default glocklock background image is
	// installed; conf.yaml.sample's violation_tracking.background points here.
	LockBackgroundInstallPath = "/usr/local/share/glocker/lock-background.png"
	HeartbeatCronPath         = "/etc/cron.d/glocker-doc"
	// The glockdoc watchdog's systemd scheduler (preferred over the cron file).
	GlockdocServicePath = "/etc/systemd/system/glockdoc.service"
	GlockdocTimerPath   = "/etc/systemd/system/glockdoc.timer"
	GlockerConfigFile   = "/etc/glocker/config.yaml"
	// GlockerConfDDir holds the generated blocklist files that config.yaml pulls
	// in via `!include conf.d/<file>`. Installed alongside the config.
	GlockerConfDDir = "/etc/glocker/conf.d"
	// ConfigBackupDir holds dated copies of the installed config, taken by
	// -install before it converts or replaces it.
	ConfigBackupDir = "/var/lib/glocker/config-backups"
	// ConfigChecksumFile records the config as -install itself last wrote it, so a
	// later install can tell whether it was edited since. An install that keeps a
	// user-edited config leaves this alone — it wrote nothing to record.
	ConfigChecksumFile = "/var/lib/glocker/config.sha256"

	// DefaultGlockpeekURL is where the syncer ships records when Sync.GlockpeekURL
	// is unset — the local glockpeek on its default port.
	DefaultGlockpeekURL = "http://127.0.0.1:4317"
	// DefaultEncryptKeyFile is where the agent reads the master key (base64 of 32
	// bytes) when sync.encrypt is on and sync.encrypt_key_file is unset. Root-only;
	// see docs/e2e-design.md.
	DefaultEncryptKeyFile = "/etc/glocker/e2e.key"
	// DefaultSyncIntervalSeconds is the incremental sync cadence default.
	DefaultSyncIntervalSeconds = 300
	HostsMarkerStart           = "### GLOCKER START ###"
	HostsMarkerEnd             = "### GLOCKER END ###"
	SudoersPath                = "/etc/sudoers"
	SudoersBackup              = "/etc/sudoers.glocker.backup"
	SudoersMarker              = "# GLOCKER-MANAGED"
	SystemdFile                = "./extras/glocker.service"
	GlockerSock                = "/var/glocker/glocker.sock" // root:glocker socket; group members may use it
	EmailCooldownMinutes       = 15                          // Minimum time between emails for the same event type
)

// TimeWindow represents a time-based blocking window with specific days.
type TimeWindow struct {
	Start string   `yaml:"start"` // HH:MM format
	End   string   `yaml:"end"`   // HH:MM format
	Days  []string `yaml:"days"`  // Mon, Tue, Wed, Thu, Fri, Sat, Sun
}

// Domain represents a domain to be blocked with its blocking rules.
// BlockWindows names the semantic explicitly: the domain is BLOCKED during
// these windows (and accessible outside them). An empty list means always
// blocked.
type Domain struct {
	Name         string       `yaml:"name"`
	BlockWindows []TimeWindow `yaml:"block_windows,omitempty"`
	LogBlocking  bool         `yaml:"log_blocking,omitempty"`
	Unblockable  bool         `yaml:"unblockable,omitempty"` // Set to true to allow temporary unblocking (default: false = permanent)
}

// SudoersConfig controls sudo access restrictions.
type SudoersConfig struct {
	AllowedSudoersLine string       `yaml:"allowed_sudoers_line"`
	BlockedSudoersLine string       `yaml:"blocked_sudoers_line"`
	AllowWindows       []TimeWindow `yaml:"allow_windows,omitempty"` // legacy, kept for v1 config compatibility
}

// MailConfig configures outbound transactional email (Mailgun-backed) — used by
// glockpeek for account-verification mail. Disabled unless Enabled with a domain
// + api key; From defaults to noreply@<domain>. Unlike the daemon's legacy
// accountability mail, the domain here is configurable (not hardcoded).
type MailConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Domain   string `yaml:"domain"` // Mailgun sending domain, e.g. mg.glockerapp.com
	APIKey   string `yaml:"api_key"`
	From     string `yaml:"from"`      // e.g. noreply@mg.glockerapp.com
	FromName string `yaml:"from_name"` // sender display name (default "Glocker")
	Region   string `yaml:"region"`    // "us" (default) or "eu"
}

// DomainsConfig groups everything about domain blocking: the hosts file, the
// browsers to close on a block, the nudge run when a blocked domain is loaded,
// the temporary-unblock rules, and the block list itself. Participation in a
// focus session is controlled by FocusConfig.Domains.
type DomainsConfig struct {
	HostsPath   string   `yaml:"hosts_path"`
	KillOnBlock []string `yaml:"kill_on_block,omitempty"` // browsers killed on `glocker -block` to flush their DNS cache
	// BlockedAccessCommand runs when you actually load a blocked domain (an
	// audible/visual nudge). Empty = none. Was the old top-level web_tracking.command.
	BlockedAccessCommand string           `yaml:"blocked_access_command"`
	Unblocking           UnblockingConfig `yaml:"unblocking"`
	List                 []Domain         `yaml:"list"`
}

// ContentConfig groups browser-extension content monitoring: logging the
// extension's violation reports, and the keyword lists it watches for.
type ContentConfig struct {
	Monitoring ContentMonitoringConfig `yaml:"monitoring"`
	Keywords   ExtensionKeywordsConfig `yaml:"keywords"`
}

// PanicConfig is panic mode (`glocker -panic`): an emergency self-imposed offline
// lockdown that suspends the machine for Duration minutes, re-suspending on an
// early wake. When disabled, `glocker -panic` is refused.
type PanicConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Command  string `yaml:"command"`
	Duration int    `yaml:"duration"` // minutes to stay suspended (0 → 30)
}

// CurrentConfigVersion is the config format this build reads. Bump it only for
// a change an older config can't load as-is (a rename, removal or change of
// meaning), and add the matching step to internal/editor/migrate.go. New keys
// are optional with a default and don't bump it.
const CurrentConfigVersion = 2

// LogDir holds all of glocker's runtime log files (mutable state → /var).
const LogDir = "/var/log/glocker"

// HostsBackupPath holds a copy of the original (pre-glocker) /etc/hosts, taken
// once at first enforcement, so uninstall can restore it even if the in-file
// markers are ever lost. A var (not const) so tests can redirect it.
var HostsBackupPath = "/var/lib/glocker/hosts.orig"

// Default log-file paths, used when the matching config field is unset. Defined
// once here; reports / web / syncer / install all reference these.
const (
	DefaultUnblocksLogFile  = LogDir + "/unblocks.log"
	DefaultReportsLogFile   = LogDir + "/reports.log"
	DefaultLifecycleLogFile = LogDir + "/lifecycle.log"
	DefaultUsageLogFile     = LogDir + "/usage.jsonl"
	DefaultHeartbeatLogFile = LogDir + "/heartbeat.jsonl"
)

// DefaultUsageInterval is the usage-monitor sampling cadence (seconds).
const DefaultUsageInterval = 60

// PlaceholderUser is the stub value shipped in conf.yaml.sample for the top-level
// `user` field. ValidateConfig rejects it (installing unchanged would target a
// nonexistent user) and `glocker -init` substitutes the real login for it.
const PlaceholderUser = "yourusername"

// UsageMonitorConfig controls the arbtt-style desktop usage tracker: it samples
// the focused window (class + title) and idle time to a JSONL log, which the
// /stats dashboard reads and categorizes. Runs only when Enabled.
type UsageMonitorConfig struct {
	Enabled bool `yaml:"enabled"`
	// LogFile is the JSONL sample log (default DefaultUsageLogFile).
	LogFile string `yaml:"log_file"`
	// IntervalSeconds between samples (default DefaultUsageInterval).
	IntervalSeconds int `yaml:"interval_seconds"`
	// Display is the X display to sample, e.g. ":0"; empty uses $DISPLAY. The
	// daemon runs as root, so this (and XAuthority) usually must be set to reach
	// the user's session.
	Display string `yaml:"display"`
	// XAuthority is the path to the user's X authority cookie (optional).
	XAuthority string `yaml:"xauthority"`
	// DBusAddress overrides the Wayland session-bus address. Empty derives it
	// from the top-level `user` (unix:path=/run/user/<uid>/bus); if that's also
	// empty, the environment is used.
	DBusAddress string `yaml:"dbus_address"`
}

// ContentMonitoringConfig controls content/keyword monitoring via browser extension.
type ContentMonitoringConfig struct {
	Enabled bool   `yaml:"enabled"`
	LogFile string `yaml:"log_file"`
}

// ExtensionKeywordsConfig defines keywords for browser extension monitoring.
type ExtensionKeywordsConfig struct {
	URLKeywords     []string `yaml:"url_keywords"`
	ContentKeywords []string `yaml:"content_keywords"`
	Whitelist       []string `yaml:"whitelist"`
}

// ViolationTrackingConfig controls violation threshold tracking and enforcement.
// Participation in a focus session is controlled by FocusConfig.ViolationTracking.
type ViolationTrackingConfig struct {
	MaxViolations     int    `yaml:"max_violations"`
	TimeWindowMinutes int    `yaml:"time_window_minutes"`
	Command           string `yaml:"command"`
	LockDuration      string `yaml:"lock_duration"` // Duration for screen lock (e.g., "1m", "5m")
	Background        string `yaml:"background"`    // Path to PNG/JPG background image (X11 backend only)
}

// UnblockingConfig controls temporary unblocking behavior.
type UnblockingConfig struct {
	Reasons         []string `yaml:"reasons"`
	LogFile         string   `yaml:"log_file"`
	TempUnblockTime int      `yaml:"temp_unblock_time"` // Minutes
	// MaxPerDay caps how many domain unblocks are granted per local calendar day.
	// 0 (the default) means unlimited. Enforcement counts entries recorded in
	// LogFile today, so LogFile must be set for the cap to survive a daemon restart.
	MaxPerDay int `yaml:"max_per_day"`
}

// LifecycleConfig controls install/uninstall logging behavior.
type LifecycleConfig struct {
	LogFile string   `yaml:"log_file"`
	Reasons []string `yaml:"reasons"`
}

// FocusConfig selects which blockers participate when a focus session is active.
// While focus is idle or paused, none of these blockers run.
type FocusConfig struct {
	Domains           bool `yaml:"domains"`
	Programs          bool `yaml:"programs"`
	Sudoers           bool `yaml:"sudoers"`
	ViolationTracking bool `yaml:"violation_tracking"`
	BrowserPolicies   bool `yaml:"browser_policies"`
}

// MindfulTier overrides base mindful typing-challenge parameters for one
// action. Zero fields inherit from MindfulConfig.
type MindfulTier struct {
	IntervalMs   int      `yaml:"interval_ms,omitempty"`
	DeadlineMs   int      `yaml:"deadline_ms,omitempty"`
	GraceMs      int      `yaml:"grace_ms,omitempty"`
	Lines        int      `yaml:"lines,omitempty"`
	Sentences    []string `yaml:"sentences,omitempty"`
	RecencyHours int      `yaml:"recency_hours,omitempty"`
	RecentLines  int      `yaml:"recent_lines,omitempty"`
}

// ResolvedMindful holds fully defaulted parameters for one mindful gate run.
type ResolvedMindful struct {
	Enabled      bool
	IntervalMs   int
	DeadlineMs   int
	GraceMs      int
	Lines        int
	Sentences    []string
	RecencyHours int
	RecentLines  int
}

// MindfulConfig is the shared typing-challenge configuration for uninstall,
// timed pause, and hard (permanent) pause.
type MindfulConfig struct {
	Enabled      bool        `yaml:"enabled"`
	IntervalMs   int         `yaml:"interval_ms"`         // per-character reveal cadence
	DeadlineMs   int         `yaml:"deadline_ms"`         // grace after a char is revealed before a miss resets
	GraceMs      int         `yaml:"grace_ms"`            // pause before the first character is revealed
	Lines        int         `yaml:"lines"`               // base sentences chained into one target (friction tier)
	Sentences    []string    `yaml:"sentences,omitempty"` // optional custom sentence pool (empty = built-in pool)
	RecencyHours int         `yaml:"recency_hours"`       // lookback window; 0 disables escalation
	RecentLines  int         `yaml:"recent_lines"`        // sentences to chain on a repeat (0 = no escalation)
	Uninstall    MindfulTier `yaml:"uninstall,omitempty"`
	Pause        MindfulTier `yaml:"pause,omitempty"`
	HardPause    MindfulTier `yaml:"hard_pause,omitempty"`
}

// Mindful tuning defaults.
const (
	DefaultMindfulIntervalMs   = 1000 // per-character reveal cadence
	DefaultMindfulDeadlineMs   = 2000 // grace after a char before a miss resets
	DefaultMindfulGraceMs      = 1200 // pause before the first character
	DefaultMindfulLines        = 1    // base sentences per challenge
	DefaultMindfulRecencyHours = 24   // repeat-action lookback window
	DefaultMindfulRecentLines  = 3    // longer challenge on a repeat within the window
)

// WithDefaults fills any unset (zero) base tuning field with its default.
func (m MindfulConfig) WithDefaults() MindfulConfig {
	if m.IntervalMs <= 0 {
		m.IntervalMs = DefaultMindfulIntervalMs
	}
	if m.DeadlineMs <= 0 {
		m.DeadlineMs = DefaultMindfulDeadlineMs
	}
	if m.GraceMs <= 0 {
		m.GraceMs = DefaultMindfulGraceMs
	}
	if m.Lines <= 0 {
		m.Lines = DefaultMindfulLines
	}
	if m.RecencyHours <= 0 {
		m.RecencyHours = DefaultMindfulRecencyHours
	}
	if m.RecentLines <= 0 {
		m.RecentLines = DefaultMindfulRecentLines
	}
	return m
}

// TierFor resolves effective mindful parameters for "uninstall", "pause", or
// "hard_pause". Hard pause defaults to a higher line count than timed pause.
func (m MindfulConfig) TierFor(action string) ResolvedMindful {
	base := m.WithDefaults()
	out := ResolvedMindful{
		Enabled:      base.Enabled,
		IntervalMs:   base.IntervalMs,
		DeadlineMs:   base.DeadlineMs,
		GraceMs:      base.GraceMs,
		Lines:        base.Lines,
		Sentences:    base.Sentences,
		RecencyHours: base.RecencyHours,
		RecentLines:  base.RecentLines,
	}
	var tier MindfulTier
	switch action {
	case "uninstall":
		tier = m.Uninstall
	case "pause":
		tier = m.Pause
	case "hard_pause":
		tier = m.HardPause
		out.Lines = max(out.Lines*2, 2)
		out.RecentLines = max(out.RecentLines, 4)
	}
	if tier.IntervalMs > 0 {
		out.IntervalMs = tier.IntervalMs
	}
	if tier.DeadlineMs > 0 {
		out.DeadlineMs = tier.DeadlineMs
	}
	if tier.GraceMs > 0 {
		out.GraceMs = tier.GraceMs
	}
	if tier.Lines > 0 {
		out.Lines = tier.Lines
	}
	if len(tier.Sentences) > 0 {
		out.Sentences = tier.Sentences
	}
	if tier.RecencyHours > 0 {
		out.RecencyHours = tier.RecencyHours
	}
	if tier.RecentLines > 0 {
		out.RecentLines = tier.RecentLines
	}
	return out
}

// HeartbeatConfig controls the glockdoc liveness watchdog. It is consumed at
// install time to schedule it — a systemd timer, or a root cron job where that
// fails (internal/install). The glockdoc binary itself takes its parameters from
// CLI flags baked into the scheduled command line,
// so it never reads the config file — which matters because the config is
// removed on uninstall, exactly when we still want the watchdog recording.
type HeartbeatConfig struct {
	Enabled         bool   `yaml:"enabled"`
	IntervalMinutes int    `yaml:"interval_minutes"` // run cadence (0 → DefaultHeartbeatIntervalMinutes; see Interval)
	LogFile         string `yaml:"log_file"`         // heartbeat JSONL path (empty → DefaultHeartbeatLogFile)
	TimeoutSeconds  int    `yaml:"timeout_seconds"`  // socket probe timeout (0 → DefaultHeartbeatTimeoutSeconds; see Timeout)
}

// ForbiddenProgram represents a program to be killed during blocking periods.
// KillWindows lists times when the program is KILLED; AllowWindows lists
// times when it is permitted. Precedence at evaluation time:
//   - In any KillWindow → killed.
//   - Else AllowWindows non-empty → killed iff not in any AllowWindow.
//   - Else both empty → always killed (legacy default).
//   - Else (only KillWindows, no match) → allowed.
type ForbiddenProgram struct {
	Name         string       `yaml:"name"`
	KillWindows  []TimeWindow `yaml:"kill_windows"`
	AllowWindows []TimeWindow `yaml:"allow_windows"`
	// Extendible permits a one-hour runtime grant via `glocker -extend`,
	// limited to one grant per rolling 24 hours per program.
	Extendible bool `yaml:"extendible,omitempty"`
}

// ProgramsConfig controls forbidden-program killing.
// Participation in a focus session is controlled by FocusConfig.Programs.
type ProgramsConfig struct {
	CheckInterval int                `yaml:"check_interval_seconds"`
	List          []ForbiddenProgram `yaml:"list"`
}

// Config is the main configuration structure for glocker. It groups the three
// blocking features into their own stanzas (domains, programs, content) and
// keeps the self-contained ones flat.
type Config struct {
	// ConfigVersion is the config's format version (absent = 0). It changes only
	// on a backward-incompatible change; -install converts older configs.
	ConfigVersion int `yaml:"config_version"`

	LogLevel string `yaml:"log_level"`
	// User is the human account this machine belongs to. It's a machine-wide
	// identity used by sudoers (whose sudo to restrict) and the usage monitor
	// (whose desktop session to track), so it lives here rather than in either
	// stanza. Required when sudoers is enabled.
	User string `yaml:"user"`

	// Focus session blocker participation (single source of truth for enabling
	// domains, programs, sudoers, and violation tracking).
	Focus FocusConfig `yaml:"focus"`

	// Blocking mechanisms.
	Domains  DomainsConfig  `yaml:"domains"`
	Programs ProgramsConfig `yaml:"programs"`
	Content  ContentConfig  `yaml:"content"`
	Sudoers  SudoersConfig  `yaml:"sudoers"`

	// Friction gates & accountability.
	Mindful   MindfulConfig   `yaml:"mindful"`
	Lifecycle LifecycleConfig `yaml:"lifecycle"`

	// Accountability & telemetry.
	ViolationTracking ViolationTrackingConfig `yaml:"violation_tracking"`
	UsageMonitor      UsageMonitorConfig      `yaml:"usage_monitor"`
	Heartbeat         HeartbeatConfig         `yaml:"heartbeat"`
	// Sync configures how the agent ships its local /var records to a glockpeek
	// instance. Local-first: recording and enforcement never depend on it, so a
	// glockpeek that's down or unreachable only delays the dashboard, nothing else.
	// glockpeek's own server settings (mode, listen, database, mail, …) live in a
	// separate file (see GlockpeekConfig / GlockpeekConfigFile).
	Sync SyncConfig `yaml:"sync"`

	// Accountability configures glockpeek's accountability emails (a buddy digest +
	// went-dark / high-violation alerts). Authored here for consistency with the
	// rest of the config, but ACTED ON BY GLOCKPEEK — the agent sends no mail. The
	// stanza rides the config sync to the server in cleartext (buddy addresses and
	// cadence are routing metadata the server must see, like the account's own
	// email) and glockpeek's scheduler sends.
	Accountability AccountabilityConfig `yaml:"accountability"`

	// Panic mode.
	Panic PanicConfig `yaml:"panic"`
}

// AccountabilityConfig drives glockpeek's accountability emails. glockpeek is the
// sender (the agent holds no Mailgun key); this is synced cleartext so the server
// can read whom and how often to email. Content is counts + liveness only — the
// server can't read encrypted record content, so it can't say *what* was
// accessed; buddy-readable content is a separate multi-recipient feature.
type AccountabilityConfig struct {
	Enabled bool `yaml:"enabled"`
	// BuddyEmails receive the digest + alerts. From is always glockpeek's
	// configured sender (glockerapp.com).
	BuddyEmails []string `yaml:"buddy_emails"`
	// DigestEveryHours is the rolling-summary cadence (typically 3, 6, 12, or 24).
	// 0 disables the periodic digest; alerts below can still fire.
	DigestEveryHours int `yaml:"digest_every_hours"`
	// DigestWhenQuiet sends the digest even when nothing happened in the window
	// (an "all clear" liveness ping) rather than skipping empty windows.
	DigestWhenQuiet bool `yaml:"digest_when_quiet"`
	// Alerts fire immediately, not held for the next digest.
	Alerts AccountabilityAlertsConfig `yaml:"alerts"`
}

// AccountabilityAlertsConfig are the immediate accountability alerts.
type AccountabilityAlertsConfig struct {
	// WentDark emails when the agent is uninstalled or its heartbeat gaps during
	// committed use — the dead-man's switch (only glockpeek can send it; a killed
	// agent can't).
	WentDark bool `yaml:"went_dark"`
	// HighViolations emails once a digest window crosses this many violations.
	// 0 disables it.
	HighViolations int `yaml:"high_violations"`
}

// SyncConfig controls the glocker->glockpeek syncer. The agent keeps recording
// to /var files as the source of truth; the syncer periodically pushes new
// records to glockpeek's ingest API (one-shot backfill at startup, then
// incremental). Idempotent, so it never loses or double-counts across retries.
type SyncConfig struct {
	Enabled bool `yaml:"enabled"`
	// GlockpeekURL is the base URL of the glockpeek instance
	// (default DefaultGlockpeekURL). Point it at a remote host to sync off-box.
	GlockpeekURL string `yaml:"glockpeek_url"`
	// Token is the ingest bearer token; required only when the target glockpeek
	// is in hosted mode. Empty for a local instance (open ingest).
	Token string `yaml:"token"`
	// IntervalSeconds is the incremental sync cadence (default
	// DefaultSyncIntervalSeconds).
	IntervalSeconds int `yaml:"interval_seconds"`
	// Encrypt is COMPULSORY when sync is enabled: you must state it explicitly —
	// true (encrypt each record's sensitive fields before upload, so a hosted
	// glockpeek only ever stores ciphertext; required for a hosted target) or false
	// (plaintext, only sensible for a local/loopback glockpeek with no untrusted
	// operator). It's a pointer so an omitted key is detectable and rejected by the
	// validator, rather than silently defaulting to plaintext and leaking content
	// to a hosted server. Use Encryption() to read it safely.
	Encrypt *bool `yaml:"encrypt"`
	// EncryptKeyFile is the master-key path; optional, defaults to
	// DefaultEncryptKeyFile when unset. Read only when Encrypt is true. Use
	// KeyFile() to read it with the default applied.
	EncryptKeyFile string `yaml:"encrypt_key_file"`
}

// Encryption reports whether the syncer should encrypt records before upload. It
// is nil-safe: an unset Encrypt reads as false (the validator rejects an unset
// Encrypt when sync is enabled, so in practice it's always explicit here).
func (s SyncConfig) Encryption() bool { return s.Encrypt != nil && *s.Encrypt }

// KeyFile resolves the master-key path, applying DefaultEncryptKeyFile when the
// config leaves EncryptKeyFile unset.
func (s SyncConfig) KeyFile() string {
	if s.EncryptKeyFile != "" {
		return s.EncryptKeyFile
	}
	return DefaultEncryptKeyFile
}

// DatabaseConfig selects glockpeek's DB backend. The abstraction is GORM, so
// switching from sqlite to postgres is just a driver + DSN change here — no
// query rewrites. Consumed by the standalone glockpeek process, not the daemon.
type DatabaseConfig struct {
	// Driver is "sqlite" (default) or "postgres".
	Driver string `yaml:"driver"`
	// DSN is the data source. For sqlite it's a file path
	// (default DefaultDatabaseDSN); for postgres a libpq/pgx connection string.
	DSN string `yaml:"dsn"`
	// Connection-pool bounds (postgres). Zero = a sensible per-driver default.
	// Cap MaxOpenConns so a traffic burst can't exhaust a managed Postgres's
	// connection limit; with N app nodes keep N*MaxOpenConns under that limit
	// (or front the DB with a PgBouncer pool).
	MaxOpenConns           int `yaml:"max_open_conns"`
	MaxIdleConns           int `yaml:"max_idle_conns"`
	ConnMaxLifetimeMinutes int `yaml:"conn_max_lifetime_minutes"`
}
