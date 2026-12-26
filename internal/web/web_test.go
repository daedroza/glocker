package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"glocker/internal/config"
	"glocker/internal/reports"
	"glocker/internal/state"
)

// TestLogBlockedAccessRoundTrips guards the accountability hole where blocked-domain
// hits were counted only in memory and never reached glockpeek: what the web server
// writes for a blocked hit must be exactly what the syncer's parser reads back.
func TestLogBlockedAccessRoundTrips(t *testing.T) {
	tmp, err := os.CreateTemp("", "glocker-block-*.log")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	defer os.Remove(tmp.Name())
	tmp.Close()
	cfg := &config.Config{Content: config.ContentConfig{Monitoring: config.ContentMonitoringConfig{LogFile: tmp.Name()}}}

	if err := LogBlockedAccess(cfg, "reddit.com", "https://reddit.com/r/all"); err != nil {
		t.Fatalf("LogBlockedAccess: %v", err)
	}
	entries, err := reports.ParseReportsLog(tmp.Name())
	if err != nil {
		t.Fatalf("ParseReportsLog: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("want 1 parsed entry, got %d (the line the parser used to reject)", len(entries))
	}
	e := entries[0]
	if e.Type != reports.ReportTypeWebAccess {
		t.Errorf("type = %q, want %q", e.Type, reports.ReportTypeWebAccess)
	}
	if e.Keyword != "reddit.com" || e.Domain != "reddit.com" || e.URL != "https://reddit.com/r/all" {
		t.Errorf("parsed = kw:%q dom:%q url:%q", e.Keyword, e.Domain, e.URL)
	}
}

func TestHandleKeywordsRequest(t *testing.T) {
	cfg := &config.Config{
		Content: config.ContentConfig{
			Monitoring: config.ContentMonitoringConfig{Enabled: true},
			Keywords: config.ExtensionKeywordsConfig{
				URLKeywords:     []string{"gambling", "gaming"},
				ContentKeywords: []string{"adult", "explicit"},
				Whitelist:       []string{"work.com", "news.com"},
			},
		},
	}

	req := httptest.NewRequest("GET", "/keywords", nil)
	w := httptest.NewRecorder()

	HandleKeywordsRequest(cfg, w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	var response map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("Failed to parse JSON response: %v", err)
	}

	urlKeywords := response["url_keywords"].([]interface{})
	if len(urlKeywords) != 2 {
		t.Errorf("Expected 2 URL keywords, got %d", len(urlKeywords))
	}

	// 2 configured entries + the hardcoded hosted dashboard (always whitelisted).
	whitelist := response["whitelist"].([]interface{})
	if len(whitelist) != 3 {
		t.Errorf("Expected 3 whitelist entries (2 configured + hardcoded dashboard), got %d", len(whitelist))
	}
	if whitelist[0] != hostedDashboardDomain {
		t.Errorf("Expected %q to be whitelisted by default, got %v", hostedDashboardDomain, whitelist[0])
	}
}

func TestHandleKeywordsRequest_MethodNotAllowed(t *testing.T) {
	cfg := &config.Config{}
	req := httptest.NewRequest("POST", "/keywords", nil)
	w := httptest.NewRecorder()

	HandleKeywordsRequest(cfg, w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status 405, got %d", w.Code)
	}
}

func TestHandleKeywordsRequest_DisabledReturnsEmptyArrays(t *testing.T) {
	cfg := &config.Config{
		Content: config.ContentConfig{
			Monitoring: config.ContentMonitoringConfig{Enabled: false},
			Keywords: config.ExtensionKeywordsConfig{
				URLKeywords:     []string{"gambling"},
				ContentKeywords: []string{"casino"},
				Whitelist:       []string{"work.com"},
			},
		},
	}

	req := httptest.NewRequest("GET", "/keywords", nil)
	w := httptest.NewRecorder()
	HandleKeywordsRequest(cfg, w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status 200 when disabled, got %d", w.Code)
	}
	var resp struct {
		URLKeywords     []string `json:"url_keywords"`
		ContentKeywords []string `json:"content_keywords"`
		Whitelist       []string `json:"whitelist"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.URLKeywords == nil || len(resp.URLKeywords) != 0 {
		t.Errorf("url_keywords = %#v, want empty non-nil slice", resp.URLKeywords)
	}
	if resp.ContentKeywords == nil || len(resp.ContentKeywords) != 0 {
		t.Errorf("content_keywords = %#v, want empty non-nil slice", resp.ContentKeywords)
	}
	if len(resp.Whitelist) != 2 {
		t.Errorf("whitelist = %v, want 2 entries", resp.Whitelist)
	}
}

func TestHandleWebTrackingRequest_DomainsDisabled(t *testing.T) {
	ClearDomainCache()
	domainCache.mu.Lock()
	domainCache.domains["blocked.example"] = &config.Domain{Name: "blocked.example"}
	domainCache.mu.Unlock()
	t.Cleanup(ClearDomainCache)

	cfg := &config.Config{Focus: config.FocusConfig{Domains: false}}
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "blocked.example"
	w := httptest.NewRecorder()

	HandleWebTrackingRequest(cfg, w, req)

	if w.Code != http.StatusOK || w.Body.String() != "OK" {
		t.Errorf("got %d %q, want 200 OK when domains disabled", w.Code, w.Body.String())
	}
}

func TestHandleWebTrackingRequest_NoStoreOnBlockedRedirect(t *testing.T) {
	dir := t.TempDir()
	origFocus := state.FocusStatePath
	state.FocusStatePath = dir + "/focus.json"
	if _, err := state.StartFocus(time.Now(), time.Hour, false); err != nil {
		t.Fatal(err)
	}
	ClearDomainCache()
	domainCache.mu.Lock()
	domainCache.domains["blocked.example"] = &config.Domain{Name: "blocked.example"}
	domainCache.mu.Unlock()
	t.Cleanup(func() {
		_ = state.ClearFocus()
		state.FocusStatePath = origFocus
		ClearDomainCache()
	})

	cfg := &config.Config{Focus: config.FocusConfig{Domains: true}}
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "blocked.example"
	w := httptest.NewRecorder()
	HandleWebTrackingRequest(cfg, w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}

func TestIsHostBlocked_SubdomainOverridesCachedParent(t *testing.T) {
	dir := t.TempDir()
	origLoad := loadConfigFn
	origFocus := state.FocusStatePath
	loadConfigFn = func() (*config.Config, error) {
		return &config.Config{
			Focus: config.FocusConfig{Domains: true},
			Domains: config.DomainsConfig{List: []config.Domain{
				{Name: "parent.example"},
				{Name: "sub.parent.example"},
				{Name: "sub.neg.example"},
			}},
		}, nil
	}
	state.FocusStatePath = dir + "/focus.json"
	if _, err := state.StartFocus(time.Now(), time.Hour, false); err != nil {
		t.Fatal(err)
	}
	ClearDomainCache()
	domainCache.mu.Lock()
	domainCache.domains["parent.example"] = &config.Domain{Name: "parent.example"}
	domainCache.domains["neg.example"] = nil
	domainCache.mu.Unlock()
	t.Cleanup(func() {
		loadConfigFn = origLoad
		_ = state.ClearFocus()
		state.FocusStatePath = origFocus
		ClearDomainCache()
	})

	if blocked, matched := isHostBlocked("sub.parent.example"); !blocked || matched != "sub.parent.example" {
		t.Errorf("sub.parent.example = (%v, %q), want (true, sub.parent.example)", blocked, matched)
	}
	if blocked, matched := isHostBlocked("sub.neg.example"); !blocked || matched != "sub.neg.example" {
		t.Errorf("sub.neg.example = (%v, %q), want (true, sub.neg.example)", blocked, matched)
	}
}

func TestHandleReportRequest(t *testing.T) {
	// Create temporary log file
	tmpFile, err := os.CreateTemp("", "glocker-reports-*.log")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	cfg := &config.Config{
		Content: config.ContentConfig{Monitoring: config.ContentMonitoringConfig{
			Enabled: true,
			LogFile: tmpFile.Name(),
		}},
		ViolationTracking: config.ViolationTrackingConfig{},
	}

	report := state.ContentReport{
		URL:       "https://example.com/page",
		Domain:    "example.com",
		Trigger:   "url_keyword_match",
		Timestamp: time.Now().UnixMilli(),
	}

	body, _ := json.Marshal(report)
	req := httptest.NewRequest("POST", "/report", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	HandleReportRequest(cfg, w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	// Verify log file was written
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	if !strings.Contains(string(content), "example.com") {
		t.Error("Log file should contain domain name")
	}
}

func TestHandleReportRequest_IgnoresDashboard(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "glocker-reports-*.log")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	cfg := &config.Config{
		Content:           config.ContentConfig{Monitoring: config.ContentMonitoringConfig{Enabled: true, LogFile: tmpFile.Name()}},
		ViolationTracking: config.ViolationTrackingConfig{},
	}

	// A content report for the dashboard itself must be ignored, not logged —
	// /stats displays the very keywords it records.
	report := state.ContentReport{
		URL:       "http://glocker.localhost/stats",
		Domain:    "glocker.localhost",
		Trigger:   "content_keyword_match",
		Timestamp: time.Now().UnixMilli(),
	}
	body, _ := json.Marshal(report)
	req := httptest.NewRequest("POST", "/report", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	HandleReportRequest(cfg, w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}
	content, _ := os.ReadFile(tmpFile.Name())
	if strings.TrimSpace(string(content)) != "" {
		t.Errorf("dashboard report should not be logged, got: %q", content)
	}
}

func TestHandleReportRequest_Disabled(t *testing.T) {
	cfg := &config.Config{
		Content: config.ContentConfig{Monitoring: config.ContentMonitoringConfig{
			Enabled: false,
		}},
	}

	req := httptest.NewRequest("POST", "/report", nil)
	w := httptest.NewRecorder()

	HandleReportRequest(cfg, w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("Expected status 503, got %d", w.Code)
	}
}

func TestHandleBlockedPageRequest(t *testing.T) {
	req := httptest.NewRequest("GET", "/blocked?domain=example.com&matched=example.com", nil)
	w := httptest.NewRecorder()

	HandleBlockedPageRequest(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "example.com") {
		t.Error("Blocked page should contain domain name")
	}

	if !strings.Contains(body, "Site Blocked") {
		t.Error("Blocked page should contain 'Site Blocked' title")
	}

	if !strings.Contains(body, "Glocker") {
		t.Error("Blocked page should mention Glocker")
	}
}

func TestHandleBlockedPageRequest_DefaultValues(t *testing.T) {
	req := httptest.NewRequest("GET", "/blocked", nil)
	w := httptest.NewRecorder()

	HandleBlockedPageRequest(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "this site") {
		t.Error("Should use default domain 'this site'")
	}
}

// The reflected query params must be HTML-escaped — any site can navigate the
// browser to /blocked?reason=<script>… on this local origin (reflected XSS).
func TestHandleBlockedPageRequest_EscapesParams(t *testing.T) {
	q := url.Values{}
	q.Set("domain", "<script>a</script>")
	q.Set("matched", "<b>m</b>")
	q.Set("reason", `"><img src=x onerror=alert(1)>`)
	q.Set("url", "<i>u</i>")
	req := httptest.NewRequest("GET", "/blocked?"+q.Encode(), nil)
	w := httptest.NewRecorder()

	HandleBlockedPageRequest(w, req)

	body := w.Body.String()
	for _, raw := range []string{"<script>a</script>", "<b>m</b>", "<img src=x onerror=", "<i>u</i>"} {
		if strings.Contains(body, raw) {
			t.Errorf("unescaped reflected param in page (XSS): %q", raw)
		}
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("expected the script param to be HTML-escaped")
	}
	if w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/html; charset=utf-8", w.Header().Get("Content-Type"))
	}
}

func TestGetBlockingReason_FocusMode(t *testing.T) {
	cfg := &config.Config{
		Domains: config.DomainsConfig{List: []config.Domain{
			{Name: "example.com"},
		}},
	}

	reason := GetBlockingReason(cfg, "example.com", time.Now())

	if reason != "always blocked (focus mode)" {
		t.Errorf("Expected 'always blocked (focus mode)', got '%s'", reason)
	}
}

func TestLogContentReport(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "glocker-test-*.log")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	cfg := &config.Config{
		Content: config.ContentConfig{Monitoring: config.ContentMonitoringConfig{
			LogFile: tmpFile.Name(),
		}},
	}

	report := &state.ContentReport{
		URL:       "https://example.com/bad",
		Domain:    "example.com",
		Trigger:   "keyword_match",
		Timestamp: time.Now().UnixMilli(),
	}

	err = LogContentReport(cfg, report)
	if err != nil {
		t.Fatalf("LogContentReport failed: %v", err)
	}

	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	logStr := string(content)
	if !strings.Contains(logStr, "keyword_match") {
		t.Error("Log should contain trigger")
	}
	if !strings.Contains(logStr, "example.com") {
		t.Error("Log should contain domain")
	}
}

func TestIsDashboardHost_HostedDashboardAlwaysExempt(t *testing.T) {
	exempt := []string{
		"glockerapp.com", "www.glockerapp.com", "GlockerApp.com", "peek.glockerapp.com",
		"127.0.0.1", "localhost", "glocker.localhost",
	}
	for _, h := range exempt {
		if !isDashboardHost(h) {
			t.Errorf("isDashboardHost(%q) = false, want true (always exempt)", h)
		}
	}
	for _, h := range []string{"glockerapp.com.evil.com", "notglockerapp.com", "example.com"} {
		if isDashboardHost(h) {
			t.Errorf("isDashboardHost(%q) = true, want false", h)
		}
	}
}

func TestEffectiveWhitelist_HardcodesDashboard(t *testing.T) {
	cfg := &config.Config{}
	if wl := effectiveWhitelist(cfg); len(wl) == 0 || wl[0] != hostedDashboardDomain {
		t.Fatalf("effectiveWhitelist should always include %q, got %v", hostedDashboardDomain, wl)
	}
	cfg.Content.Keywords.Whitelist = []string{"example.com"}
	wl := effectiveWhitelist(cfg)
	if len(wl) != 2 || wl[0] != hostedDashboardDomain || wl[1] != "example.com" {
		t.Errorf("effectiveWhitelist = %v, want [%s example.com]", wl, hostedDashboardDomain)
	}
	if len(cfg.Content.Keywords.Whitelist) != 1 {
		t.Errorf("config whitelist was mutated: %v", cfg.Content.Keywords.Whitelist)
	}
}
