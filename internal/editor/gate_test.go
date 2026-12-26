package editor

import (
	"gopkg.in/yaml.v3"
	"strings"
	"testing"
	"time"
)

func TestGateBanner(t *testing.T) {
	now := time.Date(2024, 1, 1, 10, 0, 0, 0, time.Local)
	d := &Doc{Main: &File{Root: mustParse(t, "focus:\n  sudoers: true\n")}}
	if got := gateBanner(d, now, true); !got.alert || !strings.Contains(got.text, "sudo blocked during focus") {
		t.Errorf("banner = %+v", got)
	}
	dOff := &Doc{Main: &File{Root: mustParse(t, "focus:\n  sudoers: false\n")}}
	if got := gateBanner(dOff, now, false); got.alert || !strings.Contains(got.text, "sudo control off") {
		t.Errorf("banner = %+v", got)
	}
}

func mustParse(t *testing.T, s string) *yaml.Node {
	t.Helper()
	var n yaml.Node
	must(t, yaml.Unmarshal([]byte(s), &n))
	return &n
}
