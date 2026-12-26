package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"glocker/internal/config"
	"glocker/internal/editor"
	"glocker/internal/install"
	"glocker/internal/state"
	"glocker/internal/sudoplan"
)

// runEdit opens the installed config in the editor. Without root it opens
// read-only; with root it refuses while focus is active, reconciles sudo
// takeover/restore outside the alt screen after saving, then restarts glocker.
func runEdit() {
	readOnly := os.Geteuid() != 0
	if !readOnly {
		if err := state.LoadFocus(); err != nil {
			log.Fatalf("cannot read focus state (refusing to edit): %v", err)
		}
		if state.FocusActiveAt(time.Now()) {
			log.Fatalf("focus session is active — run `glocker -pause <duration>` or `glocker -pause permanent` before editing config")
		}
	}

	opts := editor.Options{ReadOnly: readOnly}
	saved, err := editor.RunWithResult(config.GlockerConfigFile, opts)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Fatalf("%s doesn't exist — is glocker installed?", config.GlockerConfigFile)
		}
		if errors.Is(err, fs.ErrPermission) {
			log.Fatalf("can't read %s: run with sudo, or log out and back in if you were just added to the glocker group", config.GlockerConfigFile)
		}
		log.Fatal(err)
	}
	if readOnly || !saved {
		return
	}

	cfg, err := config.LoadFile(config.GlockerConfigFile)
	if err != nil {
		log.Printf("Warning: couldn't reload saved config to reconcile sudo: %v", err)
	} else if cfg.Focus.Sudoers {
		install.TakeOverSudo(cfg)
	} else if sudoplan.Active(sudoplan.Default()) {
		install.RestoreSudo(cfg)
	}

	if err := restartDaemon(); err != nil {
		log.Fatalf("%v", err)
	}
	log.Println("✓ glocker restarted")
}

func restartDaemon() error {
	out, err := exec.Command("systemctl", "restart", "glocker.service").CombinedOutput()
	if err != nil {
		return fmt.Errorf("restarting glocker failed: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
