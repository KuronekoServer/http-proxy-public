// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAutoBanConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	load := func(fields string) (*Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte("autoban: {"+fields+"}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	c, err := load("violations: 7, window: 2m, ban_duration: 3h")
	if err != nil {
		t.Fatal(err)
	}
	a := c.AutoBan
	if a.Violations != 7 || a.LoginAttempts != 0 || a.DestAttempts != 0 || a.ScanFailures != 0 ||
		len(a.TrapDomains)+len(a.LoginPaths) != 0 || a.MaxBanDuration.Duration != 0 ||
		a.LoginWindow.Duration != 10*time.Minute || a.DestWindow.Duration != time.Minute || a.ScanWindow.Duration != 10*time.Minute {
		t.Fatal(a)
	}
	for _, fields := range []string{
		"violations: -1", "violations: 2, window: 0", "ban_duration: -1h",
		"login_attempts: -1", "dest_attempts: -1", "scan_failures: -1", "scan_failures: 1025",
		"login_attempts: 2, login_window: 0", "dest_attempts: 2, dest_window: -1m", "scan_failures: 2, scan_window: 0",
		"max_ban_duration: -1m", "max_ban_duration: 59m", "login_paths: ['']", "login_paths: [a/b]",
	} {
		if _, err := load(fields); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
	for _, fields := range []string{"max_ban_duration: 0", "max_ban_duration: 1h", "ban_duration: 0, max_ban_duration: 1h", "scan_failures: 0, scan_window: 0", "violations: 0, window: 0"} {
		if _, err := load(fields); err != nil {
			t.Error(err)
		}
	}
}
