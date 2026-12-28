// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConsentConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	load := func(yaml string) (*Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	c, err := load("{}")
	if err != nil {
		t.Fatal(err)
	}
	a := c.Consent
	if a.Enabled || a.Duration.Duration != 24*time.Hour || a.Difficulty != 18 || a.StateFile != "consents.json" || a.TermsVersion != "" || len(a.ExemptCIDRs) > 0 {
		t.Fatal(a)
	}
	for _, field := range []string{"duration: 0", "duration: -1s", "difficulty: -1", "difficulty: 25", "terms_version: a/b", "terms_version: 日本語", "terms_version: " + strings.Repeat("x", 33), "exempt_cidrs: [bad]", "state_file: ./bans.json"} {
		if _, err := load("consent: {enabled: true, " + field + "}"); err == nil || !strings.Contains(err.Error(), "consent.") {
			t.Errorf("%s: %v", field, err)
		}
	}
	for _, field := range []string{"difficulty: 0", "difficulty: 24", "terms_version: v1.0_A-b", "exempt_cidrs: [192.0.2.1]", "state_file: ''"} {
		if _, err := load("consent: {enabled: true, " + field + "}"); err != nil {
			t.Error(err)
		}
	}
	const socks = "listen: {http: [], socks5: [':1080']}\nconsent: {enabled: true}\n"
	if _, err := load(socks); err == nil || !strings.Contains(err.Error(), "consent.enabled") {
		t.Fatal(err)
	}
	if _, err := load(socks + "tls: {cert_file: cert.pem, key_file: key.pem}"); err != nil {
		t.Fatal(err)
	}
}
