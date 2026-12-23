// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExample(t *testing.T) {
	c, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Limits.PerIPLogPerDay != 128<<20 || Default().Limits.PerIPLogPerDay != 128<<20 ||
		c.Limits.PerDestBandwidth != 8<<20 || c.Server.ForwardedFor != "on" || !c.ACL.DenyPrivateDestinations {
		t.Fatal(c)
	}
}

func TestLogQuotaSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for value, want := range map[string]ByteSize{"0": 0, "4KB": 4096, "-1": -1} {
		if err := os.WriteFile(path, []byte("limits: {per_ip_log_per_day: "+value+"}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if (err != nil) != (want < 0) || err == nil && c.Limits.PerIPLogPerDay != want {
			t.Fatal(value, c, err)
		}
	}
}

func TestLogCompress(t *testing.T) {
	if Default().Log.Compress {
		t.Fatal("compression must be opt-in")
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("log: {compress: true}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || !c.Log.Compress {
		t.Fatal(c, err)
	}
}

func TestInvalid(t *testing.T) {
	for _, yaml := range []string{"server: {visible_hostname: 'bad host'}", "limits: {per_ip_bandwidth: 900000000000GB}", "limits: {per_ip_conn_rate: .nan}", "limits: {max_concurrent_streams: 0}", "listen: {http: []}", "listen: {http3: [':8443']}", "acl: {allow_client_cidrs: ['::ffff:127.0.0.1/32']}", "log: {unknown: true}", "{}\n---\n{}"} {
		p := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(p, []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("accepted %s", yaml)
		}
	}
}

func TestPageSettings(t *testing.T) {
	wantName := strings.Repeat("名", 100)
	wantDescription := strings.Repeat("文", 500)
	const termsURL, privacyURL, policyURL = "http://example.org/terms", "https://example.org/privacy", "http://example.org/rules"
	p := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "server:\n  service_name: " + wantName + "\n  service_description: " + wantDescription +
		"\n  terms_url: " + termsURL + "\n  privacy_url: " + privacyURL + "\n  policy_url: " + policyURL + "\n"
	if err := os.WriteFile(p, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.ServiceName != wantName || c.Server.ServiceDescription != wantDescription ||
		c.Server.TermsURL != termsURL || c.Server.PrivacyURL != privacyURL || c.Server.PolicyURL != policyURL {
		t.Fatal("page settings did not load")
	}

	invalidURLs := []string{"/relative", "javascript:alert(1)", "https:///path", "https://user@example.org", "https://example.org/%zz"}
	for _, field := range []struct {
		name   string
		set    func(*Server, string)
		values []string
	}{
		{"service_name", func(s *Server, v string) { s.ServiceName = v }, []string{wantName + "名", "a\nb", "a\x7fb", "\xff"}},
		{"service_description", func(s *Server, v string) { s.ServiceDescription = v }, []string{wantDescription + "文", "a\tb", "a\u0085b", "\xff"}},
		{"terms_url", func(s *Server, v string) { s.TermsURL = v }, invalidURLs},
		{"privacy_url", func(s *Server, v string) { s.PrivacyURL = v }, invalidURLs},
		{"policy_url", func(s *Server, v string) { s.PolicyURL = v }, invalidURLs},
	} {
		t.Run(field.name, func(t *testing.T) {
			for _, value := range field.values {
				invalid := *c
				field.set(&invalid.Server, value)
				if err := invalid.Validate(); err == nil || !strings.HasPrefix(err.Error(), "server."+field.name+":") {
					t.Errorf("validation of %q returned %v", value, err)
				}
			}
		})
	}
}
