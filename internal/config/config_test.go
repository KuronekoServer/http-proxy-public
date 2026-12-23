// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExample(t *testing.T) {
	c, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Limits.PerDestBandwidth != 8<<20 || c.Server.ForwardedFor != "on" || !c.ACL.DenyPrivateDestinations {
		t.Fatal(c)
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
