// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
)

func TestLogsCLI(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("log:\n  dir: "+strconv.Quote(dir)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	l, err := accesslog.Open(accesslog.Options{Dir: dir, HashChain: true})
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	l.Log(&accesslog.Record{StartTime: when, EndTime: when.Add(time.Hour), OutPort: 12345, OutIP: "192.0.2.3", ClientIP: "192.0.2.4", Result: "OK"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// Rotate and compress, then query with compression disabled in config.
	synctest.Test(t, func(t *testing.T) {
		l, err := accesslog.Open(accesslog.Options{Dir: dir, HashChain: true, Compress: true})
		if err != nil {
			t.Fatal(err)
		}
		l.Log(&accesslog.Record{EndTime: when.Add(24 * time.Hour)})
		synctest.Wait()
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	})
	if err := run([]string{"logs", "verify", "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	for format, want := range map[string]string{"csv-en": "out_port", "csv": "当サーバ発信元", "text": "送信元(利用者)", "jsonl": "\"hash\""} {
		out := filepath.Join(dir, "test."+format)
		if err := run([]string{"logs", "export", "--config", cfg, "--out", out, "--format", format, "--from", "2026-12-01 09:10:00", "--to", "2026-12-01T00:11:00Z", "--out-ip", "192.0.2.3", "--client-ip", "192.0.2.0/24", "--out-port", "12345", "--result", "OK"}); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil || !bytes.Contains(b, []byte(want)) || !bytes.Contains(b, []byte("12345")) {
			t.Fatal(err, string(b))
		}
	}
	files, err := accesslog.ListFiles(dir)
	if err != nil || len(files) != 2 || filepath.Ext(files[0]) != ".gz" {
		t.Fatal(files, err)
	}
	if err := os.Truncate(files[0], 0); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"logs", "verify", "--config", cfg}); err == nil {
		t.Fatal("failed verification must exit nonzero")
	}
}
