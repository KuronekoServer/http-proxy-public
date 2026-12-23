// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package accesslog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestBoundedQueueAndLine(t *testing.T) {
	for _, unit := range []string{"あ", "\xffx", "\x01", "\u2028", "\\\"", "<&>"} {
		large := strings.Repeat(unit, 32768)
		r := &Record{URL: large, DestHost: large, UserAgent: large, Error: large, Method: large,
			ConnID: "client-123", Listener: "https", Proto: "HTTP/2.0", ClientIP: "::1", LocalIP: "::1",
			ClientPort: 50000, LocalPort: 8443, DestIP: "::1", DestPort: 443, OutIP: "::1", OutPort: 60000,
			Status: 403, Result: "DENIED_PORT", BytesDown: 12345, BytesUp: 12345}
		l := &Logger{opt: Options{HashChain: true}, ch: make(chan *Record, 1)}
		estimate := l.Log(r)
		r = <-l.ch
		for _, f := range []struct {
			value string
			max   int
		}{
			{r.URL, 1024}, {r.DestHost, 255}, {r.Method, 32}, {r.UserAgent, 256}, {r.Error, 512},
		} {
			if len(f.value) > f.max || !utf8.ValidString(f.value) ||
				!strings.HasSuffix(f.value, "...[truncated "+strconv.Itoa(len(large))+" bytes]") {
				t.Fatalf("%q: invalid field (%d bytes): %.50q", unit, len(f.value), f.value)
			}
		}
		dir := t.TempDir()
		out, err := Open(Options{Dir: dir, HashChain: true, BufferSize: 1})
		if err != nil {
			t.Fatal(err)
		}
		out.Log(r)
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
		files, err := ListFiles(dir)
		if err != nil {
			t.Fatal(err)
		}
		line, err := os.ReadFile(files[0])
		if err != nil || len(line) >= 4096 || len(line) > estimate || estimate-len(line) > 32 {
			t.Fatalf("%q: line=%d estimate=%d err=%v", unit, len(line), estimate, err)
		}
	}
	if BoundTarget("x\xffy") != "x�y" || BoundTarget(strings.Repeat("&", 1024)) != strings.Repeat("&", 1024) {
		t.Fatal("invalid UTF-8 replacement or premature truncation")
	}
}

func TestMixedLogEncoding(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	old := Record{Seq: 1, Time: at.Format(TimeLayout), Start: at.Format(TimeLayout), URL: "/<&>", Prev: genesis}
	body, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Hash = chainHash(genesis, body)
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "access-20260101.jsonl")
	if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(Options{Dir: dir, Location: time.UTC, HashChain: true, BufferSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	l.Log(&Record{EndTime: at, URL: old.URL, Repeat: 123})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if v, err := Verify(dir); err != nil || !v.OK || v.Records != 2 {
		t.Fatal(v, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte(`\u003c\u0026\u003e`)) || !bytes.Contains(data, []byte(`/<&>","status"`)) ||
		!bytes.Contains(data, []byte(`"repeat":123,"prev":"`+old.Hash)) {
		t.Fatal(string(data), err)
	}
	for format, want := range map[string]string{"jsonl": string(data), "csv": "ハッシュ値,集約件数", "csv-en": "hash,repeat", "text": "集約件数       : 123"} {
		var out bytes.Buffer
		if err := Export(dir, Query{DestHost: "<&>"}, &out, format); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) || (strings.HasPrefix(format, "csv") && !strings.HasSuffix(out.String(), ",123\r\n")) {
			t.Fatal(format, out.String())
		}
	}
}

func TestSpaceMonitor(t *testing.T) {
	var m spaceMonitor
	now := time.Now()
	for _, c := range []struct {
		free    float64
		minutes int
		level   slog.Level
		report  bool
	}{
		{20, 0, 0, false}, {19, 0, slog.LevelWarn, true}, {5, 59, 0, false}, {4.99, 59, slog.LevelError, true},
		{1, 60, 0, false}, {5, 60, slog.LevelWarn, true}, {2, 119, slog.LevelError, true},
	} {
		level, report := m.level(c.free, now.Add(time.Duration(c.minutes)*time.Minute))
		if level != c.level || report != c.report {
			t.Fatalf("%+v: got %v %v", c, level, report)
		}
	}
}
