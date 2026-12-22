// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
)

func socket(ip string, port int) string {
	if ip == "" && port == 0 {
		return ""
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func (f *fixture) verify(t *testing.T, want []event) {
	f.logs(t, 0, "verify")
	csv := f.logs(t, 0, "export", "-format", "csv")
	if !strings.HasPrefix(csv, "\ufeff通番,開始日時,終了日時,") {
		t.Fatal("missing Japanese CSV header")
	}
	files, err := filepath.Glob(filepath.Join(f.dir, "logs", "access-*.jsonl"))
	check(t, err)
	if len(files) == 0 {
		t.Fatal("missing access log")
	}
	for _, path := range files {
		_, err = os.Stat(path + ".sha256")
		check(t, err)
		data, err := os.ReadFile(path)
		check(t, err)
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
			var r accesslog.Record
			check(t, json.Unmarshal(line, &r))
			got := event{r.Listener, r.Proto, r.Method, socket(r.ClientIP, r.ClientPort), socket(r.OutIP, r.OutPort), socket(r.DestIP, r.DestPort), r.Result, r.Status}
			local := map[string]string{"http": plain, "https": secure, "http3": secure, "socks5": socks, "socks5_tls": socksTLS}
			if socket(r.LocalIP, r.LocalPort) != local[r.Listener] {
				t.Errorf("bad listener tuple: %s", line)
			}
			i := slices.Index(want, got)
			// curl can reset a CONNECT stream after reading the entire HTTPS
			// response. Require the exact two observed tuples and bidirectional
			// traffic even if the client didn't wait for the tunnel's FIN.
			if i < 0 && got.method == "CONNECT" && got.dest == f.tlsUp && got.result == "CLIENT_CLOSED" &&
				r.BytesUp > 0 && r.BytesDown > 0 {
				t.Logf("%s: client closed after HTTPS response", got.proto)
				got.result = "OK"
				i = slices.Index(want, got)
			}
			if i < 0 {
				t.Errorf("unexpected record: %s", line)
				continue
			}
			want = slices.Delete(want, i, i+1)
		}
	}
	if len(want) > 0 {
		t.Errorf("missing events: %+v", want)
	}
	data, err := os.ReadFile(files[0])
	check(t, err)
	changed := bytes.Replace(data, []byte(`"client_ip":"127.`), []byte(`"client_ip":"126.`), 1)
	if bytes.Equal(data, changed) {
		t.Fatal("no line modified")
	}
	check(t, os.WriteFile(files[0], changed, 0600))
	if !strings.Contains(f.logs(t, 1, "verify"), "ハッシュ値が一致しません") {
		t.Fatal("expected line hash failure")
	}
}
