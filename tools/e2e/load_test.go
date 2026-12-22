// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package e2e

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
)

type usage struct {
	Goroutines  int
	Active      int `json:"conns_active"`
	Sessions    int `json:"sessions_active"`
	Denied      map[string]int64
	fds, peakKB int
}

func (f *fixture) usage(t *testing.T) usage {
	t.Helper()
	var u usage
	api(t, "overview", &u)
	if u.Goroutines <= 0 {
		t.Fatal("missing goroutine count")
	}
	root := fmt.Sprintf("/proc/%d", f.cmd.Process.Pid)
	files, err := os.ReadDir(filepath.Join(root, "fd"))
	check(t, err)
	u.fds = len(files)
	status, err := os.ReadFile(filepath.Join(root, "status"))
	check(t, err)
	for line := range strings.SplitSeq(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			_, err = fmt.Sscanf(line, "VmHWM: %d kB", &u.peakKB)
			check(t, err)
		}
	}
	if u.peakKB <= 0 {
		t.Fatal("missing peak RSS")
	}
	return u
}

func (f *fixture) loadResults(t *testing.T) string {
	t.Helper()
	counts := make(map[string]int)
	err := accesslog.Scan(filepath.Join(f.dir, "logs"), accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		counts[r.Listener+" / "+r.Method+" / "+r.Result]++
		return true
	})
	if err != nil {
		t.Errorf("scan load access log: %v", err)
	}
	var out strings.Builder
	out.WriteString("\n| Listener / Method / Result | Count |\n|---|---:|\n")
	for _, key := range slices.Sorted(maps.Keys(counts)) {
		fmt.Fprintf(&out, "| %s | %d |\n", key, counts[key])
	}
	return out.String()
}

func (f *fixture) reportLoad(t *testing.T, table []byte, before, after usage) {
	t.Helper()
	summary := fmt.Sprintf("%s\n| kproxy | Before | After |\n|---|---:|---:|\n| Goroutines | %d | %d |\n| FDs | %d | %d |\n| Peak RSS (KiB) | %d | %d |\n", table, before.Goroutines, after.Goroutines, before.fds, after.fds, before.peakKB, after.peakKB)
	summary += fmt.Sprintf("\nDenials by reason (16 expected from isolation): `%v`\n", after.Denied)
	summary += f.loadResults(t)
	fmt.Print(summary)
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		out, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
		check(t, err)
		_, err = out.WriteString(summary)
		check(t, err)
		check(t, out.Close())
	}
}

func TestLoad(t *testing.T) {
	f := start(t, true)
	before := f.usage(t)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("LOADTEST_BIN"), "-upstream", f.up)
	cmd.Stderr = os.Stderr
	table, loadErr := cmd.Output()
	// Allow HTTP/1 upstream keep-alives to expire before comparing baselines.
	time.Sleep(2 * time.Second)
	after := f.usage(t)
	// Count flushed records after shutdown, including on loadtest or verify failure.
	defer f.reportLoad(t, table, before, after)
	if loadErr != nil {
		t.Errorf("loadtest: %v", loadErr)
	}
	if after.Active != 0 || after.Sessions != 0 || after.Goroutines > before.Goroutines+3 || after.fds > before.fds+1 || after.peakKB > 256*1024 {
		t.Errorf("resource budget exceeded: %+v", after)
	}
	if after.Denied["DENIED_CLIENT_CONN_LIMIT"] != 16 {
		t.Errorf("unexpected denials: %v", after.Denied)
	}
	f.stop(t)
	f.logs(t, 0, "verify")
}
