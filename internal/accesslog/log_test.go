// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package accesslog

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLog(t *testing.T) {
	opt := Options{Dir: t.TempDir(), Location: time.FixedZone("JST", 9*3600), BufferSize: 2, HashChain: true}
	start := time.Date(2026, 1, 1, 23, 59, 50, 0, opt.Location)
	write := func(offsets ...int) {
		l, err := Open(opt)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range offsets {
			l.Log(&Record{ClientIP: "10.0.0.1", OutPort: 100 + i, StartTime: start, EndTime: start.Add(time.Duration(i) * time.Second), UserAgent: "=formula"})
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(ok bool) {
		v, err := Verify(opt.Dir)
		if err != nil || v.OK != ok || (ok && (v.Records != 5 || v.Files != 2 || v.LastSeq != 5)) {
			t.Fatalf("%+v %v", v, err)
		}
	}
	write(1, 2)
	write(3, 20)
	write(21)
	verify(true)
	when := start.Add(5 * time.Second)
	q := Query{From: when, To: when, OutPort: 120, ClientIP: "10.0.0.0/24"}
	var b bytes.Buffer
	if err := Export(opt.Dir, q, &b, "csv"); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b.Bytes(), []byte("\xef\xbb\xbf通番,開始日時")) || !bytes.Contains(b.Bytes(), []byte("'=formula")) || bytes.Count(b.Bytes(), []byte("\n")) != 2 {
		t.Fatal(b.String())
	}
	b.Reset()
	if err := Export(opt.Dir, q, &b, "jsonl"); err != nil || !bytes.Contains(b.Bytes(), []byte(`"seq":4`)) {
		t.Fatal(err, b.String())
	}
	files, _ := ListFiles(opt.Dir)
	file := files[0]
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	rewrite := func(data []byte) {
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		// Refresh the digest to exercise the independent line-chain checks.
		if err := WriteManifest(file, ""); err != nil {
			t.Fatal(err)
		}
		verify(false)
	}
	rewrite(bytes.Replace(data, []byte("formula"), []byte("altered"), 1))
	lines := bytes.Split(data, []byte("\n"))
	rewrite(bytes.Join([][]byte{lines[0], lines[2], nil}, []byte("\n")))
	body, _ := stripHash(lines[1])
	rewrite(bytes.Replace(data, lines[1], body, 1))
}
func TestTailLoss(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(Options{Dir: dir, HashChain: true})
	if err != nil {
		t.Fatal(err)
	}
	l.Log(&Record{})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := ListFiles(dir)
	if err := os.Truncate(files[0], 0); err != nil {
		t.Fatal(err)
	}
	if v, err := Verify(dir); err != nil || v.OK {
		t.Fatal(v, err)
	}
}
func TestResumeEmptyNewDay(t *testing.T) {
	opt := Options{Dir: t.TempDir(), HashChain: true, Location: time.UTC}
	first := time.Date(2026, 1, 1, 23, 59, 59, 0, time.UTC)
	l, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	l.Log(&Record{EndTime: first})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opt.Dir, "access-20260102.jsonl"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	l, err = Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	l.Log(&Record{EndTime: first.Add(time.Second)})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if v, err := Verify(opt.Dir); err != nil || !v.OK || v.LastSeq != 2 {
		t.Fatal(v, err)
	}
}

func TestWriteError(t *testing.T) {
	opt := Options{Dir: t.TempDir(), HashChain: true, Location: time.UTC}
	l, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(opt.Dir, "access-20260101.jsonl"), 0700); err != nil {
		t.Fatal(err)
	}
	l.Log(&Record{EndTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err := l.Close(); err == nil {
		t.Fatal("writer failure was ignored")
	}
	select {
	case <-l.Failed():
	default:
		t.Fatal("server not notified")
	}
}
