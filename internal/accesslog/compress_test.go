// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package accesslog

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var firstDay = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func openTestLog(t *testing.T, opt Options) *Logger {
	t.Helper()
	l, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func closeTestLog(t *testing.T, l *Logger) {
	t.Helper()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.Failed():
		t.Fatal("maintenance tripped Failed")
	default:
	}
}

func sealedDays(t *testing.T, n int) (Options, []string) {
	t.Helper()
	opt := Options{Dir: t.TempDir(), HashChain: true, Location: time.UTC, BufferSize: 1}
	l := openTestLog(t, opt)
	for i := range n {
		l.Log(&Record{EndTime: firstDay.AddDate(0, 0, i), OutPort: 100 + i})
	}
	closeTestLog(t, l)
	files, err := ListFiles(opt.Dir)
	if err != nil || len(files) != n {
		t.Fatal(files, err)
	}
	return opt, files
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func putBytes(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func absent(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s absent, got %v", path, err)
		}
	}
}

func TestCompressionRoundTrip(t *testing.T) {
	opt, files := sealedDays(t, 3)
	first := readBytes(t, files[0])
	manifest := readBytes(t, files[0]+".sha256")
	original := bytes.Join([][]byte{first, readBytes(t, files[1]), readBytes(t, files[2])}, nil)
	check := func() *VerifyResult {
		t.Helper()
		var b bytes.Buffer
		if err := Export(opt.Dir, Query{}, &b, "jsonl"); err != nil || !bytes.Equal(b.Bytes(), original) {
			t.Fatal("export changed", err)
		}
		var matches []uint64
		err := Scan(opt.Dir, Query{OutPort: 101}, func(r *Record, raw []byte) bool {
			matches = append(matches, r.Seq)
			return true
		})
		if err != nil || len(matches) != 1 || matches[0] != 2 {
			t.Fatal(matches, err)
		}
		v, err := Verify(opt.Dir)
		if err != nil || !v.OK || v.Files != 3 || v.Records != 3 {
			t.Fatal(v, err)
		}
		return v
	}
	before := check()
	stale := filepath.Join(opt.Dir, gzipTempPrefix+"123.gz")
	putBytes(t, stale, []byte("partial"))
	opt.Compress = true
	synctest.Test(t, func(t *testing.T) {
		l := openTestLog(t, opt)
		synctest.Wait()
		closeTestLog(t, l)
	})
	absent(t, stale, files[0], files[1], files[2]+".gz", files[0]+".gz.sha256")
	for _, path := range files[:2] {
		st, err := os.Stat(path + ".gz")
		if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
			t.Fatal(st, err)
		}
	}
	if !bytes.Equal(readBytes(t, files[0]+".sha256"), manifest) || !reflect.DeepEqual(before, check()) {
		t.Fatal("manifest or verification changed")
	}

	// A scan that already listed the raw name must open the new gzip.
	var line []byte
	_, err := scanFile(t.Context(), files[0], &compiled{}, func(_ *Record, raw []byte) bool {
		line = raw
		return true
	})
	if err != nil || !bytes.Equal(append(line, '\n'), first) {
		t.Fatal("reader lost a rotated day", err)
	}

	opt.Compress = false
	l := openTestLog(t, opt)
	l.Log(&Record{EndTime: firstDay.AddDate(0, 0, 2)})
	closeTestLog(t, l)
	if v, err := Verify(opt.Dir); err != nil || !v.OK || v.LastSeq != 4 || v.Files != 3 {
		t.Fatal(v, err)
	}
}

func TestCompressionRecoveryAndRetry(t *testing.T) {
	opt, files := sealedDays(t, 5)
	both, missing, modified, broken, latest := files[0], files[1], files[2], files[3], files[4]
	raw := readBytes(t, both)
	if err := compressFile(t.Context(), both); err != nil {
		t.Fatal(err)
	}
	putBytes(t, both, raw)
	if v, err := Verify(opt.Dir); err != nil || !v.OK || v.Records != 5 {
		t.Fatal(v, err)
	}
	m := readBytes(t, missing+".sha256")
	if err := os.Remove(missing + ".sha256"); err != nil {
		t.Fatal(err)
	}
	seal := readBytes(t, modified+".sha256")
	putBytes(t, modified, []byte("changed"))
	putBytes(t, broken+".gz", []byte("bad"))
	opt.Compress = true
	synctest.Test(t, func(t *testing.T) {
		l := openTestLog(t, opt)
		defer closeTestLog(t, l)
		synctest.Wait()
		absent(t, both, missing+".sha256", missing+".gz", modified+".gz", latest+".gz")
		if !bytes.Equal(seal, readBytes(t, modified+".sha256")) || string(readBytes(t, modified)) != "changed" {
			t.Fatal("tampered day was rewritten")
		}
		readBytes(t, missing)
		readBytes(t, broken)
		if v, err := Verify(opt.Dir); err != nil || v.OK || v.Records != 4 || v.LastSeq != 5 {
			t.Fatal(v, err)
		}

		putBytes(t, missing+".sha256", m)
		time.Sleep(time.Hour) // synctest advances virtual time.
		synctest.Wait()
		absent(t, missing)
		readBytes(t, missing+".gz")
		l.Log(&Record{EndTime: firstDay.AddDate(0, 0, 5)})
		synctest.Wait()
		absent(t, latest)
		readBytes(t, latest+".gz")
	})
}

func TestVerifyBadGzip(t *testing.T) {
	opt, files := sealedDays(t, 2)
	if err := compressFile(t.Context(), files[0]); err != nil {
		t.Fatal(err)
	}
	gz := files[0] + ".gz"
	good := readBytes(t, gz)
	corrupt := bytes.Clone(good)
	corrupt[len(corrupt)-8] ^= 1
	for name, data := range map[string][]byte{
		"empty": nil, "header": []byte("invalid gzip"),
		"truncated": good[:len(good)-1], "checksum": corrupt,
		"trailing": append(bytes.Clone(good), 0),
	} {
		t.Run(name, func(t *testing.T) {
			putBytes(t, gz, data)
			v, err := Verify(opt.Dir)
			if err != nil || v.OK || v.Files != 2 || v.LastSeq != 2 || v.Problems[0].File != gz || !strings.Contains(v.Problems[0].Message, "gzip") {
				t.Fatal(v, err)
			}
		})
	}
	putBytes(t, gz, good)
	putBytes(t, files[0]+".sha256", readBytes(t, files[1]+".sha256"))
	if v, err := Verify(opt.Dir); err != nil || v.OK || v.LastSeq != 2 || v.Problems[0].Message != digestMismatch {
		t.Fatal(v, err)
	}
}

func TestRetentionWithCompressionOff(t *testing.T) {
	opt, files := sealedDays(t, 4)
	for _, path := range files[:2] {
		if err := compressFile(t.Context(), path); err != nil {
			t.Fatal(err)
		}
	}
	putBytes(t, files[0], []byte("duplicate"))
	opt.RetentionDays = 1
	l := &Logger{opt: opt}
	l.maintain(t.Context(), firstDay.AddDate(0, 0, 10))
	for _, path := range files[:3] {
		absent(t, path, path+".gz", path+".sha256")
	}
	readBytes(t, files[3])
	readBytes(t, files[3]+".sha256")
}

func TestResumeEmptyDayAfterCompression(t *testing.T) {
	opt, files := sealedDays(t, 1)
	putBytes(t, filepath.Join(opt.Dir, "access-20260102.jsonl"), nil)
	if err := compressFile(t.Context(), files[0]); err != nil {
		t.Fatal(err)
	}
	l := openTestLog(t, opt)
	l.Log(&Record{EndTime: firstDay.AddDate(0, 0, 1)})
	closeTestLog(t, l)
	if v, err := Verify(opt.Dir); err != nil || !v.OK || v.LastSeq != 2 {
		t.Fatal(v, err)
	}
}

func TestChangedAfterResumeKeepsSeal(t *testing.T) {
	opt, files := sealedDays(t, 1)
	seal := readBytes(t, files[0]+".sha256")
	l := openTestLog(t, opt)
	putBytes(t, files[0], []byte("changed"))
	l.Log(&Record{EndTime: firstDay})
	if l.Close() == nil || !bytes.Equal(readBytes(t, files[0]+".sha256"), seal) {
		t.Fatal("changed log was reopened or resealed")
	}
}

// Pause at the first cancellable read with a temporary file open.
type pauseDuringGzip struct {
	context.Context
	dir     string
	started chan struct{}
}

func (c *pauseDuringGzip) Err() error {
	if matches, _ := filepath.Glob(filepath.Join(c.dir, gzipTempPrefix+"*")); len(matches) > 0 {
		close(c.started)
		<-c.Done()
	}
	return c.Context.Err()
}

func TestCloseDuringCompression(t *testing.T) {
	opt, files := sealedDays(t, 2)
	l := openTestLog(t, opt)
	ctx, cancel := context.WithCancel(t.Context())
	l.cancel = cancel
	paused := &pauseDuringGzip{ctx, opt.Dir, make(chan struct{})}
	var err error
	l.workers.Go(func() { err = compressFile(paused, files[0]) })
	select {
	case <-paused.started:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("compression didn't start")
	}
	l.Log(&Record{EndTime: firstDay.AddDate(0, 0, 2)})
	closeTestLog(t, l)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	absent(t, files[0]+".gz")
	if matches, err := filepath.Glob(filepath.Join(opt.Dir, gzipTempPrefix+"*")); err != nil || len(matches) > 0 {
		t.Fatal(matches, err)
	}
	if v, err := Verify(opt.Dir); err != nil || !v.OK || v.LastSeq != 3 {
		t.Fatal(v, err)
	}
}
