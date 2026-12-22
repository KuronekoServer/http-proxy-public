// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package accesslog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	filePrefix = "access-"
	fileSuffix = ".jsonl"
	dayLayout  = "20060102"
	genesis    = "0000000000000000000000000000000000000000000000000000000000000000"
	hashKey    = `,"hash":"`
)

// Options configure a Logger.
type Options struct {
	Dir           string
	Location      *time.Location
	HashChain     bool
	RetentionDays int
	BufferSize    int
}

// Logger is a single asynchronous writer. A full queue applies back-pressure.
// On unrecoverable I/O errors Failed is closed and Close returns the first error.
type Logger struct {
	opt    Options
	ch     chan *Record
	done   chan struct{}
	once   sync.Once
	failed chan struct{}
	err    error
	digest hash.Hash

	f      *os.File
	bw     *bufio.Writer
	day    string
	prev   string
	seq    uint64
	lastGC time.Time
}

// Open creates the log directory and resumes the hash chain and sequence
// number from the newest existing file.
func Open(opt Options) (*Logger, error) {
	if opt.Location == nil {
		opt.Location = time.Local
	}
	if opt.BufferSize <= 0 {
		opt.BufferSize = 65536
	}
	if err := os.MkdirAll(opt.Dir, 0o750); err != nil {
		return nil, err
	}
	l := &Logger{opt: opt, ch: make(chan *Record, opt.BufferSize), done: make(chan struct{}), failed: make(chan struct{}), prev: genesis}
	if err := l.resume(); err != nil {
		return nil, err
	}
	go l.loop()
	return l, nil
}

// Log transfers ownership of the record to the writer. EndTime defaults to
// now and StartTime defaults to EndTime. Stop all producers before Close.
func (l *Logger) Log(r *Record) {
	if r.EndTime.IsZero() {
		r.EndTime = time.Now()
	}
	if r.StartTime.IsZero() {
		r.StartTime = r.EndTime
	}
	l.ch <- r
}

// Close flushes all queued records and closes the current file.
func (l *Logger) Close() error {
	l.once.Do(func() { close(l.ch) })
	<-l.done
	return l.err
}

// Failed signals the server to stop accepting unaudited traffic.
func (l *Logger) Failed() <-chan struct{} { return l.failed }

func (l *Logger) fail(err error) {
	if err != nil && l.err == nil {
		l.err = err
		slog.Error("access log failed", "err", err)
		close(l.failed)
	}
}

func (l *Logger) loop() {
	defer close(l.done)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case r, ok := <-l.ch:
			if !ok {
				l.closeFile()
				return
			}
			if l.err == nil {
				l.write(r)
			}
		case now := <-t.C:
			if l.bw != nil {
				if err := l.bw.Flush(); err != nil {
					l.fail(err)
				}
			}
			if l.opt.RetentionDays > 0 && now.Sub(l.lastGC) > time.Hour {
				l.lastGC = now
				l.removeExpired(now)
			}
		}
	}
}

func (l *Logger) write(r *Record) {
	day := r.EndTime.In(l.opt.Location).Format(dayLayout)
	// Records can arrive slightly out of order around midnight; never reopen a
	// file whose day is already closed (and sealed by its manifest).
	if day < l.day {
		day = l.day
	}
	if day != l.day || l.f == nil {
		if err := l.rotate(day); err != nil {
			l.fail(err)
			return
		}
	}
	l.seq++
	r.Seq = l.seq
	r.Time = r.EndTime.In(l.opt.Location).Format(TimeLayout)
	r.Start = r.StartTime.In(l.opt.Location).Format(TimeLayout)
	r.DurationMs = r.EndTime.Sub(r.StartTime).Milliseconds()
	r.Hash = ""
	if l.opt.HashChain {
		r.Prev = l.prev
	} else {
		r.Prev = ""
	}
	body, err := json.Marshal(r)
	if err != nil {
		l.fail(err)
		return
	}
	if l.opt.HashChain {
		h := chainHash(l.prev, body)
		l.prev = h
		body = append(body[:len(body)-1], hashKey...)
		body = append(body, h...)
		body = append(body, '"', '}')
	}
	body = append(body, '\n')
	if _, err := l.bw.Write(body); err != nil {
		l.fail(err)
	}
}

func chainHash(prev string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func (l *Logger) path(day string) string {
	return filepath.Join(l.opt.Dir, filePrefix+day+fileSuffix)
}

func (l *Logger) rotate(day string) error {
	l.closeFile()
	if l.err != nil {
		return l.err
	}
	if l.day != "" && l.day != day {
		old := l.path(l.day)
		if _, err := os.Stat(old + ".sha256"); errors.Is(err, os.ErrNotExist) {
			if err := WriteManifest(old, l.prev); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	f, err := os.OpenFile(l.path(day), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	l.digest = sha256.New()
	if _, err := io.Copy(l.digest, f); err != nil {
		f.Close()
		return err
	}
	if err := os.Remove(f.Name() + ".sha256"); err != nil && !errors.Is(err, os.ErrNotExist) {
		f.Close()
		return err
	}
	l.f, l.day = f, day
	l.bw = bufio.NewWriterSize(io.MultiWriter(f, l.digest), 256<<10)
	return nil
}

// Seal on rotation and clean shutdown. Hash incrementally, off the request path.
func (l *Logger) closeFile() {
	if l.f == nil {
		return
	}
	name := l.f.Name()
	l.fail(errors.Join(l.bw.Flush(), l.f.Sync(), l.f.Close()))
	l.f, l.bw = nil, nil
	if l.err == nil {
		l.fail(writeDigest(name, l.prev, l.digest))
	}
}

// WriteManifest writes "<sha256>  <file>" plus the last chain hash to file.sha256.
func WriteManifest(name, lastHash string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		return err
	}
	return writeDigest(name, lastHash, h)
}

func writeDigest(name, lastHash string, h hash.Hash) error {
	content := fmt.Sprintf("%s  %s\n# last_chain_hash %s\n# written %s\n",
		hex.EncodeToString(h.Sum(nil)), filepath.Base(name), lastHash, time.Now().Format(time.RFC3339))
	tmp, err := os.CreateTemp(filepath.Dir(name), ".manifest-*")
	if err != nil {
		return err
	}
	if err := errors.Join(writeString(tmp, content), tmp.Sync(), tmp.Close()); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), name+".sha256"); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

func writeString(f *os.File, s string) error {
	_, err := f.WriteString(s)
	return err
}

// resume reads the last complete line of the newest file.
func (l *Logger) resume() error {
	files, err := ListFiles(l.opt.Dir)
	if err != nil || len(files) == 0 {
		return err
	}
	l.day = DayOf(files[len(files)-1])
	for i := len(files) - 1; i >= 0; i-- {
		// A crash between rotating and the first flush can leave an empty
		// newest file. In that case the chain still ends in the previous one.
		if err := l.resumeFile(files[i]); err != nil {
			return err
		}
		if l.seq != 0 {
			return nil
		}
	}
	return nil
}

func (l *Logger) resumeFile(last string) error {
	if problem := verifyManifest(context.Background(), last); problem != "" {
		return fmt.Errorf("%s: %s", last, problem)
	}
	f, err := os.OpenFile(last, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() == 0 {
		return nil
	}
	const tail = 4 << 20
	off := max(st.Size()-tail, 0)
	buf := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return err
	}
	if len(buf) > 0 && buf[len(buf)-1] != '\n' {
		// Crash in the middle of a line: terminate it so new records start cleanly.
		// The verifier reports the broken line.
		if _, err := f.WriteAt([]byte("\n"), st.Size()); err != nil {
			return err
		}
	}
	lines := bytes.Split(bytes.TrimRight(buf, "\n"), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		var r Record
		if json.Unmarshal(lines[i], &r) == nil && r.Seq > 0 {
			if r.Hash == "" && l.opt.HashChain {
				return fmt.Errorf("%s: missing final hash", last)
			}
			if r.Hash != "" {
				body, ok := stripHash(lines[i])
				if !ok || chainHash(r.Prev, body) != r.Hash {
					return fmt.Errorf("%s: invalid final hash", last)
				}
			}
			l.seq = r.Seq
			if r.Hash != "" {
				l.prev = r.Hash
			}
			return nil
		}
	}
	return nil
}

func (l *Logger) removeExpired(now time.Time) {
	files, err := ListFiles(l.opt.Dir)
	if err != nil {
		return
	}
	cutoff := now.In(l.opt.Location).AddDate(0, 0, -l.opt.RetentionDays).Format(dayLayout)
	for _, f := range files {
		day := DayOf(f)
		if day != "" && day < cutoff && day != l.day {
			if err := os.Remove(f); err == nil {
				_ = os.Remove(f + ".sha256")
				slog.Info("access log expired", "file", f)
			}
		}
	}
}

// ListFiles returns access log files sorted by date.
func ListFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	// ReadDir sorts names and, unlike Glob, reports access errors.
	var files []string
	for _, e := range entries {
		if _, err := time.Parse(dayLayout, DayOf(e.Name())); err != nil {
			continue
		}
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("invalid log file %s", e.Name())
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	return files, nil
}

// DayOf returns "YYYYMMDD" for a log file name, or "".
func DayOf(path string) string {
	b := filepath.Base(path)
	if !strings.HasPrefix(b, filePrefix) || !strings.HasSuffix(b, fileSuffix) {
		return ""
	}
	d := strings.TrimSuffix(strings.TrimPrefix(b, filePrefix), fileSuffix)
	if len(d) != len(dayLayout) {
		return ""
	}
	return d
}
