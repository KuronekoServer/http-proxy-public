// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package accesslog

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const gzipTempPrefix = ".access-gzip-"

// Keep expiry and compression on one worker so expiry cannot race publication.
func (l *Logger) maintenance(ctx context.Context) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for ctx.Err() == nil {
		l.maintain(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-l.wake:
		}
	}
}

func (l *Logger) maintain(ctx context.Context, now time.Time) {
	files, err := ListFiles(l.opt.Dir)
	if err != nil {
		slog.Error("access log maintenance failed", "err", err)
		return
	}
	cutoff := now.In(l.opt.Location).AddDate(0, 0, -l.opt.RetentionDays).Format(dayLayout)
	for i, path := range files {
		// Only the appearance of a newer file proves rotation has finished.
		if i == len(files)-1 || ctx.Err() != nil {
			return
		}
		if l.opt.RetentionDays > 0 && DayOf(path) < cutoff {
			removeDay(strings.TrimSuffix(path, ".gz"))
		} else if l.opt.Compress && !strings.HasSuffix(path, ".gz") {
			if err := compressFile(ctx, path); err != nil && ctx.Err() == nil {
				slog.Error("access log compression failed", "file", path, "err", err)
			}
		}
	}
}

func removeDay(raw string) {
	// Remove the manifest last so a failed removal never unseals a log.
	for _, name := range []string{raw + ".gz", raw, raw + ".sha256"} {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Error("access log expiry failed", "err", err)
			return
		}
	}
	slog.Info("access log expired", "file", raw)
}

func compressFile(ctx context.Context, raw string) error {
	want, err := readManifest(raw)
	if err != nil {
		return err
	}
	before, err := os.Stat(raw)
	if err != nil {
		return err
	}
	if err := checkDigest(ctx, raw, want); err != nil {
		return err
	}

	final := raw + ".gz"
	// A crash after rename can leave both copies. Verify the existing gzip
	// against the same seal before finishing the interrupted operation.
	if _, err := os.Stat(final); errors.Is(err, os.ErrNotExist) {
		tmp, err := os.CreateTemp(filepath.Dir(raw), gzipTempPrefix+"*.gz")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		if err := writeGzip(ctx, raw, tmp); err != nil {
			return err
		}
		if err := checkDigest(ctx, tmp.Name(), want); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.Rename(tmp.Name(), final); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if err := checkDigest(ctx, final, want); err != nil {
		return err
	}

	if runtime.GOOS != "windows" {
		dir, err := os.Open(filepath.Dir(raw))
		if err != nil {
			return err
		}
		if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
			return err
		}
	}
	after, err := os.Stat(raw)
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("raw log changed during compression")
	}
	if digest, err := readManifest(raw); err != nil {
		return err
	} else if digest != want {
		return errors.New("manifest changed during compression")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Remove(raw)
}

func writeGzip(ctx context.Context, raw string, tmp *os.File) error {
	f, err := os.Open(raw)
	if err != nil {
		tmp.Close()
		return err
	}
	defer f.Close()
	z := gzip.NewWriter(tmp)
	_, err = io.Copy(z, cancelableReader{ctx, f})
	if err = errors.Join(err, z.Close()); err != nil {
		return errors.Join(err, tmp.Close())
	}
	return errors.Join(tmp.Sync(), tmp.Close())
}

// openLog retries a listed raw file that disappeared after publication.
func openLog(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if !strings.HasSuffix(path, ".gz") {
		if !errors.Is(err, os.ErrNotExist) {
			return f, err
		}
		f, err = os.Open(path + ".gz")
	}
	if err != nil {
		return nil, err
	}
	b := bufio.NewReader(f)
	z, err := gzip.NewReader(b)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("gzip: %w", err)
	}
	z.Multistream(false)
	return &gzipLog{z, b, f}, nil
}

type gzipLog struct {
	*gzip.Reader
	buf  *bufio.Reader
	file *os.File
}

func (g *gzipLog) Read(p []byte) (int, error) {
	n, err := g.Reader.Read(p)
	if err == io.EOF {
		// Exactly one member, including its checksum, and no trailing bytes.
		if _, err = g.buf.Peek(1); err == nil {
			err = errors.New("gzip: trailing data")
		}
	}
	return n, err
}

func (g *gzipLog) Close() error {
	return errors.Join(g.Reader.Close(), g.file.Close())
}
