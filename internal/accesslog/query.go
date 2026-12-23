// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package accesslog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
)

// Query selects records. A record matches the time range when its session
// [start, end] overlaps [From, To], so a long tunnel that was open at the
// moment in question is found even if it started earlier.
type Query struct {
	From, To   time.Time
	ClientIP   string // address or CIDR
	ClientPort int
	DestHost   string // case-insensitive substring
	DestIP     string // address or CIDR
	DestPort   int
	OutIP      string // proxy's outbound address (from an abuse report)
	OutPort    int    // proxy's outbound source port (from an abuse report)
	ConnID     string
	Result     string
	Limit      int
}

type compiled struct {
	q         Query
	client    netip.Prefix
	dest      netip.Prefix
	out       netip.Prefix
	hostLower string
	prefilter []byte
}

func compilePrefix(s string) (netip.Prefix, error) {
	if s == "" {
		return netip.Prefix{}, nil
	}
	return config.ParsePrefix(s)
}

func (q Query) compile() (*compiled, error) {
	if !q.From.IsZero() && !q.To.IsZero() && q.From.After(q.To) {
		return nil, errors.New("開始日時が終了日時より後です")
	}
	for _, p := range []int{q.ClientPort, q.OutPort, q.DestPort} {
		if p < 0 || p > 65535 {
			return nil, errors.New("ポート番号が範囲外です")
		}
	}
	c := &compiled{q: q, hostLower: strings.ToLower(q.DestHost)}
	var err error
	if c.client, err = compilePrefix(q.ClientIP); err != nil {
		return nil, fmt.Errorf("client_ip: %w", err)
	}
	if c.dest, err = compilePrefix(q.DestIP); err != nil {
		return nil, fmt.Errorf("dest_ip: %w", err)
	}
	if c.out, err = compilePrefix(q.OutIP); err != nil {
		return nil, fmt.Errorf("out_ip: %w", err)
	}
	// Cheap byte-level prefilter before JSON decoding.
	if c.client.IsValid() && c.client.IsSingleIP() {
		c.prefilter = []byte(`"client_ip":"` + c.client.Addr().String() + `"`)
	} else if q.ConnID != "" {
		c.prefilter = []byte(`"conn_id":"` + q.ConnID + `"`)
	} else if q.OutPort > 0 {
		c.prefilter = []byte(`"out_port":` + strconv.Itoa(q.OutPort))
	}
	return c, nil
}

// Validate checks filter values without opening log files.
func (q Query) Validate() error {
	_, err := q.compile()
	return err
}

func matchAddr(p netip.Prefix, s string) bool {
	if !p.IsValid() {
		return true
	}
	a, err := netip.ParseAddr(s)
	return err == nil && p.Contains(a.Unmap())
}

func (c *compiled) match(r *Record) bool {
	q := c.q
	if !q.From.IsZero() || !q.To.IsZero() {
		end, err1 := r.ParsedTime()
		start, err2 := r.ParsedStart()
		if err1 != nil || err2 != nil {
			return false
		}
		if !q.From.IsZero() && end.Before(q.From) {
			return false
		}
		if !q.To.IsZero() && start.After(q.To) {
			return false
		}
	}
	switch {
	case !matchAddr(c.client, r.ClientIP),
		!matchAddr(c.dest, r.DestIP),
		!matchAddr(c.out, r.OutIP),
		q.ClientPort > 0 && r.ClientPort != q.ClientPort,
		q.DestPort > 0 && r.DestPort != q.DestPort,
		q.OutPort > 0 && r.OutPort != q.OutPort,
		q.ConnID != "" && r.ConnID != q.ConnID,
		q.Result != "" && !strings.EqualFold(r.Result, q.Result),
		c.hostLower != "" && !strings.Contains(strings.ToLower(r.DestHost), c.hostLower) &&
			!strings.Contains(strings.ToLower(r.URL), c.hostLower):
		return false
	}
	return true
}

// Scan calls fn for each matching record in file order. raw is the original
// line (with its hash). fn returns false to stop.
func Scan(dir string, q Query, fn func(r *Record, raw []byte) bool) error {
	return ScanContext(context.Background(), dir, q, fn)
}

// ScanContext is Scan with cancellation between reads.
func ScanContext(ctx context.Context, dir string, q Query, fn func(r *Record, raw []byte) bool) error {
	c, err := q.compile()
	if err != nil {
		return err
	}
	files, err := ListFiles(dir)
	if err != nil {
		return err
	}
	// No end-day cutoff: the maximum tunnel duration is configurable.
	var fromDay string
	if !q.From.IsZero() {
		fromDay = q.From.UTC().Add(-24 * time.Hour).Format(dayLayout)
	}
	n := 0
	for _, f := range files {
		day := DayOf(f)
		if day < fromDay {
			continue
		}
		stop, err := scanFile(ctx, f, c, func(r *Record, raw []byte) bool {
			n++
			if !fn(r, raw) {
				return false
			}
			return q.Limit <= 0 || n < q.Limit
		})
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
	}
	return ctx.Err()
}

func logScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 256<<10), 4<<20)
	return sc
}

func scanFile(ctx context.Context, path string, c *compiled, fn func(*Record, []byte) bool) (stopped bool, err error) {
	f, err := openLog(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := logScanner(cancelableReader{ctx, f})
	for sc.Scan() {
		line := sc.Bytes()
		if c.prefilter != nil && !bytes.Contains(line, c.prefilter) {
			continue
		}
		var r Record
		if json.Unmarshal(line, &r) != nil {
			continue
		}
		if c.match(&r) {
			raw := append([]byte(nil), line...)
			if !fn(&r, raw) {
				return true, nil
			}
		}
	}
	return false, sc.Err()
}

// ---- export ----

// Columns of the CSV export, in order.
var csvColumnsJA = []string{
	"通番", "開始日時", "終了日時", "終了日時(UTC)", "所要時間(ミリ秒)", "接続ID", "受付種別", "プロトコル",
	"送信元IPアドレス", "送信元ポート", "受付IPアドレス", "受付ポート",
	"メソッド", "URL", "接続先ホスト名", "接続先IPアドレス", "接続先ポート",
	"当サーバ発信元IPアドレス", "当サーバ発信元ポート",
	"HTTPステータスまたはSOCKS5応答", "処理結果", "送信バイト数(利用者→接続先)", "受信バイト数(接続先→利用者)",
	"User-Agent", "エラー詳細", "ハッシュ値", "集約件数",
}

var csvColumnsEN = []string{
	"seq", "start", "end", "end_utc", "duration_ms", "conn_id", "listener", "proto",
	"client_ip", "client_port", "local_ip", "local_port",
	"method", "url", "dest_host", "dest_ip", "dest_port",
	"out_ip", "out_port",
	"status", "result", "bytes_up", "bytes_down",
	"user_agent", "error", "hash", "repeat",
}

// Exporter writes records in one output format.
type Exporter interface {
	Write(r *Record, raw []byte) error
	Close() error
}

// NewExporter returns an exporter for format "csv", "csv-en", "text" or "jsonl".
// jsonl preserves the original lines (and hashes) byte for byte and is the
// format to hand over when integrity must be provable.
func NewExporter(w io.Writer, format string) (Exporter, error) {
	switch format {
	case "jsonl", "":
		return &jsonlExporter{w: w}, nil
	case "csv", "csv-ja":
		return newCSV(w, csvColumnsJA)
	case "csv-en":
		return newCSV(w, csvColumnsEN)
	case "text":
		return &textExporter{w: w}, nil
	}
	return nil, fmt.Errorf("unknown format %q (csv, csv-en, text, jsonl)", format)
}

// Export streams matches and propagates both scan and output failures.
func Export(dir string, q Query, w io.Writer, format string) error {
	return ExportContext(context.Background(), dir, q, w, format)
}

// ExportContext is Export with cancellation between log reads.
func ExportContext(ctx context.Context, dir string, q Query, w io.Writer, format string) error {
	if _, err := q.compile(); err != nil {
		return err
	}
	e, err := NewExporter(w, format)
	if err != nil {
		return err
	}
	var writeErr error
	scanErr := ScanContext(ctx, dir, q, func(r *Record, raw []byte) bool {
		writeErr = e.Write(r, raw)
		return writeErr == nil
	})
	return errors.Join(scanErr, writeErr, e.Close())
}

type jsonlExporter struct{ w io.Writer }

func (e *jsonlExporter) Write(_ *Record, raw []byte) error {
	if _, err := e.w.Write(raw); err != nil {
		return err
	}
	_, err := e.w.Write([]byte{'\n'})
	return err
}
func (e *jsonlExporter) Close() error { return nil }

type csvExporter struct{ cw *csv.Writer }

func newCSV(w io.Writer, header []string) (Exporter, error) {
	// UTF-8 BOM so that spreadsheet software detects the encoding.
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return nil, err
	}
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	if err := cw.Write(header); err != nil {
		return nil, err
	}
	return &csvExporter{cw: cw}, nil
}

func utcOf(s string) string {
	t, err := time.Parse(TimeLayout, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func itoaZ(i int) string {
	if i == 0 {
		return ""
	}
	return strconv.Itoa(i)
}

func (e *csvExporter) Write(r *Record, _ []byte) error {
	fields := []string{
		strconv.FormatUint(r.Seq, 10), r.Start, r.Time, utcOf(r.Time), strconv.FormatInt(r.DurationMs, 10),
		r.ConnID, r.Listener, r.Proto,
		r.ClientIP, itoaZ(r.ClientPort), r.LocalIP, itoaZ(r.LocalPort),
		r.Method, r.URL, r.DestHost, r.DestIP, itoaZ(r.DestPort),
		r.OutIP, itoaZ(r.OutPort),
		strconv.Itoa(r.Status), r.Result, strconv.FormatInt(r.BytesUp, 10), strconv.FormatInt(r.BytesDown, 10),
		r.UserAgent, r.Error, r.Hash, itoaZ(r.Repeat),
	}
	// Quoting alone does not prevent spreadsheet formula evaluation.
	for i, v := range fields {
		if t := strings.TrimSpace(v); t != "" && strings.ContainsAny(t[:1], "=+-@") {
			fields[i] = "'" + v
		}
	}
	return e.cw.Write(fields)
}

func (e *csvExporter) Close() error {
	e.cw.Flush()
	return e.cw.Error()
}

type textExporter struct {
	w io.Writer
	n int
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '�'
		}
		return r
	}, s)
}

func (e *textExporter) Write(r *Record, _ []byte) error {
	e.n++
	dest := r.DestHost
	if r.DestIP != "" && r.DestIP != r.DestHost {
		dest += " (" + r.DestIP + ")"
	}
	if r.DestPort > 0 {
		dest += " ポート " + strconv.Itoa(r.DestPort)
	}
	_, err := fmt.Fprintf(e.w, `---- 記録 %d (通番 %d) ----
  接続日時       : %s から %s まで (%d ミリ秒)
  終了日時(UTC)  : %s
  送信元(利用者) : %s ポート %d
  受付           : %s ポート %d [%s / %s]
  要求           : %s %s
  接続先         : %s
  当サーバ発信元 : %s ポート %s
  結果           : %s (%s 応答 %d)
  エラー詳細     : %s
  通信量         : 送信 %d バイト / 受信 %d バイト
  User-Agent     : %s
  接続ID         : %s
  ハッシュ値     : %s
  集約件数       : %s

`, e.n, r.Seq, r.Start, r.Time, r.DurationMs, utcOf(r.Time),
		r.ClientIP, r.ClientPort, r.LocalIP, r.LocalPort, r.Listener, r.Proto,
		printable(r.Method), printable(r.URL), printable(dest), dash(r.OutIP), dash(itoaZ(r.OutPort)),
		printable(r.Result), r.Proto, r.Status, printable(dash(r.Error)), r.BytesUp, r.BytesDown, printable(dash(r.UserAgent)), r.ConnID, dash(r.Hash), dash(itoaZ(r.Repeat)))
	return err
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (e *textExporter) Close() error { return nil }

// ---- verify ----

// Problem is one integrity finding.
type Problem struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Seq     uint64 `json:"seq,omitempty"`
	Message string `json:"message"`
}

// VerifyResult summarises a verification run.
type VerifyResult struct {
	Files    int       `json:"files"`
	Records  int       `json:"records"`
	FirstSeq uint64    `json:"first_seq"`
	LastSeq  uint64    `json:"last_seq"`
	Problems []Problem `json:"problems"`
	OK       bool      `json:"ok"`
}

// Verify checks every line's hash, the links between lines and files, the
// sequence numbers and the .sha256 manifests of closed files.
func Verify(dir string) (*VerifyResult, error) {
	return VerifyContext(context.Background(), dir)
}

// VerifyContext is Verify with cancellation between reads.
func VerifyContext(ctx context.Context, dir string) (*VerifyResult, error) {
	files, err := ListFiles(dir)
	if err != nil {
		return nil, err
	}
	res := &VerifyResult{Problems: []Problem{}}
	manifests, err := filepath.Glob(filepath.Join(dir, "access-*.jsonl.sha256"))
	if err != nil {
		return nil, err
	}
	for _, path := range manifests {
		raw := strings.TrimSuffix(path, ".sha256")
		if _, err := os.Stat(raw); err != nil {
			if _, err := os.Stat(raw + ".gz"); err != nil {
				res.Problems = append(res.Problems, Problem{File: path, Message: "対応するログファイルがありません"})
			}
		}
	}
	prev := ""
	var lastSeq uint64
	for i, path := range files {
		res.Files++
		problem := func(msg string) {
			res.Problems = append(res.Problems, Problem{File: path, Message: msg})
		}
		want, err := readManifest(path)
		if errors.Is(err, os.ErrNotExist) {
			if i < len(files)-1 || strings.HasSuffix(path, ".gz") {
				problem("日次マニフェストがありません")
			}
		} else if err != nil {
			problem(err.Error())
		}
		f, err := openLog(path)
		if err != nil {
			if _, ok := errors.AsType[*os.PathError](err); ok {
				return nil, err
			}
			problem(err.Error())
			continue
		}
		h := sha256.New()
		sc := logScanner(io.TeeReader(cancelableReader{ctx, f}, h))
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Bytes()
			bad := func(seq uint64, msg string) {
				res.Problems = append(res.Problems, Problem{File: path, Line: lineNo, Seq: seq, Message: msg})
			}
			var r Record
			if err := json.Unmarshal(line, &r); err != nil {
				bad(0, "壊れた行 (JSON として読めません): "+err.Error())
				continue
			}
			res.Records++
			if res.FirstSeq == 0 {
				res.FirstSeq = r.Seq
			}
			if r.Seq == 0 {
				bad(r.Seq, "通番が不正です")
			}
			if lastSeq != 0 && r.Seq != lastSeq+1 {
				bad(r.Seq, fmt.Sprintf("通番が連続していません (直前 %d)", lastSeq))
			}
			lastSeq = r.Seq
			res.LastSeq = r.Seq
			if r.Hash == "" {
				prev = ""
				bad(r.Seq, "ハッシュがないため検証できません")
				continue
			}
			body, ok := stripHash(line)
			if !ok {
				bad(r.Seq, "hash フィールドの位置が不正です")
				continue
			}
			if got := chainHash(r.Prev, body); got != r.Hash {
				bad(r.Seq, "ハッシュ値が一致しません (行が改変されています)")
			}
			if (prev != "" && r.Prev != prev) || (r.Seq == 1 && r.Prev != genesis) || len(r.Prev) != 64 {
				bad(r.Seq, "直前の行とのハッシュチェーンが切れています (行の削除・挿入・入替)")
			}
			prev = r.Hash
		}
		f.Close()
		if err := sc.Err(); err != nil {
			if _, compressed := f.(*gzipLog); !compressed || ctx.Err() != nil {
				return nil, err
			}
			problem("gzip の読み取りに失敗しました: " + err.Error())
		} else if want != "" && hex.EncodeToString(h.Sum(nil)) != want {
			problem(digestMismatch)
		}
	}
	res.OK = len(res.Problems) == 0
	return res, ctx.Err()
}

type cancelableReader struct {
	ctx context.Context
	r   io.Reader
}

func (r cancelableReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func stripHash(line []byte) ([]byte, bool) {
	n := len(hashKey) + 64 + 2
	if len(line) < n+1 || !bytes.HasSuffix(line, []byte(`"}`)) {
		return nil, false
	}
	i := len(line) - n
	if string(line[i:i+len(hashKey)]) != hashKey {
		return nil, false
	}
	body := make([]byte, 0, i+1)
	body = append(body, line[:i]...)
	return append(body, '}'), true
}

const digestMismatch = "ファイル全体の SHA-256 がマニフェストと一致しません (日次確定後に改変されています)"

func readManifest(path string) (string, error) {
	data, err := os.ReadFile(strings.TrimSuffix(path, ".gz") + ".sha256")
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return "", errors.New("マニフェストが空です")
	}
	return fields[0], nil
}

func checkDigest(ctx context.Context, path, want string) error {
	f, err := openLog(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, cancelableReader{ctx, f}); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New(digestMismatch)
	}
	return nil
}
