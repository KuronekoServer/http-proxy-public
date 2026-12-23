// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Package accesslog writes the evidential access log.
//
// Design goals (see docs/LOGGING.md):
//   - one JSON object per line, one line per request / tunnel / SOCKS session
//   - unambiguous timestamps with an explicit UTC offset, millisecond precision
//   - both sides of the relay: client IP:port + accepting IP:port, and the
//     proxy's outbound IP:port + destination IP:port, so that an abuse report
//     from a destination ("your IP x, port y, at time t") maps to one client
//   - tamper evidence: every line carries the SHA-256 of the previous line
//     (hash chain) and every closed file gets a .sha256 manifest
package accesslog

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// TimeLayout is RFC 3339 with milliseconds and a numeric offset.
const TimeLayout = "2006-01-02T15:04:05.000-07:00"

// Record is one access log entry. Field order is part of the file format.
type Record struct {
	Seq        uint64 `json:"seq"`
	Time       string `json:"time"`  // end of the request/session
	Start      string `json:"start"` // start of the request/session
	DurationMs int64  `json:"duration_ms"`
	ConnID     string `json:"conn_id"`
	Listener   string `json:"listener"` // http | https | http3 | socks5 | socks5_tls
	Proto      string `json:"proto"`    // HTTP/1.1 | HTTP/2.0 | HTTP/3.0 | SOCKS5
	ClientIP   string `json:"client_ip"`
	ClientPort int    `json:"client_port"`
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url,omitempty"`
	DestHost   string `json:"dest_host,omitempty"`
	DestIP     string `json:"dest_ip,omitempty"`
	DestPort   int    `json:"dest_port,omitempty"`
	OutIP      string `json:"out_ip,omitempty"`
	OutPort    int    `json:"out_port,omitempty"`
	Status     int    `json:"status"`
	Result     string `json:"result"`
	BytesUp    int64  `json:"bytes_up"`   // client -> destination
	BytesDown  int64  `json:"bytes_down"` // destination -> client
	UserAgent  string `json:"user_agent,omitempty"`
	Error      string `json:"error,omitempty"`
	Repeat     int    `json:"repeat,omitempty"`
	Prev       string `json:"prev,omitempty"`
	Hash       string `json:"hash,omitempty"`

	StartTime time.Time `json:"-"`
	EndTime   time.Time `json:"-"`
}

// ParsedTime returns the end time of a record read back from a file.
func (r *Record) ParsedTime() (time.Time, error) { return time.Parse(TimeLayout, r.Time) }

// ParsedStart returns the start time of a record read back from a file.
func (r *Record) ParsedStart() (time.Time, error) { return time.Parse(TimeLayout, r.Start) }

func BoundTarget(s string) string {
	target, _ := bounded(s, 1024)
	return target
}

// Budget the escaped JSON contents too. Even a short substring can pin a whole request.
func bounded(s string, limit int) (string, int) {
	original := len(s)
	s = strings.ToValidUTF8(s, "�")
	end, size := jsonPrefix(s, limit)
	if end == len(s) {
		return strings.Clone(s), size
	}
	marker := "...[truncated " + strconv.Itoa(original) + " bytes]"
	end, size = jsonPrefix(s[:end], limit-len(marker))
	return s[:end] + marker, size + len(marker)
}

func jsonPrefix(s string, limit int) (int, int) {
	size := 0
	for i, c := range s {
		n := utf8.RuneLen(c)
		switch c {
		case '"', '\\', '\b', '\f', '\n', '\r', '\t':
			n = 2
		default:
			if c < 0x20 || c == '\u2028' || c == '\u2029' {
				n = 6
			}
		}
		if size+n > limit {
			return i, size
		}
		size += n
	}
	return len(s), size
}

// Estimate the uncompressed line, allowing 20 digits for the writer's sequence.
func (r *Record) prepare(chain bool) int {
	const base = 195 + 2*len(TimeLayout) + 19 + 1 // required fields, timestamps, seq, LF
	size := base + len(r.ConnID) + len(r.Listener) + len(r.Proto) + len(r.ClientIP) + len(r.LocalIP) + len(r.Result)
	for _, n := range []int64{r.DurationMs, int64(r.ClientPort), int64(r.LocalPort), int64(r.Status), r.BytesUp, r.BytesDown} {
		size += len(strconv.FormatInt(n, 10)) - 1
	}
	if chain {
		size += 2 * (len(hashKey) + 64 + 1)
	}
	if r.DestIP != "" {
		size += len(`,"dest_ip":""`) + len(r.DestIP)
	}
	if r.OutIP != "" {
		size += len(`,"out_ip":""`) + len(r.OutIP)
	}
	if r.DestPort != 0 {
		size += len(`,"dest_port":65535`)
	}
	if r.OutPort != 0 {
		size += len(`,"out_port":65535`)
	}
	if r.Repeat != 0 {
		size += len(`,"repeat":`) + len(strconv.Itoa(r.Repeat))
	}
	field := func(p *string, key string, limit int) {
		if *p != "" {
			value, n := bounded(*p, limit)
			*p = value
			size += len(key) + 6 + n
		}
	}
	field(&r.URL, "url", 1024)
	field(&r.UserAgent, "user_agent", 256)
	field(&r.Error, "error", 512)
	field(&r.Method, "method", 32)
	field(&r.DestHost, "dest_host", 255)
	return size
}
