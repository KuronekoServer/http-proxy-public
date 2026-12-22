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

import "time"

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
	Prev       string `json:"prev,omitempty"`
	Hash       string `json:"hash,omitempty"`

	StartTime time.Time `json:"-"`
	EndTime   time.Time `json:"-"`
}

// ParsedTime returns the end time of a record read back from a file.
func (r *Record) ParsedTime() (time.Time, error) { return time.Parse(TimeLayout, r.Time) }

// ParsedStart returns the start time of a record read back from a file.
func (r *Record) ParsedStart() (time.Time, error) { return time.Parse(TimeLayout, r.Start) }
