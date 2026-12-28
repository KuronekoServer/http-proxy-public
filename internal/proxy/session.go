// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/KuronekoServer/http-proxy-public/internal/stats"
)

type session struct {
	server  *Server
	ci      *connection
	ctx     context.Context
	cancel  context.CancelFunc
	active  *stats.Session
	record  *accesslog.Record
	limiter *guard.Bandwidth
}

func (ci *connection) record(proto, method, target string) *accesslog.Record {
	return &accesslog.Record{StartTime: time.Now(), ConnID: ci.id, Listener: ci.name, Proto: proto, Method: method,
		ClientIP: ci.client.Addr().String(), ClientPort: int(ci.client.Port()), LocalIP: ci.local.Addr().String(), LocalPort: int(ci.local.Port()),
		URL: accesslog.BoundTarget(target), Result: string(guard.Success)}
}

func (s *Server) begin(parent context.Context, ci *connection, proto, method, target string, tunnel bool) *session {
	proto = strings.Clone(proto) // net/http may slice the entire request line.
	rec := ci.record(proto, method, target)
	a := &stats.Session{ConnID: ci.id, Listener: ci.name, Proto: proto, Client: ci.client.String(), Target: rec.URL, Start: rec.StartTime, Tunnel: tunnel}
	ctx, cancel := context.WithCancel(parent)
	x := &session{s, ci, ctx, cancel, a, rec, s.guard.Bandwidth(ci.client.Addr())}
	s.stats.Requests.Add(1)
	s.stats.Register(a, func(string) { cancel() })
	if s.stopping.Load() {
		a.Stop("SHUTDOWN")
	}
	return x
}

func (x *session) target(host string, port int) {
	x.record.DestHost, x.record.DestPort = host, port
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		x.record.DestIP = ip.Unmap().String()
	}
}

func (x *session) connected(c net.Conn) {
	out := addr(c.LocalAddr())
	x.record.OutIP, x.record.OutPort = out.Addr().String(), int(out.Port())
	x.record.DestIP = addr(c.RemoteAddr()).Addr().String()
}

func (x *session) failure(r guard.Reason, err error) {
	if x.ctx.Err() == nil && !errors.Is(err, context.Canceled) {
		x.server.guard.Failure(x.ci.client.Addr(), x.record.DestHost, x.record.DestPort, r)
	}
	// Keep the detailed dial reason for protocol replies and in the error
	// text, but group outbound connection failures in the access log.
	if r == guard.ConnectFailed || r == guard.ConnectTimeout {
		r = guard.UpstreamError
	}
	x.record.Result = string(r)
	if err != nil {
		x.record.Error = err.Error()
	}
	if strings.HasPrefix(string(r), "DENIED_") || r == guard.BadRequest {
		x.server.stats.Deny(string(r))
		switch r {
		case guard.PortDenied, guard.DestIPDenied, guard.DomainDenied, guard.SelfDenied, guard.MethodDenied, guard.BadRequest:
			x.server.guard.Violation(x.ci.client.Addr(), r)
		}
	}
}

func (x *session) finish() {
	x.server.stats.Unregister(x.active)
	x.cancel()
	if x.record.Result == string(guard.ConsentDenied) {
		x.server.refuse(x.ci.name, guard.ConsentDenied, x.ci.client, x.ci.local, time.Now())
		return
	}
	if reason := x.active.StopReason(); reason != "" && x.record.Result != string(guard.ConsentAccepted) {
		x.record.Result = reason
	}
	x.record.EndTime = time.Now()
	x.record.BytesUp, x.record.BytesDown = x.active.Up.Load(), x.active.Down.Load()
	x.server.logRecord(x.ci.client.Addr(), x.record)
}

func (s *Server) logRecord(client netip.Addr, r *accesslog.Record) {
	end := r.EndTime
	size := s.logs.Log(r)
	if client.IsValid() {
		s.guard.LogBytes(client, end, size)
	}
}

// Ensure callbacks never touch a ResponseWriter after ServeHTTP returns.
func onCancel(ctx context.Context, fn func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); fn() })
	return func() {
		if !stop() {
			<-done
		}
	}
}

type buffers struct{}

var pool = sync.Pool{New: func() any { return new([32 << 10]byte) }}

func (buffers) Get() []byte  { return pool.Get().(*[32 << 10]byte)[:] }
func (buffers) Put(b []byte) { pool.Put((*[32 << 10]byte)(b)) }

type meteredWriter struct {
	x            *session
	dst          io.Writer
	count, total *atomic.Int64
}

func (w meteredWriter) Write(b []byte) (int, error) {
	if l := w.x.limiter; l != nil {
		if err := l.WaitN(w.x.ctx, len(b)); err != nil {
			return 0, err
		}
	}
	n, err := w.dst.Write(b)
	w.count.Add(int64(n))
	w.total.Add(int64(n))
	return n, err
}

func halfClose(w io.Writer) bool {
	if c, ok := w.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite() == nil
	}
	return false
}

// relay records the first observed end, even when a FIN leaves the other
// direction open for a final reply. Closing both endpoints is a separate step.
func (x *session) relay(in io.Reader, out io.Writer, abortClient func(), backend io.ReadWriteCloser) {
	var first sync.Once
	var reason guard.Reason
	var cause error
	ended := func(side guard.Reason, err error) {
		first.Do(func() {
			// The cancellation callback may still be waiting to run.
			if canceled := x.ctx.Err(); canceled != nil {
				side, err = guard.ClientClosed, canceled
			}
			reason, cause = side, err
		})
	}
	closeBoth := sync.OnceFunc(func() {
		abortClient()
		backend.Close()
	})
	cancelRelay := func() {
		ended(guard.ClientClosed, x.ctx.Err())
		closeBoth()
	}
	stop := onCancel(x.ctx, cancelRelay)

	pump := func(src io.Reader, dst meteredWriter, readSide, writeSide guard.Reason) {
		// Idle tunnels need only a small first read in each direction.
		const initial = 1024
		buf := make([]byte, initial)
		for {
			n, err := src.Read(buf)
			if x.ctx.Err() != nil {
				cancelRelay()
				return
			}
			// Read can return the final bytes and EOF together. Record it
			// before a write or half-close can trigger another event.
			if err == io.EOF && readSide == guard.UpstreamError {
				ended(guard.Success, nil)
			} else if err != nil {
				ended(readSide, err)
			}
			if n > 0 {
				written, writeErr := dst.Write(buf[:n])
				if writeErr == nil && written != n {
					writeErr = io.ErrShortWrite
				}
				if writeErr != nil {
					// The local page pipe can finish a refusal before the
					// upload ends. Let its final reply drain to the client.
					if writeSide == guard.UpstreamError && writeErr == io.ErrClosedPipe && x.server.cfg.Consent.Enabled && x.record.OutIP == "" {
						return
					}
					ended(writeSide, writeErr)
					closeBoth()
					return
				}
			}
			if err != nil {
				if err != io.EOF || !halfClose(dst.dst) {
					closeBoth()
				}
				return
			}
			if n == initial && len(buf) == initial {
				buf = buffers{}.Get()
				defer buffers{}.Put(buf)
			}
		}
	}
	upload := make(chan struct{})
	go func() {
		defer close(upload)
		pump(in, meteredWriter{x, backend, &x.active.Up, &x.server.stats.BytesUp}, guard.ClientClosed, guard.UpstreamError)
	}()
	pump(backend, meteredWriter{x, out, &x.active.Down, &x.server.stats.BytesDown}, guard.UpstreamError, guard.ClientClosed)
	<-upload
	stop()

	// Only the final counters include writes racing the first end. An opaque
	// tunnel cannot distinguish a trailing alert from interrupted payload.
	if reason == guard.ClientClosed && x.active.Up.Load() > 0 && x.active.Down.Load() > 0 {
		return
	}
	if reason != guard.Success {
		x.failure(reason, cause)
	}
}
