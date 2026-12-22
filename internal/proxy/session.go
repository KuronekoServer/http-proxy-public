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

func (s *Server) begin(parent context.Context, ci *connection, proto, method, target string, tunnel bool) *session {
	now := time.Now()
	rec := &accesslog.Record{StartTime: now, ConnID: ci.id, Listener: ci.name, Proto: proto, Method: method,
		ClientIP: ci.client.Addr().String(), ClientPort: int(ci.client.Port()), LocalIP: ci.local.Addr().String(), LocalPort: int(ci.local.Port()),
		URL: target, Result: string(guard.Success)}
	a := &stats.Session{ConnID: ci.id, Listener: ci.name, Proto: proto, Client: ci.client.String(), Target: target, Start: now, Tunnel: tunnel}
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
	if ip, err := netip.ParseAddr(host); err == nil {
		x.record.DestIP = ip.Unmap().String()
	}
}

func (x *session) connected(c net.Conn) {
	out := addr(c.LocalAddr())
	x.record.OutIP, x.record.OutPort = out.Addr().String(), int(out.Port())
	x.record.DestIP = addr(c.RemoteAddr()).Addr().String()
}

func (x *session) failure(r guard.Reason, err error) {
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
	if reason := x.active.StopReason(); reason != "" {
		x.record.Result = reason
	}
	x.record.EndTime = time.Now()
	x.record.BytesUp, x.record.BytesDown = x.active.Up.Load(), x.active.Down.Load()
	x.server.logs.Log(x.record)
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

// io.Copy returns a single error for both endpoints. Keep track of whether
// there was a chunk in flight when the destination failed.
type relayWriter struct {
	meteredWriter
	failed bool
}

func (w *relayWriter) Write(p []byte) (int, error) {
	// A read can return buffered data after stream cancellation. Don't start
	// another write (or blame the bandwidth limiter for the cancellation).
	if err := w.x.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.meteredWriter.Write(p)
	w.failed = err != nil || n != len(p)
	return n, err
}

func (x *session) copy(dst io.Writer, src io.Reader, up bool) (err error, writeFailed bool) {
	buf := buffers{}.Get()
	defer buffers{}.Put(buf)
	w := relayWriter{meteredWriter: meteredWriter{x, dst, &x.active.Down, &x.server.stats.BytesDown}}
	if up {
		w.count, w.total = &x.active.Up, &x.server.stats.BytesUp
	}
	// Hide WriterTo (in particular TCP splice) to meter every chunk.
	_, err = io.CopyBuffer(&w, struct{ io.Reader }{src}, buf)
	return err, w.failed
}

func halfClose(w io.Writer) bool {
	if c, ok := w.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite() == nil
	}
	return false
}

// relay waits for both directions. A client FIN must still allow a final reply.
func (x *session) relay(in io.Reader, out io.Writer, abortClient func(), backend io.ReadWriteCloser) {
	// Record the initiating event before closing either endpoint. The other
	// copy may then report a local close, cancellation or stream reset.
	var once sync.Once
	var reason guard.Reason
	var cause error
	var pending net.Conn
	abort := func(r guard.Reason, err error) {
		once.Do(func() {
			if r == guard.UpstreamError && (x.ctx.Err() != nil || errors.Is(err, context.Canceled)) {
				r, err = guard.ClientClosed, context.Canceled
			}
			reason, cause = r, err
			abortClient()
			// A reset can land between two writes of a large response.
			// Let the download reader observe queued data before Close
			// discards it. Bound this check even for a keep-alive origin.
			if r == guard.ClientClosed && x.active.StopReason() == "" && x.active.Down.Load() > 0 {
				if c, ok := backend.(net.Conn); ok && c.SetDeadline(time.Now().Add(5*time.Millisecond)) == nil {
					pending = c
					return
				}
			}
			backend.Close()
		})
	}
	stop := onCancel(x.ctx, func() { abort(guard.ClientClosed, x.ctx.Err()) })
	upload := make(chan struct{})
	go func() {
		defer close(upload)
		err, writeFailed := x.copy(backend, in, true)
		switch {
		case writeFailed:
			abort(guard.UpstreamError, err)
		case err != nil:
			abort(guard.ClientClosed, err)
		case !halfClose(backend):
			abort(guard.Success, nil)
		}
	}()
	err, interrupted := x.copy(out, backend, false)
	switch {
	case interrupted:
		abort(guard.ClientClosed, err)
	case err != nil:
		abort(guard.UpstreamError, err)
	case !halfClose(out):
		abort(guard.Success, nil)
	}
	if err != nil && pending != nil {
		// abort has joined the first closer. Only this goroutine reads
		// the origin. Data beyond the read racing cancellation proves
		// the origin was still sending. Never forward or count this byte.
		if !interrupted && errors.Is(err, context.Canceled) {
			var b [1]byte
			if n, _ := pending.Read(b[:]); n > 0 {
				interrupted = true
			}
		}
		pending.Close()
	}
	<-upload
	stop()
	switch reason {
	case guard.ClientClosed:
		// CONNECT is opaque. A reset between chunks after a two-way
		// exchange can be the client's normal way to end the tunnel.
		// A failed downstream write is evidence of an interrupted reply,
		// even if the request context was canceled first.
		if interrupted {
			x.failure(reason, err)
		} else if err != nil && (x.active.Up.Load() == 0 || x.active.Down.Load() == 0) {
			x.failure(reason, cause)
		}
	case guard.UpstreamError:
		x.failure(reason, cause)
	}
}
