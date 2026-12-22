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
func (x *session) copy(dst io.Writer, src io.Reader, up bool) error {
	buf := buffers{}.Get()
	defer buffers{}.Put(buf)
	w := meteredWriter{x, dst, &x.active.Down, &x.server.stats.BytesDown}
	if up {
		w.count, w.total = &x.active.Up, &x.server.stats.BytesUp
	}
	// Hide WriterTo (in particular TCP splice) to meter every chunk.
	_, err := io.CopyBuffer(w, struct{ io.Reader }{src}, buf)
	return err
}

func halfClose(w io.Writer) bool {
	if c, ok := w.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite() == nil
	}
	return false
}

// relay waits for both directions. A client FIN must still allow a final reply.
func (x *session) relay(in io.Reader, out io.Writer, abortClient func(), backend io.ReadWriteCloser) {
	abort := sync.OnceFunc(func() { backend.Close(); abortClient() })
	defer onCancel(x.ctx, abort)()
	upload := make(chan error, 1)
	go func() {
		err := x.copy(backend, in, true)
		if err != nil || !halfClose(backend) {
			abort()
		}
		upload <- err
	}()
	err := x.copy(out, backend, false)
	if err != nil {
		abort()
	} else if !halfClose(out) {
		abortClient()
	}
	upErr := <-upload
	if err != nil && !errors.Is(err, net.ErrClosed) {
		x.failure(guard.UpstreamError, err)
	} else if upErr != nil && !errors.Is(upErr, net.ErrClosed) && !errors.Is(upErr, io.ErrClosedPipe) {
		x.failure(guard.ClientClosed, upErr)
	}
}
