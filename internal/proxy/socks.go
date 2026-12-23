// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

func socksReply(c net.Conn, code byte, bound netip.AddrPort) error {
	var b [22]byte
	b[0], b[1], b[3] = 5, code, 1
	n := 10
	if bound.IsValid() {
		if bound.Addr().Is6() {
			b[3] = 4
			n = 22
		}
		copy(b[4:], bound.Addr().AsSlice())
		binary.BigEndian.PutUint16(b[n-2:], bound.Port())
	}
	_, err := c.Write(b[:n])
	return err
}

func socksCode(err error) byte {
	switch reasonOf(err, guard.ConnectFailed) {
	case guard.DestIPDenied, guard.SelfDenied, guard.DomainDenied, guard.DestBusy, guard.DestRateLimited:
		return 2
	case guard.DNSFailure, guard.ConnectTimeout:
		return 4
	case guard.BadRequest:
		return 8
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return 5
	case errors.Is(err, syscall.ENETUNREACH):
		return 3
	case errors.Is(err, syscall.EHOSTUNREACH):
		return 4
	}
	return 1
}

func (s *Server) socks(raw *trackedConn) {
	defer raw.Close()
	if s.stopping.Load() {
		return
	}
	x := s.begin(context.Background(), raw.info, "SOCKS5", "HANDSHAKE", "", true)
	defer x.finish()
	defer onCancel(x.ctx, x.ci.close)()
	var c net.Conn = raw
	c.SetDeadline(time.Now().Add(s.cfg.Limits.HeaderTimeout.Duration))
	if raw.info.name == "socks5_tls" {
		c = tls.Server(c, s.cert.config())
		defer c.Close()
	}
	var buf [256]byte
	read := func(n int) bool {
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			x.failure(guard.BadRequest, err)
			return false
		}
		return true
	}
	if !read(2) {
		return
	}
	if buf[0] != 5 {
		x.failure(guard.BadRequest, nil)
		return
	}
	n := int(buf[1])
	if !read(n) {
		return
	}
	auth := byte(255)
	for _, m := range buf[:n] {
		if m == 0 {
			auth = 0
			break
		}
	}
	if _, err := c.Write([]byte{5, auth}); err != nil {
		x.failure(guard.ClientClosed, err)
		return
	}
	if auth != 0 {
		x.record.Status = 255
		x.failure(guard.MethodDenied, nil)
		return
	}
	deny := func(code byte, r guard.Reason, err error) {
		x.record.Status = int(code)
		x.failure(r, err)
		_ = socksReply(c, code, netip.AddrPort{})
	}
	if !read(4) {
		return
	}
	if buf[0] != 5 || buf[2] != 0 {
		deny(1, guard.BadRequest, nil)
		return
	}
	cmd := buf[1]
	x.record.Method = map[byte]string{1: "CONNECT", 2: "BIND", 3: "UDP ASSOCIATE"}[cmd]
	var host string
	switch buf[3] {
	case 1, 4:
		n := 4
		if buf[3] == 4 {
			n = 16
		}
		if !read(n) {
			return
		}
		a, _ := netip.AddrFromSlice(buf[:n])
		host = a.Unmap().String()
	case 3:
		if !read(1) {
			return
		}
		n := int(buf[0])
		if n == 0 {
			deny(8, guard.BadRequest, nil)
			return
		}
		if !read(n) {
			return
		}
		host = string(buf[:n])
	default:
		deny(8, guard.BadRequest, nil)
		return
	}
	if !read(2) {
		return
	}
	// Closing with unread address bytes can reset TCP and lose the denial.
	if r := s.guard.AllowRequest(x.ci.client.Addr()); r != guard.OK {
		deny(2, r, nil)
		return
	}
	if cmd != 1 {
		deny(7, guard.MethodDenied, nil)
		return
	}
	port := int(binary.BigEndian.Uint16(buf[:2]))
	x.target(host, port)
	x.record.URL = accesslog.BoundTarget(net.JoinHostPort(host, strconv.Itoa(port)))
	x.active.SetTarget(x.record.URL)
	if r := s.guard.CheckPort(port, guard.KindSOCKS); r != guard.OK {
		deny(2, r, nil)
		return
	}
	c.SetDeadline(time.Now().Add(s.cfg.Limits.ConnectTimeout.Duration + s.cfg.Limits.HeaderTimeout.Duration))
	dst, err := s.dialer.Dial(x.ctx, host, port)
	if err != nil {
		deny(socksCode(err), reasonOf(err, guard.ConnectFailed), err)
		return
	}
	defer dst.Close()
	x.connected(dst)
	if err := socksReply(c, 0, addr(dst.LocalAddr())); err != nil {
		x.failure(guard.ClientClosed, err)
		return
	}
	c.SetDeadline(time.Time{})
	x.relay(c, c, x.ci.close, dst)
}
