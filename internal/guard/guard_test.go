// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"context"
	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

var ip = netip.MustParseAddr

func TestSpecial(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "0.1.1.1", "::", "::1", "::ffff:10.1.1.1", "::192.168.1.1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002:7f00:1::1", "100.64.2.1", "169.254.169.254", "fe80::1%eth0", "fc00::1", "192.0.2.1", "239.0.0.1", "198.18.0.1", "2001:db8::1", "ff02::1", "3fff::1"} {
		if !IsSpecialPurpose(ip(s)) {
			t.Error(s)
		}
	}
	for _, s := range []string{"8.8.8.8", "::ffff:1.1.1.1", "2606:4700:4700::1111"} {
		if IsSpecialPurpose(ip(s)) {
			t.Error(s)
		}
	}
}

func TestDefaultPorts(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = ""
	g, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	for port := -1; port <= 65536; port++ {
		web := port >= 1 && port <= 65535 && port != 25
		socks := port == 80 || port == 443
		if (g.CheckPort(port, KindHTTP) == OK) != web || (g.CheckPort(port, KindConnect) == OK) != web ||
			(g.CheckPort(port, KindSOCKS) == OK) != socks {
			t.Fatalf("incorrect default policy for port %d", port)
		}
	}
}

func TestPortRanges(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = ""
	c.ACL.AllowedPorts = []config.PortRange{
		{First: 83, Last: 85}, {First: 80, Last: 82}, {First: 80, Last: 80},
		{First: 84, Last: 90}, {First: 92, Last: 92},
		{First: 65535, Last: 65535}, {First: 25, Last: 25}, {First: 1000, Last: 2000},
	}
	c.ACL.ConnectPorts = nil
	c.SOCKS5.AllowedPorts = []config.PortRange{{First: 1, Last: 65535}}
	g, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.httpPorts) != 5 || len(g.socksPorts) != 1 || c.ACL.AllowedPorts[0].First != 83 {
		t.Fatal("expected compact intervals without changing config")
	}
	for port := 1; port <= 65535; port++ {
		web := port == 25 || port >= 80 && port <= 90 || port == 92 || port >= 1000 && port <= 2000 || port == 65535
		if (g.CheckPort(port, KindHTTP) == OK) != web || g.CheckPort(port, KindConnect) != PortDenied ||
			g.CheckPort(port, KindSOCKS) != OK {
			t.Fatalf("incorrect custom policy for port %d", port)
		}
	}
}

func BenchmarkCheckPort(b *testing.B) {
	cfg := config.Default()
	g := Guard{connectPorts: portSet(cfg.ACL.ConnectPorts)}
	b.ReportAllocs()
	for b.Loop() {
		g.CheckPort(443, KindConnect)
	}
}

func TestACL(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = ""
	c.ACL.AllowClientCIDRs = []string{"::ffff:192.0.2.0/120", "2001:db8::/32"}
	c.ACL.DenyClientCIDRs = []string{"192.0.2.11"}
	c.ACL.DenyDomains = []string{"*.example.org"}
	c.ACL.DenyDestCIDRs = []string{"8.8.8.0/24"}
	g, err := New(c, []netip.Addr{ip("1.1.1.1")})
	if err != nil {
		t.Fatal(err)
	}
	for s, want := range map[string]Reason{"192.0.2.1": OK, "::ffff:192.0.2.11": ClientDenied, "2001:db8:1::1": OK, "2001:db9::1": ClientDenied, "192.0.3.2": ClientDenied} {
		release, got := g.AdmitConn(ip(s))
		if got != want {
			t.Errorf("%s got %s", s, got)
		}
		if release != nil {
			release()
		}
	}
	if g.CheckDestIP(ip("::ffff:1.1.1.1")) != SelfDenied || g.CheckDestIP(ip("8.8.8.8")) != DestIPDenied || g.CheckDomain("A.EXAMPLE.ORG.") != DomainDenied || g.CheckDomain("goodexample.org") != OK {
		t.Fatal("ACL mismatch")
	}
}

func TestLimitsAndAutoBan(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = filepath.Join(t.TempDir(), "bans.json")
	c.AutoBan.Violations = 3
	c.Limits.PerIPMaxConnections = 1
	c.Limits.PerIPConnRate, c.Limits.PerIPRequestRate, c.Limits.PerDestConnRate = 0.001, 0.001, 0.001
	c.Limits.PerIPConnBurst, c.Limits.PerIPRequestBurst, c.Limits.PerDestConnBurst = 1, 1, 1
	c.Limits.PerDestMaxConnections = 1
	c.Limits.PerIPBandwidth = 1024
	g, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := ip("2001:db8::1"), ip("2001:db8::2")
	release, r := g.AdmitConn(a)
	if r != OK {
		t.Fatal(r)
	}
	if _, r = g.AdmitConn(b); r != TooManyConns {
		t.Fatal(r)
	}
	release()
	release()
	if g.GlobalConns() != 0 || g.Bandwidth(a) != g.Bandwidth(b) {
		t.Fatal("prefix accounting")
	}
	if _, r = g.AdmitConn(b); r != ConnRateLimited {
		t.Fatal(r)
	}
	if g.AllowRequest(a) != OK || g.AllowRequest(b) != ReqRateLimited || g.AllowRequest(a) != Banned {
		t.Fatal("auto ban")
	}
	if err := g.FlushBans(); err != nil {
		t.Fatal(err)
	}
	g, err = New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, r = g.AdmitConn(b); r != Banned {
		t.Fatal("ban not saved")
	}
	if !g.Unban(g.KeyPrefix(a)) || g.IsBanned(b) {
		t.Fatal("unban")
	}
	g.Ban(g.KeyPrefix(a), time.Nanosecond, "test", "manual")
	time.Sleep(time.Millisecond)
	if g.IsBanned(b) {
		t.Fatal("expired")
	}
	release, r = g.AcquireDest(a)
	if r != OK {
		t.Fatal(r)
	}
	if _, r = g.AcquireDest(a); r != DestBusy {
		t.Fatal(r)
	}
	release()
	if _, r = g.AcquireDest(a); r != DestRateLimited {
		t.Fatal(r)
	}
}
func TestGlobalLimit(t *testing.T) {
	c := config.Default()
	c.Limits.MaxConnections = 1
	c.AutoBan.StateFile = ""
	g, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 100)
	for i := range 100 {
		go func() { _, r := g.AdmitConn(netip.AddrFrom4([4]byte{1, 1, 1, byte(i)})); done <- r == OK }()
	}
	n := 0
	for range 100 {
		if <-done {
			n++
		}
	}
	if n != 1 || g.GlobalConns() != 1 {
		t.Fatal(n)
	}
}
func TestBandwidth(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = ""
	c.Limits.PerIPBandwidth = 32768
	g, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	go g.Run(t.Context())
	b := g.Bandwidth(ip("192.0.2.1"))
	if err := b.WaitN(t.Context(), 32768); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := b.WaitN(ctx, 32768); err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	ctx2, end := context.WithTimeout(t.Context(), 2*time.Second)
	defer end()
	if err := b.WaitN(ctx2, 4096); err != nil {
		t.Fatal(err)
	}
}
