// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
)

func autoGuard(t *testing.T, c *config.Config) *Guard {
	t.Helper()
	g, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestAutoBanRules(t *testing.T) {
	for _, rule := range []string{"TRAP_DOMAIN", "LOGIN_ATTEMPTS", "DEST_ATTEMPTS", "SCAN"} {
		t.Run(rule, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := config.Default()
				ab := &c.AutoBan
				ab.StateFile = ""
				ab.ExemptCIDRs = []string{"2001:db8::3/128"}
				ab.TrapDomains = []string{" *.BÜCHER.example. "}
				ab.LoginPaths = []string{"wp-login.php", "XMLRPC.php"}
				ab.LoginAttempts, ab.DestAttempts, ab.ScanFailures = 3, 3, 3
				g := autoGuard(t, c)
				a, b, exempt, other := ip("2001:db8::1"), ip("2001:db8::2"), ip("2001:db8::3"), ip("192.0.2.1")
				var calls int
				g.OnBan = func(ban Ban) {
					calls++
					g.TopClients(1)
					if !g.IsBanned(a) || ban.Prefix != g.KeyPrefix(a) || ban.Reason != "auto: "+rule {
						t.Fatal(ban)
					}
				}
				event := func(client netip.Addr, i int) Reason {
					switch rule {
					case "LOGIN_ATTEMPTS":
						return g.CheckTarget(client, fmt.Sprintf("%d.example", i), 80, KindHTTP, []string{"/WP-LOGIN.php", "/x/xmlrpc.php", "/a/b/wp-login.PHP"}[i])
					case "DEST_ATTEMPTS":
						return g.CheckTarget(client, []string{"BÜCHER.test.", "xn--bcher-kva.test", "bücher.test"}[i], 443, Kind(i), "")
					case "SCAN":
						g.Failure(client, "a.example", 80+i, DNSFailure)
						return OK
					}
					return g.CheckTarget(client, "x.XN--BCHER-KVA.EXAMPLE.", 443, KindSOCKS, "")
				}
				for i := range 3 {
					if r := event(exempt, i); (rule == "TRAP_DOMAIN" && r != DomainDenied) || (rule != "TRAP_DOMAIN" && r != OK) {
						t.Fatal("exempt", r)
					}
				}
				want := Banned
				if rule == "TRAP_DOMAIN" {
					want = DomainDenied
					if g.CheckTarget(a, "notbücher.example", 80, KindHTTP, "") != OK {
						t.Fatal("partial label")
					}
				} else {
					if rule == "SCAN" {
						want = OK
					}
					if event(a, 0) != OK || event(b, 1) != OK {
						t.Fatal("early ban")
					}
					if rule == "DEST_ATTEMPTS" {
						time.Sleep(time.Minute)
					} else {
						time.Sleep(10 * time.Minute)
					}
					if event(a, 0) != OK || event(b, 1) != OK || event(other, 2) != OK {
						t.Fatal("window or client isolation")
					}
				}
				if len(g.Bans()) != 0 || calls != 0 {
					t.Fatal("early ban")
				}
				if got := event(b, 2); got != want || calls != 1 || !g.IsBanned(b) || g.IsBanned(other) || g.IsBanned(exempt) {
					t.Fatal(got, g.Bans(), calls)
				}
				release, r := g.AdmitConn(exempt)
				if r != OK {
					t.Fatal(r)
				}
				release()
			})
		})
	}
}

func TestAutoBanDisabledAndLegacy(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		c := config.Default()
		c.AutoBan.StateFile = ""
		c.AutoBan.Enabled = enabled
		c.AutoBan.Violations = 2
		if !enabled {
			c.AutoBan.TrapDomains = []string{"example"}
			c.AutoBan.LoginPaths = []string{"login"}
			c.AutoBan.LoginAttempts, c.AutoBan.DestAttempts, c.AutoBan.ScanFailures = 1, 1, 1
		}
		g := autoGuard(t, c)
		a := ip("192.0.2.1")
		for range 4 {
			if g.CheckTarget(a, "a.example", 80, KindHTTP, "/login") != OK {
				t.Fatal("new rule unexpectedly enabled")
			}
			g.Failure(a, "a.example", 80, DNSFailure)
		}
		if len(g.clients[shardOf(a)].m) != 0 {
			t.Fatal("allocated tracking state")
		}
		g.Violation(a, PortDenied)
		g.Violation(a, PortDenied)
		if g.IsBanned(a) != enabled || enabled && g.Bans()[0].Reason != "auto: DENIED_PORT" {
			t.Fatal(g.Bans())
		}
	}
}

func TestBoundedTargets(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = ""
	c.AutoBan.DestAttempts = 300
	c.AutoBan.ScanFailures = config.MaxScanFailures
	g := autoGuard(t, c)
	a := ip("192.0.2.1")
	hit := func(host string, port int) Reason { return g.CheckTarget(a, host, port, KindConnect, "") }
	for i := range 299 {
		if hit("hot.example", 443) != OK {
			t.Fatal(i)
		}
		if i%4 == 0 {
			hit(fmt.Sprintf("%d.example", i), 443)
		}
	}
	for i := range 5000 {
		hit(fmt.Sprintf("%d.example", i), 443)
		g.Failure(a, "FAILED.example.", 443, ConnectTimeout)
		g.Failure(a, "failed.example", 443, DestIPDenied)
	}
	hit("hot.example", 80)
	s := g.clients[shardOf(a)].m[a].abuse
	if len(s.dests) != trackedDestinations || len(s.failures) != 1 || g.IsBanned(a) || hit("hot.example.", 443) != Banned {
		t.Fatal("lost hot target or merged counts", g.Bans())
	}
	g.Unban(g.KeyPrefix(a))
	for i := 1; i < config.MaxScanFailures; i++ {
		g.Failure(a, "a.example", i, PortDenied)
	}
	s = g.clients[shardOf(a)].m[a].abuse
	if len(s.failures) != config.MaxScanFailures-1 || g.IsBanned(a) {
		t.Fatal("distinct targets")
	}
	g.Failure(a, "b.example", 1, ConnectFailed)
	if !g.IsBanned(a) {
		t.Fatal("missing scan ban")
	}
}

func TestAutoBanLongWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := config.Default()
		c.AutoBan.StateFile = ""
		c.AutoBan.LoginAttempts = 2
		c.AutoBan.LoginWindow.Duration = 15 * time.Minute
		c.AutoBan.LoginPaths = []string{"login"}
		c.Limits.PerIPBandwidth, c.Limits.PerDestBandwidth = 0, 0
		g := autoGuard(t, c)
		go g.Run(t.Context())
		a := ip("192.0.2.1")
		synctest.Wait()
		if g.CheckTarget(a, "a.example", 80, KindHTTP, "/login") != OK {
			t.Fatal("first request denied")
		}
		time.Sleep(12 * time.Minute)
		synctest.Wait()
		if g.CheckTarget(a, "b.example", 80, KindHTTP, "/login") != Banned {
			t.Fatal("idle cleanup lost a live window")
		}
	})
}

func TestAutoBanConcurrent(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = ""
	c.AutoBan.DestAttempts = 10
	c.AutoBan.MaxBanDuration.Duration = 24 * time.Hour
	g := autoGuard(t, c)
	var hooks, allowed atomic.Int32
	g.OnBan = func(Ban) { hooks.Add(1) }
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if g.CheckTarget(ip("192.0.2.1"), "a.example", 443, KindConnect, "") == OK {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if hooks.Load() != 1 || allowed.Load() != 9 {
		t.Fatal(hooks.Load(), allowed.Load())
	}
}

func TestBanHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := config.Default()
		path := filepath.Join(t.TempDir(), "bans.json")
		c.AutoBan.StateFile = path
		c.AutoBan.Violations = 1
		c.AutoBan.MaxBanDuration.Duration = 10 * time.Hour
		a := ip("192.0.2.1")
		// The old format contains only the original Ban fields.
		raw := fmt.Sprintf(`[{"prefix":"192.0.2.1/32","source":"auto","reason":"old","created":%q,"expires":%q}]`,
			time.Now().Format(time.RFC3339), time.Now().Add(time.Hour).Format(time.RFC3339))
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		g := autoGuard(t, c)
		if !g.IsBanned(a) {
			t.Fatal("old active ban missing")
		}
		for i, want := range []time.Duration{4 * time.Hour, 10 * time.Hour, 10 * time.Hour, time.Hour, time.Hour} {
			time.Sleep(time.Until(g.Bans()[0].Expires))
			if i == 3 {
				time.Sleep(10 * time.Hour)
			}
			g.bans.expire(time.Now())
			if len(g.Bans()) != 0 || g.IsBanned(a) || g.AllowRequest(a) != OK {
				t.Fatal("expired history visible")
			}
			if i == 4 && !g.Unban(g.KeyPrefix(a)) {
				t.Fatal("manual unban of history")
			}
			if err := g.FlushBans(); err != nil {
				t.Fatal(err)
			}
			g = autoGuard(t, c)
			g.Violation(a, BadRequest)
			if got := g.Bans()[0].Expires.Sub(time.Now()); got != want {
				t.Fatalf("step %d: got %v, want %v", i, got, want)
			}
		}
		g.Unban(g.KeyPrefix(a))
		g.Violation(a, BadRequest)
		if g.Bans()[0].Expires.Sub(time.Now()) != time.Hour {
			t.Fatal("active unban retained history")
		}
	})
}

func TestBanHistoryCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := config.Default()
		c.AutoBan.StateFile = ""
		c.AutoBan.MaxBanDuration.Duration = 24 * time.Hour
		g := autoGuard(t, c)
		g.Ban(loopPrefix(0), time.Minute, "", "auto")
		for i := 1; i < maxAutoBans; i++ {
			g.Ban(loopPrefix(i), time.Hour, "", "auto")
		}
		time.Sleep(time.Minute)
		g.bans.expire(time.Now())
		if len(g.bans.auto) != maxAutoBans || len(g.Bans()) != maxAutoBans-1 {
			t.Fatal("history outside cap")
		}
		g.Ban(loopPrefix(maxAutoBans), time.Hour, "", "auto")
		if len(g.bans.m) != maxAutoBans || g.bans.m[loopPrefix(0)] != nil || len(g.Bans()) != maxAutoBans {
			t.Fatal("evicted live ban")
		}
	})
}

func TestBanDurationModes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := ip("192.0.2.1")
		c := config.Default()
		c.AutoBan.StateFile = ""
		c.AutoBan.Violations = 1
		g := autoGuard(t, c)
		for range 2 {
			g.Violation(a, BadRequest)
			if g.Bans()[0].Expires.Sub(time.Now()) != time.Hour {
				t.Fatal("constant duration changed")
			}
			time.Sleep(time.Hour)
		}
		c.AutoBan.BanDuration.Duration = 0
		c.AutoBan.MaxBanDuration.Duration = 24 * time.Hour
		g = autoGuard(t, c)
		g.Violation(a, BadRequest)
		time.Sleep(48 * time.Hour)
		if !g.IsBanned(a) || !g.Bans()[0].Expires.IsZero() {
			t.Fatal("permanent ban expired")
		}
	})
}
