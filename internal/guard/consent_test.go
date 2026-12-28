// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
)

func consentConfig() *config.Config {
	c := config.Default()
	c.Consent.Enabled = true
	c.Consent.StateFile, c.AutoBan.StateFile = "", ""
	return c
}

func TestConsentKeysAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := consentConfig()
		c.Consent.ExemptCIDRs = []string{"192.0.2.1"}
		c.AutoBan.ExemptCIDRs = []string{"192.0.2.2"}
		g := autoGuard(t, c)
		for _, a := range []netip.Addr{ip("192.0.2.1"), ip("::ffff:192.0.2.2")} {
			if until, ok := g.Consent(a); !ok || !until.IsZero() {
				t.Fatal(a)
			}
		}
		a, b := ip("2001:db8::1"), ip("2001:db8::2")
		if !g.AcceptConsent(a) {
			t.Fatal("grant")
		}
		want := time.Now().Add(24 * time.Hour)
		time.Sleep(time.Hour)
		if !g.AcceptConsent(b) {
			t.Fatal("repeat")
		}
		if until, ok := g.Consent(b); !ok || !until.Equal(want) {
			t.Fatal(until, ok)
		}
		for _, other := range []netip.Addr{ip("192.0.2.3"), ip("2001:db8:0:1::1")} {
			if _, ok := g.Consent(other); ok {
				t.Fatal(other)
			}
		}
		time.Sleep(time.Until(want))
		if _, ok := g.Consent(a); ok {
			t.Fatal("expired")
		}
	})
}

func TestConsentRevocation(t *testing.T) {
	c := consentConfig()
	c.AutoBan.Violations = 1
	g := autoGuard(t, c)
	a, b, other := ip("192.0.2.1"), ip("192.0.2.2"), ip("2001:db8::1")
	for _, client := range []netip.Addr{a, b, other} {
		g.AcceptConsent(client)
	}
	p := netip.MustParsePrefix("192.0.2.0/24")
	g.Ban(p, 0, "test", "manual")
	if g.AcceptConsent(b) {
		t.Fatal("banned grant")
	}
	g.Unban(p)
	for _, client := range []netip.Addr{a, b} {
		if _, ok := g.Consent(client); ok {
			t.Fatal(client)
		}
	}
	if _, ok := g.Consent(other); !ok {
		t.Fatal("unrelated prefix")
	}
	g.Violation(other, BadRequest)
	if !g.IsBanned(other) || g.AcceptConsent(other) {
		t.Fatal("auto ban")
	}
	g.Unban(g.KeyPrefix(other))
	if _, ok := g.Consent(other); ok {
		t.Fatal("auto ban did not revoke")
	}
	g.AcceptConsent(other)
	g.Ban(netip.MustParsePrefix("2001:db8::2/128"), 0, "test", "manual")
	if _, ok := g.Consent(other); ok {
		t.Fatal("narrow ban")
	}
	g.Violation(a, BadRequest)
	if g.IsBanned(a) {
		t.Fatal("pre-consent violation")
	}
}

func TestConsentCap(t *testing.T) {
	g := autoGuard(t, consentConfig())
	store := g.bans.consents
	now := time.Now()
	for i := range maxConsents + 1 {
		a := netip.AddrFrom4([4]byte{127, byte(i >> 16), byte(i >> 8), byte(i)})
		store.put(g.KeyPrefix(a), now.Add(time.Hour-time.Duration(i)*time.Millisecond))
	}
	if len(store.queue) != maxConsents || len(store.entries) != maxConsents || store.queue[0].Expires != now.Add(time.Hour-(maxConsents-1)*time.Millisecond) {
		t.Fatal("wrong eviction")
	}
}

func TestConsentPersistence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := consentConfig()
		c.Limits.PerIPBandwidth, c.Limits.PerDestBandwidth = 0, 0
		path := filepath.Join(t.TempDir(), "state", "consents.json")
		c.Consent.StateFile = path
		a, b := ip("192.0.2.1"), ip("2001:db8::1")
		g := autoGuard(t, c)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go g.Run(ctx)
		synctest.Wait()
		g.AcceptConsent(a)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("early save", err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		info, err := os.Stat(path)
		if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatal(info, err)
		}
		if _, ok := autoGuard(t, c).Consent(a); !ok {
			t.Fatal("missing snapshot")
		}
		g.Ban(g.KeyPrefix(a), time.Hour, "test", "manual")
		g.AcceptConsent(b)
		cancel()
		synctest.Wait()
		saved := autoGuard(t, c)
		if _, ok := saved.Consent(a); ok {
			t.Fatal("revoked grant restored")
		}
		if _, ok := saved.Consent(b); !ok {
			t.Fatal("lost shutdown grant")
		}
		c.Consent.TermsVersion = "next"
		if _, ok := autoGuard(t, c).Consent(b); ok {
			t.Fatal("old version")
		}
		c.Consent.TermsVersion = ""
		time.Sleep(24 * time.Hour)
		if _, ok := autoGuard(t, c).Consent(b); ok {
			t.Fatal("expired on disk")
		}
		if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(c, nil); err == nil {
			t.Fatal("accepted corrupt state")
		}
		c.Consent.Enabled = false
		if _, ok := autoGuard(t, c).Consent(a); !ok {
			t.Fatal("disabled")
		}
	})
}

func TestConsentConcurrent(t *testing.T) {
	c := consentConfig()
	c.Consent.StateFile = filepath.Join(t.TempDir(), "consents.json")
	g := autoGuard(t, c)
	a := ip("192.0.2.1")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 100 {
				g.AcceptConsent(a)
				g.Consent(a)
			}
			if err := g.FlushConsents(); err != nil {
				t.Error(err)
			}
		})
	}
	g.Ban(g.KeyPrefix(a), 0, "test", "manual")
	wg.Wait()
	if _, ok := g.Consent(a); ok {
		t.Fatal("grant raced ban")
	}
}
