// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"net/netip"
	"sort"
)

// PrefixSet answers "is this address inside any of these CIDRs" with a few
// map lookups, one per prefix length in use, instead of a linear scan.
type PrefixSet struct {
	m     map[netip.Prefix]struct{}
	lens4 []int
	lens6 []int
}

func NewPrefixSet(prefixes []netip.Prefix) *PrefixSet {
	s := &PrefixSet{m: make(map[netip.Prefix]struct{}, len(prefixes))}
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for _, p := range prefixes {
		p = p.Masked()
		s.m[p] = struct{}{}
		if p.Addr().Is4() {
			if !seen4[p.Bits()] {
				seen4[p.Bits()] = true
				s.lens4 = append(s.lens4, p.Bits())
			}
		} else if !seen6[p.Bits()] {
			seen6[p.Bits()] = true
			s.lens6 = append(s.lens6, p.Bits())
		}
	}
	sort.Ints(s.lens4)
	sort.Ints(s.lens6)
	return s
}

func (s *PrefixSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.m)
}

func (s *PrefixSet) Contains(a netip.Addr) bool {
	if s == nil || len(s.m) == 0 {
		return false
	}
	a = a.Unmap()
	lens := s.lens6
	if a.Is4() {
		lens = s.lens4
	}
	for _, l := range lens {
		p, err := a.Prefix(l)
		if err != nil {
			continue
		}
		if _, ok := s.m[p]; ok {
			return true
		}
	}
	return false
}

// specialPurpose lists ranges that must never be reachable through a public
// proxy: private, loopback, link-local, CGNAT, documentation, multicast,
// reserved and translation prefixes that can embed private IPv4 addresses.
var specialPurpose = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"168.63.129.16/32", "192.31.196.0/24", "192.52.193.0/24", "192.175.48.0/24", "2620:4f:8000::/48",
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) *PrefixSet {
	ps := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return NewPrefixSet(ps)
}

// IsSpecialPurpose reports whether a is a non-global address.
func IsSpecialPurpose(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is6() && (a.As16()[0]&0xe0 != 0x20 || a.Zone() != "") {
		return true
	} // only global unicast 2000::/3
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsInterfaceLocalMulticast() || a.IsLinkLocalMulticast() {
		return true
	}
	return specialPurpose.Contains(a)
}
