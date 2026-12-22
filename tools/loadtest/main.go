// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Command loadtest runs a bounded mixed workload against the local CI fixture.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	httpProxy  = "127.0.0.1:18080"
	socksProxy = "127.0.0.1:11080"
	limit      = 64
)

var protocols = [...]string{"HTTP", "CONNECT", "SOCKS5"}

// Use a fresh connection per sample. Include proxy negotiation, transfer and
// response validation in latency, without relying on environment proxy settings.
func request(kind int, target, source string) error {
	d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	proxy := httpProxy
	if kind == 2 {
		proxy = socksProxy
	}
	c, err := d.Dial("tcp4", proxy)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c)
	path := "/"
	switch kind {
	case 0:
		path = "http://" + target + "/"
	case 1:
		if _, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if err != nil {
			return err
		}
		if resp.StatusCode != 200 {
			return fmt.Errorf("CONNECT: %s", resp.Status)
		}
	case 2:
		dst, err := net.ResolveTCPAddr("tcp4", target)
		if err != nil {
			return err
		}
		var reply [10]byte
		if _, err = c.Write([]byte{5, 1, 0}); err != nil {
			return err
		}
		if _, err = io.ReadFull(br, reply[:2]); err != nil {
			return err
		}
		if reply[0] != 5 || reply[1] != 0 {
			return fmt.Errorf("SOCKS greeting %x", reply[:2])
		}
		msg := append([]byte{5, 1, 0, 1}, dst.IP.To4()...)
		if _, err = c.Write(append(msg, byte(dst.Port>>8), byte(dst.Port))); err != nil {
			return err
		}
		if _, err = io.ReadFull(br, reply[:]); err != nil {
			return err
		}
		if reply[0] != 5 || reply[1] != 0 || reply[3] != 1 {
			return fmt.Errorf("SOCKS reply %x", reply)
		}
	}
	if _, err = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, target); err != nil {
		return err
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 || string(b) != "kproxy-ok" {
		return fmt.Errorf("%s: %.100s", resp.Status, b)
	}
	return nil
}

// Hold incomplete headers on the fixture's loopback listener. The harness
// independently checks the server's denial counters and active connection count.
func isolation(target string) error {
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.3")}}
	for i := 0; i < limit+16; i++ {
		c, err := d.Dial("tcp4", httpProxy)
		if err != nil {
			return err
		}
		defer c.Close()
		if i < limit {
			if _, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: "); err != nil {
				return err
			}
			continue
		}
		c.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if n, err := c.Read(b[:]); n != 0 || err == nil || os.IsTimeout(err) {
			return fmt.Errorf("excess connection %d not rejected: %v", i, err)
		}
	}
	start := time.Now()
	if err := request(0, target, "127.0.0.4"); err != nil {
		return err
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		return fmt.Errorf("second client took %v", elapsed)
	}
	fmt.Printf("\nPartial headers: %d held, 16 rejected. Second IP: HTTP 200 in %v.\n", limit, time.Since(start))
	return nil
}

func main() {
	target := flag.String("upstream", "", "local fixture IPv4:port")
	workers := flag.Int("clients", 48, "concurrent clients (1..48)")
	rounds := flag.Int("rounds", 120, "requests per worker (3..240)")
	flag.Parse()
	addr, err := netip.ParseAddrPort(*target)
	if err != nil || addr.Port() == 0 || !addr.Addr().Is4() || *workers < 1 || *workers > 48 || *rounds < 3 || *rounds > 240 {
		flag.Usage()
		os.Exit(2)
	}
	// The test origin must be local even when invoked outside the harness.
	probe, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: addr.Addr().AsSlice()})
	if err != nil || addr.Addr().IsUnspecified() {
		fmt.Fprintln(os.Stderr, "expected a local fixture address")
		os.Exit(2)
	}
	probe.Close()
	type sample struct {
		kind    int
		latency time.Duration
		err     error
	}
	results := make(chan sample, *workers)
	var wg sync.WaitGroup
	start := time.Now()
	for i := range *workers {
		wg.Go(func() {
			for j := range *rounds {
				kind := (i + j) % len(protocols)
				begin := time.Now()
				err := request(kind, *target, "127.0.0.1")
				results <- sample{kind, time.Since(begin), err}
			}
		})
	}
	go func() { wg.Wait(); close(results) }()
	var timings [3][]time.Duration
	var failures [3]int
	var messages [3]map[string]int
	for r := range results {
		if r.err != nil {
			if messages[r.kind] == nil {
				messages[r.kind] = make(map[string]int)
			}
			messages[r.kind][r.err.Error()]++
			failures[r.kind]++
		} else {
			timings[r.kind] = append(timings[r.kind], r.latency)
		}
	}
	fmt.Printf("### kproxy load (%d clients, %.2f s)\n\n| Protocol | Requests | Errors | p99 (ms) |\n|---|---:|---:|---:|\n", *workers, time.Since(start).Seconds())
	failed := false
	for i, name := range protocols {
		for _, msg := range slices.Sorted(maps.Keys(messages[i])) {
			fmt.Fprintf(os.Stderr, "%s %dx %s\n", name, messages[i][msg], msg)
		}
		v := timings[i]
		slices.Sort(v)
		n := len(v) + failures[i]
		var p99 time.Duration
		if len(v) > 0 {
			p99 = v[(99*len(v)-1)/100]
		}
		fmt.Printf("| %s | %d | %d | %.2f |\n", name, n, failures[i], float64(p99)/float64(time.Millisecond))
		if len(v) == 0 || failures[i]*1000 > n {
			failed = true
		}
	}
	if err := isolation(*target); err != nil {
		fmt.Fprintln(os.Stderr, "isolation:", err)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}
