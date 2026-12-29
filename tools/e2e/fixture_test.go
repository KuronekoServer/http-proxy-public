// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Package e2e exercises the compiled CLI in an isolated network namespace.
// Run via tools/e2e/run.sh. Ordinary unit tests require no external processes.
package e2e

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
	"golang.org/x/crypto/bcrypt"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
)

const (
	originIP = "11.0.0.1" // local route, never assigned to a proxy interface
	plain    = "127.0.0.1:18080"
	secure   = "127.0.0.1:18443"
	socks    = "127.0.0.1:11080"
	socksTLS = "127.0.0.1:11081"
	admin    = "127.0.0.1:19090"
	password = "test-only"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	bin, dir, up, tlsUp string
	cmd                 *exec.Cmd
	done                chan error
}

func start(t *testing.T, load bool) *fixture {
	t.Helper()
	bin := os.Getenv("KPROXY_BIN")
	if bin == "" {
		t.Skip("run tools/e2e/run.sh in Linux CI")
	}
	f := &fixture{bin: bin, dir: t.TempDir(), done: make(chan error, 1)}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/peer" {
			fmt.Fprint(w, r.RemoteAddr)
			return
		}
		fmt.Fprint(w, "kproxy-ok")
	})
	origin := func(tls bool) *httptest.Server {
		ln, err := net.Listen("tcp4", originIP+":0")
		check(t, err)
		s := &httptest.Server{Listener: ln, Config: &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}}
		if tls {
			s.StartTLS()
		} else {
			s.Start()
		}
		t.Cleanup(s.Close)
		return s
	}
	up, https := origin(false), origin(true)
	f.up, f.tlsUp = up.Listener.Addr().String(), https.Listener.Addr().String()
	write := func(name string, data []byte) { check(t, os.WriteFile(filepath.Join(f.dir, name), data, 0600)) }
	cert := https.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	check(t, err)
	write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	check(t, err)
	cfg := config.Default()
	cfg.Listen = config.Listen{HTTP: []string{plain}, HTTPS: []string{secure}, HTTP3: []string{secure}, SOCKS5: []string{socks}, SOCKS5TLS: []string{socksTLS}}
	cfg.TLS = config.TLS{CertFile: "cert.pem", KeyFile: "key.pem"}
	cfg.Dashboard.Enabled = true
	cfg.Dashboard.Listen = admin
	cfg.Dashboard.PasswordHash = string(hash)
	cfg.ACL.AllowClientCIDRs = []string{"127.0.0.0/8"}
	cfg.ACL.DenyPrivateDestinations = true
	upPort := up.Listener.Addr().(*net.TCPAddr).Port
	cfg.ACL.AllowedPorts = config.Ports(upPort)
	cfg.ACL.ConnectPorts = config.Ports(upPort, https.Listener.Addr().(*net.TCPAddr).Port)
	cfg.SOCKS5.AllowedPorts = cfg.ACL.AllowedPorts
	cfg.AutoBan.Violations = 2
	cfg.Limits.PerIPMaxConnections = 2
	cfg.Limits.PerIPRequestRate = 0.01
	cfg.Limits.PerIPRequestBurst = 10
	// Only the repeated successful clients use .1. Load isolation uses
	// .3 and .4, and the integration abuse checks use .5 through .7.
	cfg.AutoBan.ExemptCIDRs = []string{"127.0.0.1/32"}
	if load {
		cfg.AutoBan.Enabled = false
		cfg.Limits.PerIPMaxConnections = 64
		cfg.Limits.PerIPConnRate = 0
		cfg.Limits.PerIPRequestRate = 0
		cfg.Limits.PerDestConnRate = 0
		cfg.Limits.PerIPBandwidth = 0
		cfg.Limits.PerDestBandwidth = 0
		cfg.Limits.IdleTimeout.Duration = time.Second
	}
	data, err := yaml.Marshal(cfg)
	check(t, err)
	write("config.yaml", data)
	f.cmd = exec.Command(bin, "serve", "-config", "config.yaml")
	f.cmd.Dir = f.dir
	f.cmd.Stdout, f.cmd.Stderr = os.Stdout, os.Stderr
	check(t, f.cmd.Start())
	go func() { f.done <- f.cmd.Wait(); close(f.done) }()
	t.Cleanup(func() {
		select {
		case <-f.done:
		default:
			f.cmd.Process.Kill()
			<-f.done
		}
	})
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		select {
		case err := <-f.done:
			t.Fatalf("early exit: %v", err)
		default:
		}
		c, err := net.DialTimeout("tcp", plain, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return f
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("kproxy not ready")
	return nil
}

func (f *fixture) stop(t *testing.T) {
	t.Helper()
	check(t, f.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case err := <-f.done:
		check(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("SIGTERM timeout")
	}
	t.Log("SIGTERM: exit 0")
}

func (f *fixture) logs(t *testing.T, code int, args ...string) string {
	t.Helper()
	cmd := exec.Command(f.bin, append([]string{"logs"}, args...)...)
	cmd.Dir = f.dir
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code {
		t.Fatalf("logs %v: %v\n%s", args, err, out)
	}
	t.Logf("logs %s: exit %d", strings.Join(args, " "), code)
	return string(out)
}

var dashboard = &http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second}

func api(t *testing.T, path string, out any) {
	t.Helper()
	req, err := http.NewRequest("GET", "http://"+admin+"/api/"+path, nil)
	check(t, err)
	req.SetBasicAuth("admin", password)
	resp, err := dashboard.Do(req)
	check(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	check(t, err)
	if resp.StatusCode != 200 {
		t.Fatalf("dashboard %s: %s", path, resp.Status)
	}
	check(t, json.Unmarshal(b, out))
}
