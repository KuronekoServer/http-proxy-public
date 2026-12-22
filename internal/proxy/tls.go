// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certReloader re-reads the certificate when the file changes, so renewals
// (e.g. by an ACME client) apply without a restart.
type certReloader struct {
	certFile, keyFile string

	mu      sync.RWMutex
	cert    *tls.Certificate
	modTime time.Time
	checked time.Time
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	c := &certReloader{certFile: certFile, keyFile: keyFile}
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *certReloader) load() error {
	st, err := os.Stat(c.certFile)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.cert, c.modTime, c.checked = &cert, st.ModTime(), time.Now()
	c.mu.Unlock()
	return nil
}

func (c *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	cert, checked, mod := c.cert, c.checked, c.modTime
	c.mu.RUnlock()
	if time.Since(checked) > time.Minute {
		c.mu.Lock()
		c.checked = time.Now()
		c.mu.Unlock()
		if st, err := os.Stat(c.certFile); err == nil && !st.ModTime().Equal(mod) {
			if err := c.load(); err != nil {
				slog.Warn("certificate reload failed, keeping the old one", "err", err)
			} else {
				slog.Info("certificate reloaded", "file", c.certFile)
				c.mu.RLock()
				cert = c.cert
				c.mu.RUnlock()
			}
		}
	}
	return cert, nil
}

func (c *certReloader) config(nextProtos ...string) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: c.GetCertificate,
		NextProtos:     nextProtos,
	}
}
