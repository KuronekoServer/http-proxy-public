// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Package config loads and validates the proxy configuration file (YAML).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

// Duration is a time.Duration that is written as "10s", "5m" in YAML.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q", n.Line, s)
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// ByteSize accepts plain integers or values such as "512KB", "10MB", "1GB" (powers of 1024).
type ByteSize int64

func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := ParseByteSize(s)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*b = ByteSize(v)
	return nil
}

// ParseByteSize parses "123", "64KB", "10MB", "1GB".
func ParseByteSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suffix) {
			mult = u.mult
			s = strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			break
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 || v > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid byte size %q", s)
	}
	return v * mult, nil
}

type Config struct {
	Server    Server    `yaml:"server"`
	Listen    Listen    `yaml:"listen"`
	TLS       TLS       `yaml:"tls"`
	Dashboard Dashboard `yaml:"dashboard"`
	Limits    Limits    `yaml:"limits"`
	ACL       ACL       `yaml:"acl"`
	AutoBan   AutoBan   `yaml:"autoban"`
	Consent   Consent   `yaml:"consent"`
	SOCKS5    SOCKS5    `yaml:"socks5"`
	Log       Log       `yaml:"log"`
}

// Server holds identity settings, modelled on Squid's visible_hostname,
// cache_mgr, httpd_suppress_version_string, via and forwarded_for.
type Server struct {
	VisibleHostname    string `yaml:"visible_hostname"` // Squid: visible_hostname
	AbuseContact       string `yaml:"abuse_contact"`    // Squid: cache_mgr
	OperatorName       string `yaml:"operator_name"`
	ServiceName        string `yaml:"service_name"`
	ServiceDescription string `yaml:"service_description"`
	TermsURL           string `yaml:"terms_url"`
	PrivacyURL         string `yaml:"privacy_url"`
	PolicyURL          string `yaml:"policy_url"`       // Legacy fallback for terms_url.
	SuppressVersion    bool   `yaml:"suppress_version"` // Squid: httpd_suppress_version_string
	Via                bool   `yaml:"via"`              // Squid: via
	// ForwardedFor: on | off | delete | transparent (Squid: forwarded_for)
	ForwardedFor string `yaml:"forwarded_for"`
	Timezone     string `yaml:"timezone"`
	// SelfAddresses lists public addresses of this host that are not visible on
	// local interfaces (e.g. behind 1:1 NAT). They are never proxied to (loop prevention).
	SelfAddresses []string `yaml:"self_addresses"`
}

// Listen separates plain-text and TLS endpoints.
type Listen struct {
	HTTP      []string `yaml:"http"`       // plain HTTP proxy (HTTP/1.1, CONNECT)
	HTTPS     []string `yaml:"https"`      // TLS proxy (HTTP/1.1 + HTTP/2)
	HTTP3     []string `yaml:"http3"`      // QUIC / HTTP/3 proxy (UDP)
	SOCKS5    []string `yaml:"socks5"`     // plain SOCKS5
	SOCKS5TLS []string `yaml:"socks5_tls"` // SOCKS5 over TLS
}

type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type Dashboard struct {
	Enabled      bool     `yaml:"enabled"`
	Listen       string   `yaml:"listen"`
	TLS          bool     `yaml:"tls"` // serve the dashboard with the proxy certificate
	Username     string   `yaml:"username"`
	PasswordHash string   `yaml:"password_hash"` // bcrypt, create with `kproxy hash-password`
	AllowedCIDRs []string `yaml:"allowed_cidrs"`
}

type Limits struct {
	MaxConnections        int      `yaml:"max_connections"`
	PerIPMaxConnections   int      `yaml:"per_ip_max_connections"`
	PerIPConnRate         float64  `yaml:"per_ip_conn_rate"`
	PerIPConnBurst        int      `yaml:"per_ip_conn_burst"`
	PerIPRequestRate      float64  `yaml:"per_ip_request_rate"`
	PerIPRequestBurst     int      `yaml:"per_ip_request_burst"`
	PerIPLogPerDay        ByteSize `yaml:"per_ip_log_per_day"`
	PerIPBandwidth        ByteSize `yaml:"per_ip_bandwidth"`   // bytes/sec per client, 0 = unlimited
	PerDestBandwidth      ByteSize `yaml:"per_dest_bandwidth"` // aggregate bytes sent per second per destination
	PerDestMaxConnections int      `yaml:"per_dest_max_connections"`
	PerDestConnRate       float64  `yaml:"per_dest_conn_rate"`
	PerDestConnBurst      int      `yaml:"per_dest_conn_burst"`
	IPv6PrefixLen         int      `yaml:"ipv6_prefix_len"`
	HeaderTimeout         Duration `yaml:"header_timeout"`
	IdleTimeout           Duration `yaml:"idle_timeout"`
	ConnectTimeout        Duration `yaml:"connect_timeout"`
	TunnelIdleTimeout     Duration `yaml:"tunnel_idle_timeout"`
	MaxTunnelDuration     Duration `yaml:"max_tunnel_duration"`
	MaxHeaderBytes        int      `yaml:"max_header_bytes"`
	MaxConcurrentStreams  int      `yaml:"max_concurrent_streams"` // HTTP/2 and HTTP/3
	QUICRetry             bool     `yaml:"quic_retry"`             // force QUIC address validation (anti-spoofing)
}

type ACL struct {
	AllowedPorts            []PortRange `yaml:"allowed_ports"` // plain HTTP forwarding
	ConnectPorts            []PortRange `yaml:"connect_ports"` // CONNECT tunnels (Squid: SSL_ports)
	DenyPrivateDestinations bool        `yaml:"deny_private_destinations"`
	AllowClientCIDRs        []string    `yaml:"allow_client_cidrs"`
	DenyClientCIDRs         []string    `yaml:"deny_client_cidrs"`
	DenyDestCIDRs           []string    `yaml:"deny_dest_cidrs"`
	DenyDomains             []string    `yaml:"deny_domains"`
	DenyDomainsFile         string      `yaml:"deny_domains_file"`
}

type AutoBan struct {
	Enabled        bool     `yaml:"enabled"`
	Violations     int      `yaml:"violations"`
	Window         Duration `yaml:"window"`
	TrapDomains    []string `yaml:"trap_domains"`
	LoginPaths     []string `yaml:"login_paths"`
	LoginAttempts  int      `yaml:"login_attempts"`
	LoginWindow    Duration `yaml:"login_window"`
	DestAttempts   int      `yaml:"dest_attempts"`
	DestWindow     Duration `yaml:"dest_window"`
	ScanFailures   int      `yaml:"scan_failures"`
	ScanWindow     Duration `yaml:"scan_window"`
	BanDuration    Duration `yaml:"ban_duration"`
	MaxBanDuration Duration `yaml:"max_ban_duration"`
	StateFile      string   `yaml:"state_file"`
	ExemptCIDRs    []string `yaml:"exempt_cidrs"`
}

type Consent struct {
	Enabled      bool     `yaml:"enabled"`
	Duration     Duration `yaml:"duration"`
	TermsVersion string   `yaml:"terms_version"`
	Difficulty   int      `yaml:"difficulty"`
	StateFile    string   `yaml:"state_file"`
	ExemptCIDRs  []string `yaml:"exempt_cidrs"`
}

type SOCKS5 struct {
	AllowedPorts []PortRange `yaml:"allowed_ports"`
}

type Log struct {
	Dir           string `yaml:"dir"`
	RetentionDays int    `yaml:"retention_days"`
	Compress      bool   `yaml:"compress"`
	HashChain     bool   `yaml:"hash_chain"`
	StripQuery    bool   `yaml:"strip_query"` // Squid: strip_query_terms
	LogUserAgent  bool   `yaml:"log_user_agent"`
	BufferSize    int    `yaml:"buffer_size"`
	Level         string `yaml:"level"` // operational log level: debug|info|warn|error
}

// Default returns the configuration used for omitted YAML fields.
func Default() *Config {
	return &Config{
		Server: Server{
			VisibleHostname: "proxy.example.com",
			AbuseContact:    "abuse@example.com",
			SuppressVersion: true,
			Via:             true,
			ForwardedFor:    "on",
			Timezone:        "Asia/Tokyo",
		},
		Listen: Listen{HTTP: []string{":8080"}},
		Dashboard: Dashboard{
			Listen:       "127.0.0.1:9090",
			Username:     "admin",
			AllowedCIDRs: []string{"127.0.0.0/8", "::1/128"},
		},
		Limits: Limits{
			MaxConnections:        20000,
			PerIPMaxConnections:   64,
			PerIPConnRate:         20,
			PerIPConnBurst:        60,
			PerIPRequestRate:      50,
			PerIPRequestBurst:     150,
			PerIPLogPerDay:        128 << 20,
			PerDestBandwidth:      8 << 20,
			PerIPBandwidth:        2 << 20,
			PerDestMaxConnections: 128,
			PerDestConnRate:       50,
			PerDestConnBurst:      100,
			IPv6PrefixLen:         64,
			HeaderTimeout:         Duration{10 * time.Second},
			IdleTimeout:           Duration{60 * time.Second},
			ConnectTimeout:        Duration{10 * time.Second},
			TunnelIdleTimeout:     Duration{5 * time.Minute},
			MaxTunnelDuration:     Duration{6 * time.Hour},
			MaxHeaderBytes:        32 << 10,
			MaxConcurrentStreams:  100,
			QUICRetry:             true,
		},
		ACL: ACL{
			AllowedPorts:            []PortRange{{1, 24}, {26, 65535}},
			ConnectPorts:            []PortRange{{1, 24}, {26, 65535}},
			DenyPrivateDestinations: true,
		},
		AutoBan: AutoBan{
			Enabled:     true,
			Violations:  100,
			Window:      Duration{time.Minute},
			LoginWindow: Duration{10 * time.Minute},
			DestWindow:  Duration{time.Minute},
			ScanWindow:  Duration{10 * time.Minute},
			BanDuration: Duration{time.Hour},
			StateFile:   "bans.json",
		},
		Consent: Consent{Duration: Duration{24 * time.Hour}, Difficulty: 18, StateFile: "consents.json"},
		SOCKS5:  SOCKS5{AllowedPorts: Ports(80, 443)},
		Log: Log{
			Dir:           "logs",
			RetentionDays: 180,
			HashChain:     true,
			StripQuery:    true,
			LogUserAgent:  true,
			BufferSize:    65536,
			Level:         "info",
		},
	}
}

// Load reads a YAML file on top of the defaults and validates it.
func Load(path string) (*Config, error) {
	cfg := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("%s: expected a single YAML document", path)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Location returns the timezone used for logs and error pages.
func (c *Config) Location() *time.Location {
	loc, err := time.LoadLocation(c.Server.Timezone)
	if err != nil {
		return time.Local
	}
	return loc
}

func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if a, err := mail.ParseAddress(c.Server.AbuseContact); err != nil || a.Address != c.Server.AbuseContact || strings.ContainsAny(c.Server.AbuseContact, "\r\n?#") {
		add("server.abuse_contact: a plain e-mail address is required")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`).MatchString(c.Server.VisibleHostname) {
		add("server.visible_hostname: expected hostname")
	}
	for _, field := range []struct{ name, value string }{
		{"terms_url", c.Server.TermsURL},
		{"privacy_url", c.Server.PrivacyURL},
		{"policy_url", c.Server.PolicyURL},
	} {
		if field.value == "" {
			continue
		}
		u, err := url.Parse(field.value)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
			add("server.%s: expected an HTTP(S) URL", field.name)
		}
	}
	for _, field := range []struct {
		name, value string
		maxRunes    int
	}{
		{"service_name", c.Server.ServiceName, 100},
		{"service_description", c.Server.ServiceDescription, 500},
	} {
		if !utf8.ValidString(field.value) || strings.ContainsFunc(field.value, unicode.IsControl) || utf8.RuneCountInString(field.value) > field.maxRunes {
			add("server.%s: expected valid UTF-8 with at most %d characters and no control characters", field.name, field.maxRunes)
		}
	}
	switch c.Server.ForwardedFor {
	case "on", "off", "delete", "transparent":
	default:
		add("server.forwarded_for: must be on, off, delete or transparent")
	}
	if _, err := time.LoadLocation(c.Server.Timezone); err != nil {
		add("server.timezone: %v", err)
	}
	for _, a := range c.Server.SelfAddresses {
		if _, err := netip.ParseAddr(a); err != nil {
			add("server.self_addresses: %v", err)
		}
	}
	needTLS := len(c.Listen.HTTPS) > 0 || len(c.Listen.HTTP3) > 0 || len(c.Listen.SOCKS5TLS) > 0 || (c.Dashboard.Enabled && c.Dashboard.TLS)
	if needTLS && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		add("tls.cert_file and tls.key_file are required for TLS listeners")
	}
	co := c.Consent
	if co.Duration.Duration <= 0 {
		add("consent.duration: must be positive")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9._-]{0,32}$`).MatchString(co.TermsVersion) {
		add("consent.terms_version: expected up to 32 letters (ASCII), digits, dots, underscores or hyphens")
	}
	if co.Difficulty < 0 || co.Difficulty > 24 {
		add("consent.difficulty: must be between 0 and 24")
	}
	if co.Enabled && len(c.Listen.HTTP) == 0 && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		add("consent.enabled: the consent page requires listen.http or both tls.cert_file and tls.key_file")
	}
	if co.Enabled && co.StateFile != "" && c.AutoBan.StateFile != "" {
		a, b := filepath.Clean(co.StateFile), filepath.Clean(c.AutoBan.StateFile)
		if a == b || a == b+".tmp" || b == a+".tmp" {
			add("consent.state_file: must not overlap autoban.state_file or its temporary file")
		}
	}
	if len(c.Listen.HTTP)+len(c.Listen.HTTPS)+len(c.Listen.HTTP3)+len(c.Listen.SOCKS5)+len(c.Listen.SOCKS5TLS) == 0 {
		add("listen: no listener configured")
	}
	if c.Dashboard.Enabled {
		if c.Dashboard.Username == "" || c.Dashboard.PasswordHash == "" {
			add("dashboard: username and password_hash are required (run `kproxy hash-password`)")
		}
		if !strings.HasPrefix(c.Dashboard.PasswordHash, "$2") && c.Dashboard.PasswordHash != "" {
			add("dashboard.password_hash: must be a bcrypt hash")
		}
	}
	for name, list := range map[string][]string{
		"acl.allow_client_cidrs":  c.ACL.AllowClientCIDRs,
		"acl.deny_client_cidrs":   c.ACL.DenyClientCIDRs,
		"acl.deny_dest_cidrs":     c.ACL.DenyDestCIDRs,
		"autoban.exempt_cidrs":    c.AutoBan.ExemptCIDRs,
		"consent.exempt_cidrs":    co.ExemptCIDRs,
		"dashboard.allowed_cidrs": c.Dashboard.AllowedCIDRs,
	} {
		for _, s := range list {
			if _, err := ParsePrefix(s); err != nil {
				add("%s: %v", name, err)
			}
		}
	}
	for name, ports := range map[string][]PortRange{
		"acl.allowed_ports":    c.ACL.AllowedPorts,
		"acl.connect_ports":    c.ACL.ConnectPorts,
		"socks5.allowed_ports": c.SOCKS5.AllowedPorts,
	} {
		for _, p := range ports {
			if p.First < 1 || p.Last > 65535 || p.First > p.Last {
				add("%s: invalid port range %d-%d (expected 1..65535 in ascending order)", name, p.First, p.Last)
			}
		}
	}
	l := c.Limits
	if l.PerIPLogPerDay < 0 {
		add("limits.per_ip_log_per_day: negative value")
	}
	if l.IPv6PrefixLen < 32 || l.IPv6PrefixLen > 128 {
		add("limits.ipv6_prefix_len: must be between 32 and 128")
	}
	if l.ConnectTimeout.Duration <= 0 || l.HeaderTimeout.Duration <= 0 {
		add("limits.connect_timeout and limits.header_timeout must be positive")
	}
	if l.IdleTimeout.Duration <= 0 || l.TunnelIdleTimeout.Duration <= 0 || l.MaxTunnelDuration.Duration <= 0 || l.MaxHeaderBytes < 1024 || l.MaxHeaderBytes > 256<<10 || l.MaxConcurrentStreams < 1 || l.MaxConcurrentStreams > 1024 {
		add("limits: positive timeouts, 1024..262144 header bytes and 1..1024 streams required")
	}
	if l.MaxConnections < 1 || l.PerIPMaxConnections < 0 || l.PerDestMaxConnections < 0 || l.PerIPBandwidth < 0 || l.PerDestBandwidth < 0 ||
		l.PerIPConnBurst < 0 || l.PerIPRequestBurst < 0 || l.PerDestConnBurst < 0 {
		add("limits: invalid connection or burst limit")
	}
	for _, v := range []float64{l.PerIPConnRate, l.PerIPRequestRate, l.PerDestConnRate} {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			add("limits: invalid rate")
		}
	}
	if c.Log.RetentionDays < 0 {
		add("log.retention_days: negative value")
	}
	ab := c.AutoBan
	if ab.Enabled && ab.BanDuration.Duration < 0 {
		add("autoban.ban_duration: negative value")
	}
	if d := ab.MaxBanDuration.Duration; d < 0 || d > 0 && d < ab.BanDuration.Duration {
		add("autoban.max_ban_duration: must be zero or at least ban_duration")
	}
	for _, rule := range []struct {
		count, window string
		n             int
		d             Duration
	}{
		{"violations", "window", ab.Violations, ab.Window},
		{"login_attempts", "login_window", ab.LoginAttempts, ab.LoginWindow},
		{"dest_attempts", "dest_window", ab.DestAttempts, ab.DestWindow},
		{"scan_failures", "scan_window", ab.ScanFailures, ab.ScanWindow},
	} {
		if !ab.Enabled && rule.count == "violations" {
			continue
		}
		if rule.n < 0 {
			add("autoban.%s: negative value", rule.count)
		}
		if rule.d.Duration < 0 || rule.n > 0 && rule.d.Duration == 0 {
			add("autoban.%s: must be positive when %s is enabled", rule.window, rule.count)
		}
	}
	if ab.ScanFailures > MaxScanFailures {
		add("autoban.scan_failures: must not exceed %d", MaxScanFailures)
	}
	for _, path := range ab.LoginPaths {
		if strings.TrimSpace(path) == "" || strings.Contains(path, "/") {
			add("autoban.login_paths: expected a non-empty path segment, got %q", path)
		}
	}
	if c.Log.Dir == "" {
		add("log.dir is required")
	}
	if c.Log.BufferSize <= 0 {
		c.Log.BufferSize = 65536
	}
	return errors.Join(errs...)
}

// MaxScanFailures bounds the number of distinct destination hashes per client.
const MaxScanFailures = 1024

// ParsePrefix accepts "1.2.3.0/24", "2001:db8::/32" or a single address.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("invalid mapped IPv4 prefix %q", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("unexpected zone in %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
