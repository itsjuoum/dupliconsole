package console

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
)

// SMTPConfig is the process-wide mail transport, configured from the
// environment so credentials are not stored in the database or rendered by
// the UI. Recipients and enablement remain per-installation settings.
type SMTPConfig struct {
	Host     string
	Port     int
	User     string
	Password string
	From     string
	TLS      bool
}

func (c SMTPConfig) Configured() bool {
	return strings.TrimSpace(c.Host) != "" && c.Port > 0 && strings.TrimSpace(c.From) != ""
}

// Config is the process configuration. Everything except the data directory
// and listen address has a safe default.
type Config struct {
	Addr                string
	DataDir             string
	BaseURL             string
	TrustedProxies      []netip.Prefix
	EnableRemoteActions bool
	SMTP                SMTPConfig
	TLSCertFile         string
	TLSKeyFile          string
	TLSMode             string // "auto" (generated self-signed), "custom", or "off"
}

// UsesTLS reports whether the built-in listener serves HTTPS.
func (c Config) UsesTLS() bool {
	if c.TLSCertFile != "" && c.TLSKeyFile != "" {
		return c.TLSMode != "off"
	}
	return c.TLSMode == "auto" || c.TLSMode == "custom"
}

// LoadConfig reads LISTEN_ADDR, DATA_DIR, BASE_URL, TRUSTED_PROXIES, SMTP_*
// and TLS_MODE/TLS_CERT_FILE/TLS_KEY_FILE.
func LoadConfig() (Config, error) {
	cfg := Config{
		Addr:    envOr("LISTEN_ADDR", ":8267"),
		DataDir: envOr("DATA_DIR", "./data"),
	}
	cfg.SMTP = SMTPConfig{
		Host:     strings.TrimSpace(os.Getenv("SMTP_HOST")),
		Port:     587,
		User:     strings.TrimSpace(os.Getenv("SMTP_USER")),
		Password: os.Getenv("SMTP_PASSWORD"),
		From:     strings.TrimSpace(os.Getenv("SMTP_FROM")),
		TLS:      true,
	}
	if raw := strings.TrimSpace(os.Getenv("SMTP_PORT")); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return cfg, errors.New("SMTP_PORT must be between 1 and 65535")
		}
		cfg.SMTP.Port = port
	}
	if raw, ok := os.LookupEnv("SMTP_TLS"); ok && strings.TrimSpace(raw) != "" {
		tlsOn, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return cfg, errors.New("SMTP_TLS must be true or false")
		}
		cfg.SMTP.TLS = tlsOn
	}
	if cfg.SMTP.Host != "" {
		if cfg.SMTP.From == "" {
			return cfg, errors.New("SMTP_FROM is required when SMTP_HOST is set")
		}
		if _, err := mail.ParseAddress(cfg.SMTP.From); err != nil {
			return cfg, errors.New("SMTP_FROM must be a valid email address")
		}
	}
	cfg.TLSCertFile = strings.TrimSpace(os.Getenv("TLS_CERT_FILE"))
	cfg.TLSKeyFile = strings.TrimSpace(os.Getenv("TLS_KEY_FILE"))
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return cfg, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	tlsMode := strings.ToLower(strings.TrimSpace(os.Getenv("TLS_MODE")))
	switch tlsMode {
	case "", "auto":
		if cfg.TLSCertFile != "" {
			cfg.TLSMode = "custom"
		} else {
			cfg.TLSMode = "auto"
		}
	case "custom":
		if cfg.TLSCertFile == "" {
			return cfg, errors.New("TLS_MODE=custom requires TLS_CERT_FILE and TLS_KEY_FILE")
		}
		cfg.TLSMode = "custom"
	case "off", "disabled", "none":
		if cfg.TLSCertFile != "" {
			return cfg, errors.New("TLS_MODE=off cannot be combined with TLS_CERT_FILE/TLS_KEY_FILE")
		}
		cfg.TLSMode = "off"
	default:
		return cfg, errors.New("TLS_MODE must be auto, custom or off")
	}
	cfg.EnableRemoteActions = strings.EqualFold(strings.TrimSpace(os.Getenv("ENABLE_REMOTE_ACTIONS")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("ENABLE_REMOTE_ACTIONS")), "true")
	if raw := strings.TrimSpace(os.Getenv("BASE_URL")); raw != "" {
		base, err := NormalizeBaseURL(raw)
		if err != nil {
			return cfg, fmt.Errorf("BASE_URL: %w", err)
		}
		cfg.BaseURL = base
	}
	proxies, err := parseTrustedProxies(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return cfg, fmt.Errorf("TRUSTED_PROXIES: %w", err)
	}
	cfg.TrustedProxies = proxies
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// parseTrustedProxies defaults to loopback only. "none" trusts no proxy.
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
		}, nil
	}
	if strings.EqualFold(raw, "none") {
		return nil, nil
	}
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
			continue
		}
		ip, err := netip.ParseAddr(item)
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
	}
	if len(out) == 0 {
		return nil, errors.New("no proxies listed")
	}
	return out, nil
}

// NormalizeBaseURL validates and canonicalizes the externally visible origin
// (plus optional path prefix), for example https://backup.example/console.
func NormalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("scheme must be http or https")
	}
	if u.Host == "" || u.User != nil {
		return "", errors.New("must contain a host and no credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must not contain a query or fragment")
	}
	if u.RawPath != "" {
		return "", errors.New("path prefix must not contain percent-encoded characters")
	}
	if !validHost(u.Host) {
		return "", errors.New("invalid host")
	}
	p := strings.TrimRight(u.Path, "/")
	if p != "" {
		if strings.ContainsAny(p, " \t\r\n") {
			return "", errors.New("path prefix contains whitespace")
		}
		clean, err := cleanPrefix(p)
		if err != nil {
			return "", err
		}
		p = clean
	}
	u.Path = p
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func cleanPrefix(p string) (string, error) {
	if p == "" || p == "/" {
		return "", nil
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return "", errors.New("path prefix must start with a single slash")
	}
	if strings.ContainsAny(p, "?#\\") {
		return "", errors.New("path prefix contains invalid characters")
	}
	clean := path.Clean(p)
	if clean != p || clean == "/" || strings.Contains(clean, "/../") {
		return "", errors.New("path prefix must be clean and not end in a slash")
	}
	return clean, nil
}

func validHost(host string) bool {
	if host == "" || len(host) > 255 || strings.ContainsAny(host, "/\\@ \t\r\n?#") {
		return false
	}
	u, err := url.Parse("http://" + host)
	if err != nil {
		return false
	}
	return u.Host == host && u.User == nil && u.Path == ""
}

// BasePath returns the configured path prefix without a trailing slash, or "".
func (c Config) BasePath() string {
	if c.BaseURL == "" {
		return ""
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

func (c Config) trustedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range c.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// TrustedProxy reports whether the direct peer may set forwarding headers.
func (c Config) TrustedProxy(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return c.trustedAddr(ip)
}

// ExternalBase returns the canonical public origin (with path prefix) for a
// request. BASE_URL wins. Otherwise forwarding headers are honoured only from
// a trusted proxy, with RFC 7239 Forwarded taking priority over X-Forwarded-*.
// A HAProxy-style X-Forwarded-Prefix is only taken from the trusted hop.
func (c Config) ExternalBase(r *http.Request) string {
	if c.BaseURL != "" {
		return c.BaseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	prefix := ""
	if c.TrustedProxy(r) {
		fwdProto, fwdHost := parseForwarded(r.Header.Get("Forwarded"))
		if fwdProto != "" {
			scheme = fwdProto
		} else if p := firstHeaderToken(r.Header.Get("X-Forwarded-Proto")); p != "" {
			scheme = strings.ToLower(p)
		}
		if fwdHost != "" {
			host = fwdHost
		} else if h := firstHeaderToken(r.Header.Get("X-Forwarded-Host")); h != "" {
			host = h
		}
		prefix = c.forwardedPrefix(r)
	}
	if scheme != "http" && scheme != "https" {
		scheme = "http"
	}
	if !validHost(host) {
		host = "localhost"
	}
	return scheme + "://" + host + prefix
}

func firstHeaderToken(v string) string {
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	return v
}

// parseForwarded reads the first element of an RFC 7239 Forwarded header.
func parseForwarded(v string) (proto, host string) {
	first := firstHeaderToken(v)
	for _, part := range strings.Split(first, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"`)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "proto":
			if val == "http" || val == "https" {
				proto = val
			}
		case "host":
			if validHost(val) {
				host = val
			}
		}
	}
	return proto, host
}

// forwardedPrefix returns the path prefix supplied by a trusted proxy, if any.
func (c Config) forwardedPrefix(r *http.Request) string {
	if !c.TrustedProxy(r) {
		return ""
	}
	p := firstHeaderToken(r.Header.Get("X-Forwarded-Prefix"))
	if p == "" {
		return ""
	}
	clean, err := cleanPrefix(strings.TrimRight(p, "/"))
	if err != nil {
		return ""
	}
	return clean
}

// requestPrefix is the public path prefix to strip from a request path: the
// BASE_URL prefix when configured, otherwise a trusted X-Forwarded-Prefix.
func (c Config) requestPrefix(r *http.Request) string {
	if base := c.BasePath(); base != "" {
		return base
	}
	return c.forwardedPrefix(r)
}

func stripBasePath(p, base string) string {
	if base == "" {
		return p
	}
	if p == base {
		return "/"
	}
	if strings.HasPrefix(p, base+"/") {
		return strings.TrimPrefix(p, base)
	}
	return p
}

// StripBasePath maps an incoming path to the internal route. It accepts both
// proxies that preserve the public prefix and proxies that strip it.
func (c Config) StripBasePath(p string) string {
	return stripBasePath(p, c.BasePath())
}

// PublicURL joins a route to the public base for a request.
func (c Config) PublicURL(r *http.Request, route string) string {
	base := c.ExternalBase(r)
	if route == "" || route == "/" {
		return base + "/"
	}
	if !strings.HasPrefix(route, "/") {
		route = "/" + route
	}
	return base + route
}
