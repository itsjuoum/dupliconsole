package console

import (
	"crypto/tls"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestLoadConfigSMTPAndTLS(t *testing.T) {
	t.Setenv("SMTP_HOST", "smtp.example.test")
	t.Setenv("SMTP_PORT", "465")
	t.Setenv("SMTP_USER", "backup")
	t.Setenv("SMTP_PASSWORD", "secret")
	t.Setenv("SMTP_FROM", "backup@example.test")
	t.Setenv("SMTP_TLS", "false")
	t.Setenv("TLS_CERT_FILE", "")
	t.Setenv("TLS_KEY_FILE", "")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SMTP.Configured() || cfg.SMTP.Host != "smtp.example.test" || cfg.SMTP.Port != 465 || cfg.SMTP.TLS || cfg.SMTP.From != "backup@example.test" {
		t.Fatalf("SMTP config = %+v", cfg.SMTP)
	}
	t.Setenv("SMTP_FROM", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("SMTP_HOST without SMTP_FROM should fail")
	}
	t.Setenv("SMTP_HOST", "")
	t.Setenv("TLS_CERT_FILE", "/certs/a.pem")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("TLS cert without key should fail")
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	good := map[string]string{
		"https://console.example.com":          "https://console.example.com",
		"https://console.example.com/":         "https://console.example.com",
		"https://console.example.com/backups/": "https://console.example.com/backups",
		"http://localhost:8200":                "http://localhost:8200",
		"https://console.example.com/a/b":      "https://console.example.com/a/b",
	}
	for in, want := range good {
		got, err := NormalizeBaseURL(in)
		if err != nil || got != want {
			t.Errorf("NormalizeBaseURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "ftp://example.com", "https://", "https://user:pass@example.com",
		"https://example.com/?a=1", "https://example.com/#x", "https://example.com/a/../b",
		"https://example.com//a", "https://example.com/a b", "https://example.com:bad",
	}
	for _, in := range bad {
		if got, err := NormalizeBaseURL(in); err == nil {
			t.Errorf("NormalizeBaseURL(%q) accepted, got %q", in, got)
		}
	}
}

func TestExternalBaseBaseURLWins(t *testing.T) {
	cfg := Config{BaseURL: "https://public.example/console"}
	r := httptest.NewRequest("GET", "http://internal:8200/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Forwarded", "proto=https;host=evil.example")
	if got := cfg.ExternalBase(r); got != "https://public.example/console" {
		t.Fatalf("got %q", got)
	}
}

func TestExternalBaseTrustedProxyUsesForwarded(t *testing.T) {
	cfg := Config{TrustedProxies: mustProxies(t, "127.0.0.0/8")}
	r := httptest.NewRequest("GET", "http://internal:8200/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Forwarded", `for=192.0.2.1;proto=https;host="backup.example.test"`)
	r.Header.Set("X-Forwarded-Proto", "http")
	r.Header.Set("X-Forwarded-Host", "wrong.example.test")
	r.Header.Set("X-Forwarded-Prefix", "/console")
	if got, want := cfg.ExternalBase(r), "https://backup.example.test/console"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestExternalBaseXForwardedFallback(t *testing.T) {
	cfg := Config{TrustedProxies: mustProxies(t, "127.0.0.0/8")}
	r := httptest.NewRequest("GET", "http://internal:8200/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("X-Forwarded-Proto", "http, https")
	r.Header.Set("X-Forwarded-Host", "proxy.example.test:8443, internal")
	r.Header.Set("X-Forwarded-Prefix", "/dupli")
	if got, want := cfg.ExternalBase(r), "http://proxy.example.test:8443/dupli"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestExternalBaseIgnoresUntrustedForwardingHeaders(t *testing.T) {
	cfg := Config{TrustedProxies: mustProxies(t, "127.0.0.0/8")}
	r := httptest.NewRequest("GET", "http://direct.example:8200/", nil)
	r.RemoteAddr = "203.0.113.9:4321"
	r.Header.Set("Forwarded", "proto=https;host=evil.example")
	r.Header.Set("X-Forwarded-Host", "evil.example")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Prefix", "/evil")
	if got, want := cfg.ExternalBase(r), "http://direct.example:8200"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPrefixRoutesBothPreservedAndStripped(t *testing.T) {
	cfg := Config{BaseURL: "https://public.example/console"}
	cases := map[string]string{
		"/console":                "/",
		"/console/":               "/",
		"/console/machines":       "/machines",
		"/consolefoo/machines":    "/consolefoo/machines",
		"/machines":               "/machines",
		"/static/app.css":         "/static/app.css",
		"/console/static/app.css": "/static/app.css",
	}
	for in, want := range cases {
		if got := cfg.StripBasePath(in); got != want {
			t.Errorf("StripBasePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientLimitKeyUsesRightmostUntrustedAddress(t *testing.T) {
	cfg := Config{TrustedProxies: mustProxies(t, "127.0.0.0/8,10.0.0.0/8")}
	r := httptest.NewRequest("POST", "http://internal/", nil)
	r.RemoteAddr = "127.0.0.1:4321"
	// The leftmost value is attacker-controlled; 203.0.113.5 is the address
	// appended by the trusted edge proxy, and 10.1.2.3 is an inner proxy.
	r.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.5, 10.1.2.3, 127.0.0.1")
	if got, want := clientLimitKey(r, cfg), "203.0.113.5"; got != want {
		t.Fatalf("trusted chain key = %q, want %q", got, want)
	}
	// Rotating the leftmost entry must not change the limiter bucket.
	r.Header.Set("X-Forwarded-For", "192.0.2.99, 203.0.113.5, 10.1.2.3, 127.0.0.1")
	if got := clientLimitKey(r, cfg); got != "203.0.113.5" {
		t.Fatalf("spoofed leftmost entry changed key: %q", got)
	}
	// Direct, untrusted callers cannot choose their bucket at all.
	r2 := httptest.NewRequest("POST", "http://internal/", nil)
	r2.RemoteAddr = "203.0.113.50:9999"
	r2.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got, want := clientLimitKey(r2, cfg), "203.0.113.50"; got != want {
		t.Fatalf("untrusted key = %q, want %q", got, want)
	}
}

func TestWindowLimiterLimitsResetsAndStaysBounded(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	l := newWindowLimiter(2, time.Minute)
	l.maxEntries = 4
	for i := 0; i < 2; i++ {
		if !l.allow("client", now) {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	if l.allow("client", now) {
		t.Fatal("limit was not enforced")
	}
	if !l.allow("client", now.Add(time.Minute+time.Second)) {
		t.Fatal("window did not reset")
	}
	for i := 0; i < 20; i++ {
		l.allow(fmt.Sprintf("other-%d", i), now.Add(2*time.Minute))
	}
	l.mu.Lock()
	n := len(l.entries)
	l.mu.Unlock()
	if n > l.maxEntries {
		t.Fatalf("limiter map grew to %d entries, cap %d", n, l.maxEntries)
	}
}

func mustProxies(t *testing.T, raw string) []netip.Prefix {
	t.Helper()
	p, err := parseTrustedProxies(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
