package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAutoTLSCertificateGenerationAndRenewal(t *testing.T) {
	dir := t.TempDir()
	mgr := NewAutoTLSCertificateManager(dir, "https://console.internal:8267")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := mgr.Ensure(now); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(mgr.KeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key permissions = %o", info.Mode().Perm())
	}
	_, leaf, err := loadTLSCertificate(mgr.CertPath(), mgr.KeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotAfter.Equal(now.Add(autoCertLifetime)) {
		t.Fatalf("certificate NotAfter = %v, want %v", leaf.NotAfter, now.Add(autoCertLifetime))
	}
	if leaf.NotBefore.After(now) {
		t.Fatalf("certificate NotBefore %v is after issuance %v", leaf.NotBefore, now)
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Fatalf("certificate is not self-signed: %v", err)
	}
	dns := strings.Join(leaf.DNSNames, ",")
	if !strings.Contains(dns, "localhost") || !strings.Contains(dns, "console.internal") {
		t.Fatalf("certificate DNS SANs = %v", leaf.DNSNames)
	}
	foundLoopback := false
	for _, ip := range leaf.IPAddresses {
		if ip.String() == "127.0.0.1" {
			foundLoopback = true
		}
	}
	if !foundLoopback {
		t.Fatalf("certificate IP SANs missing 127.0.0.1: %v", leaf.IPAddresses)
	}
	if len(leaf.IPAddresses) == 0 || !bytes.Equal(leaf.Raw, leaf.Raw) {
		t.Fatal("invalid certificate SANs")
	}

	serial := leaf.SerialNumber.String()
	// A cert still outside the renewal window is reused, also across restart.
	if err := mgr.Ensure(now.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	reloaded := NewAutoTLSCertificateManager(dir, "")
	if err := reloaded.Ensure(now.Add(48 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, leaf, _ = loadTLSCertificate(mgr.CertPath(), mgr.KeyPath())
	if leaf.SerialNumber.String() != serial {
		t.Fatal("fresh certificate was unexpectedly replaced")
	}

	// Inside the 30-day renewal window a new one-year certificate is written.
	renewNow := now.Add(autoCertLifetime - autoCertRenewBefore + 24*time.Hour)
	if err := mgr.Ensure(renewNow); err != nil {
		t.Fatal(err)
	}
	_, renewed, err := loadTLSCertificate(mgr.CertPath(), mgr.KeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if renewed.SerialNumber.String() == serial {
		t.Fatal("expiring certificate was not renewed")
	}
	if !renewed.NotAfter.Equal(renewNow.Add(autoCertLifetime)) {
		t.Fatalf("renewed NotAfter = %v", renewed.NotAfter)
	}
	// Corrupted files are replaced on the next load (for example after restart).
	if err := os.WriteFile(mgr.CertPath(), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	repaired := NewAutoTLSCertificateManager(dir, "")
	if err := repaired.Ensure(renewNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadTLSCertificate(mgr.CertPath(), mgr.KeyPath()); err != nil {
		t.Fatalf("corrupted certificate was not regenerated: %v", err)
	}
}

func TestBuildServerTLSConfigModes(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{DataDir: dir, BaseURL: "https://backup.internal:8267", TLSMode: "auto"}
	tlsCfg, mgr, err := BuildServerTLSConfig(cfg)
	if err != nil || tlsCfg == nil || mgr == nil {
		t.Fatalf("auto TLS = cfg=%v mgr=%v err=%v", tlsCfg, mgr, err)
	}
	cert, err := mgr.GetCertificate(nil)
	if err != nil || cert.Leaf == nil {
		t.Fatalf("auto certificate = %v err=%v", cert, err)
	}
	if !strings.Contains(strings.Join(cert.Leaf.DNSNames, ","), "backup.internal") {
		t.Fatalf("auto certificate missing BASE_URL host: %v", cert.Leaf.DNSNames)
	}
	// A real TLS listener can serve with the generated callback certificate.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, tlsCfg)
	defer tlsLn.Close()
	go func() {
		conn, err := tlsLn.Accept()
		if err == nil {
			if tc, ok := conn.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
			_ = conn.Close()
		}
	}()
	client, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // #nosec G402 -- self-signed cert test
	if err != nil {
		t.Fatalf("TLS handshake with generated certificate: %v", err)
	}
	_ = client.Close()

	// Custom operator-supplied files are used as-is without the auto manager.
	customCfg := Config{TLSCertFile: mgr.CertPath(), TLSKeyFile: mgr.KeyPath()}
	customTLS, customMgr, err := BuildServerTLSConfig(customCfg)
	if err != nil || customTLS == nil || customMgr != nil || len(customTLS.Certificates) != 1 {
		t.Fatalf("custom TLS = cfg=%v mgr=%v err=%v", customTLS, customMgr, err)
	}
	if _, _, err := BuildServerTLSConfig(Config{TLSCertFile: mgr.CertPath()}); err == nil {
		t.Fatal("partial custom TLS files accepted")
	}
	if tlsCfg, mgr, err := BuildServerTLSConfig(Config{TLSMode: "off"}); err != nil || tlsCfg != nil || mgr != nil {
		t.Fatalf("TLS off = cfg=%v mgr=%v err=%v", tlsCfg, mgr, err)
	}
	if _, _, err := BuildServerTLSConfig(Config{TLSMode: "custom"}); err == nil {
		t.Fatal("TLS_MODE=custom without files accepted")
	}
	if _, _, err := BuildServerTLSConfig(Config{TLSMode: "bogus"}); err == nil {
		t.Fatal("unknown TLS_MODE accepted")
	}
}

func TestLoadConfigTLSModesAndSetupURL(t *testing.T) {
	t.Setenv("TLS_CERT_FILE", "")
	t.Setenv("TLS_KEY_FILE", "")
	t.Setenv("TLS_MODE", "")
	cfg, err := LoadConfig()
	if err != nil || cfg.TLSMode != "auto" || !cfg.UsesTLS() {
		t.Fatalf("default TLS config = %+v err=%v", cfg, err)
	}
	t.Setenv("TLS_MODE", "off")
	cfg, err = LoadConfig()
	if err != nil || cfg.TLSMode != "off" || cfg.UsesTLS() {
		t.Fatalf("TLS off config = %+v err=%v", cfg, err)
	}
	t.Setenv("TLS_MODE", "")
	t.Setenv("TLS_CERT_FILE", "/certs/cert.pem")
	t.Setenv("TLS_KEY_FILE", "/certs/key.pem")
	cfg, err = LoadConfig()
	if err != nil || cfg.TLSMode != "custom" || !cfg.UsesTLS() {
		t.Fatalf("custom TLS config = %+v err=%v", cfg, err)
	}
	t.Setenv("TLS_MODE", "off")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("TLS_MODE=off with custom cert files accepted")
	}

	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	app, err := NewServer(context.Background(), Config{Addr: ":8267", DataDir: t.TempDir(), TLSMode: "auto"}, store, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	setupURL, _ := app.SetupURL()
	if !strings.HasPrefix(setupURL, "https://localhost:8267/setup?token=") {
		t.Fatalf("setup URL with auto TLS = %q", setupURL)
	}
}
