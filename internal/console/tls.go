package console

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	autoCertLifetime    = 365 * 24 * time.Hour
	autoCertRenewBefore = 30 * 24 * time.Hour
)

// AutoTLSCertificateManager owns the generated self-signed certificate used
// for the built-in HTTPS listener. It rewrites the certificate and key when
// they are missing, invalid or within 30 days of expiry.
type AutoTLSCertificateManager struct {
	dir      string
	certPath string
	keyPath  string
	baseURL  string

	mu      sync.Mutex
	cert    *tls.Certificate
	leaf    *x509.Certificate
	nowFunc func() time.Time
}

func NewAutoTLSCertificateManager(dataDir, baseURL string) *AutoTLSCertificateManager {
	dir := filepath.Join(dataDir, "tls")
	return &AutoTLSCertificateManager{
		dir: dir, certPath: filepath.Join(dir, "cert.pem"), keyPath: filepath.Join(dir, "key.pem"),
		baseURL: baseURL, nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

func (m *AutoTLSCertificateManager) CertPath() string { return m.certPath }
func (m *AutoTLSCertificateManager) KeyPath() string  { return m.keyPath }

func (m *AutoTLSCertificateManager) now() time.Time {
	if m.nowFunc != nil {
		return m.nowFunc().UTC()
	}
	return time.Now().UTC()
}

// Ensure loads an existing still-fresh generated certificate or creates a new
// one. It is safe to call concurrently and on every TLS handshake.
func (m *AutoTLSCertificateManager) Ensure(now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	if m.cert != nil && m.leaf != nil && m.leaf.NotAfter.After(now.Add(autoCertRenewBefore)) {
		return nil
	}
	if cert, leaf, err := loadTLSCertificate(m.certPath, m.keyPath); err == nil && leaf.NotAfter.After(now.Add(autoCertRenewBefore)) {
		m.cert, m.leaf = cert, leaf
		return nil
	}
	certPEM, keyPEM, cert, leaf, err := generateSelfSignedCertificate(m.baseURL, now)
	if err != nil {
		return err
	}
	if err := writeCertificateFiles(m.dir, m.certPath, m.keyPath, certPEM, keyPEM); err != nil {
		return err
	}
	m.cert, m.leaf = cert, leaf
	return nil
}

// GetCertificate is the tls.Config callback for the generated certificate.
func (m *AutoTLSCertificateManager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if err := m.Ensure(m.now()); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cert == nil {
		return nil, errors.New("TLS certificate is unavailable")
	}
	return m.cert, nil
}

// Maintain periodically checks the generated certificate so renewal happens
// even if the console receives no new TLS handshakes during the renewal window.
func (m *AutoTLSCertificateManager) Maintain(ctx context.Context, log *slog.Logger) {
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := m.Ensure(now); err != nil && log != nil {
				log.Warn("renew self-signed TLS certificate failed", "err", err)
			}
		}
	}
}

// BuildServerTLSConfig returns the TLS config for the built-in listener. A nil
// config means the listener should serve plain HTTP (TLS_MODE=off).
func BuildServerTLSConfig(cfg Config) (*tls.Config, *AutoTLSCertificateManager, error) {
	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
		}
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load custom TLS certificate: %w", err)
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil, nil
	}
	switch cfg.TLSMode {
	case "", "off":
		return nil, nil, nil
	case "custom":
		return nil, nil, errors.New("TLS_MODE=custom requires TLS_CERT_FILE and TLS_KEY_FILE")
	case "auto":
		manager := NewAutoTLSCertificateManager(cfg.DataDir, cfg.BaseURL)
		if err := manager.Ensure(time.Now().UTC()); err != nil {
			return nil, nil, fmt.Errorf("prepare self-signed TLS certificate: %w", err)
		}
		return &tls.Config{GetCertificate: manager.GetCertificate, MinVersion: tls.VersionTLS12}, manager, nil
	default:
		return nil, nil, fmt.Errorf("unknown TLS_MODE %q", cfg.TLSMode)
	}
}

func loadTLSCertificate(certPath, keyPath string) (*tls.Certificate, *x509.Certificate, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, err
	}
	if len(cert.Certificate) == 0 {
		return nil, nil, errors.New("TLS certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	cert.Leaf = leaf
	return &cert, leaf, nil
}

func localCertificateHosts(baseURL string) ([]string, []net.IP) {
	dnsSet := map[string]bool{}
	ipSet := map[string]net.IP{}
	addHost := func(raw string) {
		host := strings.ToLower(strings.TrimSpace(raw))
		host = strings.Trim(host, "[]")
		if host == "" {
			return
		}
		if ip := net.ParseIP(host); ip != nil {
			key := ip.String()
			if ip4 := ip.To4(); ip4 != nil {
				key = ip4.String()
			}
			ipSet[key] = ip
			return
		}
		dnsSet[strings.TrimSuffix(host, ".")] = true
	}
	addHost("localhost")
	if hostname, err := os.Hostname(); err == nil {
		addHost(hostname)
		if !strings.Contains(hostname, ".") && hostname != "" {
			addHost(hostname + ".local")
		}
	}
	if baseURL != "" {
		if u, err := url.Parse(baseURL); err == nil {
			addHost(u.Hostname())
		}
	}
	addHost("127.0.0.1")
	addHost("::1")
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip != nil && !ip.IsUnspecified() {
					addHost(ip.String())
				}
			}
		}
	}
	dns := make([]string, 0, len(dnsSet))
	for name := range dnsSet {
		dns = append(dns, name)
	}
	sort.Strings(dns)
	ips := make([]net.IP, 0, len(ipSet))
	for _, ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].String() < ips[j].String() })
	return dns, ips
}

func generateSelfSignedCertificate(baseURL string, now time.Time) (certPEM, keyPEM []byte, cert *tls.Certificate, leaf *x509.Certificate, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		return nil, nil, nil, nil, err
	}
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() <= 0 {
		serial.SetInt64(1)
	}
	dnsNames, ips := localCertificateHosts(baseURL)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "DupliConsole", Organization: []string{"DupliConsole"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(autoCertLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tlsCert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
	return certPEM, keyPEM, tlsCert, parsed, nil
}

func writeCertificateFiles(dir, certPath, keyPath string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	writeAtomic := func(path string, data []byte) error {
		tmp, err := os.CreateTemp(dir, ".tls-*")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		ok := false
		defer func() {
			_ = tmp.Close()
			if !ok {
				_ = os.Remove(tmpPath)
			}
		}()
		if err := tmp.Chmod(0o600); err != nil {
			return err
		}
		if _, err := tmp.Write(data); err != nil {
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return err
		}
		ok = true
		return nil
	}
	if err := writeAtomic(keyPath, keyPEM); err != nil {
		return err
	}
	return writeAtomic(certPath, certPEM)
}
