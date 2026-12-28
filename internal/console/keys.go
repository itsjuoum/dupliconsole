package console

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	keyLifetime  = 90 * 24 * time.Hour
	rotateBefore = 14 * 24 * time.Hour
)

// ServerKey is an RSA transport key published to enrolled clients. Clients
// pin PublicKeyHash; the private key never leaves the console database.
type ServerKey struct {
	PublicKeyHash string
	PrivateKeyPEM string
	PublicKeyPEM  string
	Obtained      time.Time
	Expiry        time.Time
	Active        bool
	Private       *rsa.PrivateKey
}

// MiniServerCertificate is the JSON shape Duplicati expects from the
// certificate URL and from the claimed registration response.
type MiniServerCertificate struct {
	PublicKeyHash string    `json:"publicKeyHash"`
	PublicKey     string    `json:"publicKey"`
	Obtained      time.Time `json:"obtained"`
	Expiry        time.Time `json:"expiry"`
}

func (k ServerKey) Certificate() MiniServerCertificate {
	return MiniServerCertificate{
		PublicKeyHash: k.PublicKeyHash,
		PublicKey:     k.PublicKeyPEM,
		Obtained:      k.Obtained.UTC(),
		Expiry:        k.Expiry.UTC(),
	}
}

func keyHash(spkiDER []byte) string {
	h := sha256.Sum256(spkiDER)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// KeyManager owns the active transport key and the overlapping published
// keys that clients may still have pinned.
type KeyManager struct {
	store *Store
	mu    sync.Mutex
}

func NewKeyManager(store *Store) *KeyManager { return &KeyManager{store: store} }

func (km *KeyManager) EnsureActive(ctx context.Context, now time.Time) (*ServerKey, error) {
	km.mu.Lock()
	defer km.mu.Unlock()

	current, err := km.activeRow(ctx)
	if err == nil && current.Expiry.After(now.Add(rotateBefore)) {
		return km.materialize(current)
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	k := ServerKey{
		PublicKeyHash: keyHash(pubDER),
		PrivateKeyPEM: string(privPEM),
		PublicKeyPEM:  string(pubPEM),
		Obtained:      now.UTC(),
		Expiry:        now.UTC().Add(keyLifetime),
		Active:        true,
		Private:       priv,
	}

	tx, err := km.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE server_keys SET active = 0 WHERE active = 1`); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO server_keys(public_key_hash, private_key_pem, public_key_pem, obtained, expiry, active) VALUES(?, ?, ?, ?, ?, 1)`,
		k.PublicKeyHash, k.PrivateKeyPEM, k.PublicKeyPEM, nowText(k.Obtained), nowText(k.Expiry)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &k, nil
}

func (km *KeyManager) activeRow(ctx context.Context) (ServerKey, error) {
	return scanServerKey(km.store.db.QueryRowContext(ctx, `SELECT public_key_hash, private_key_pem, public_key_pem, obtained, expiry, active FROM server_keys WHERE active = 1 ORDER BY expiry DESC LIMIT 1`))
}

func scanServerKey(sc interface{ Scan(...any) error }) (ServerKey, error) {
	var k ServerKey
	var obtained, expiry string
	var active int
	err := sc.Scan(&k.PublicKeyHash, &k.PrivateKeyPEM, &k.PublicKeyPEM, &obtained, &expiry, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	if err != nil {
		return k, err
	}
	k.Obtained, k.Expiry = parseTime(obtained), parseTime(expiry)
	k.Active = active != 0
	return k, nil
}

func (km *KeyManager) materialize(k ServerKey) (*ServerKey, error) {
	if k.Private != nil {
		return &k, nil
	}
	block, _ := pem.Decode([]byte(k.PrivateKeyPEM))
	if block == nil {
		return nil, errors.New("server key has invalid PEM")
	}
	var priv *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("server key is not RSA")
		}
		priv = rk
	} else if rk, err2 := x509.ParsePKCS1PrivateKey(block.Bytes); err2 == nil {
		priv = rk
	} else {
		return nil, fmt.Errorf("parse server key: %w", err)
	}
	k.Private = priv
	return &k, nil
}

// Certificates returns the unexpired public keys, active key first.
func (km *KeyManager) Certificates(ctx context.Context, now time.Time) ([]MiniServerCertificate, error) {
	rows, err := km.store.db.QueryContext(ctx, `SELECT public_key_hash, private_key_pem, public_key_pem, obtained, expiry, active FROM server_keys WHERE expiry > ? ORDER BY active DESC, expiry DESC`, nowText(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MiniServerCertificate{}
	for rows.Next() {
		k, err := scanServerKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k.Certificate())
	}
	return out, rows.Err()
}
