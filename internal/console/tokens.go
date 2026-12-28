package console

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// TokenSigner derives machine bearer tokens and per-machine callback secrets
// from one persistent server secret. Only the identifiers embedded in a token
// are stored in the database; revocation rotates the token id.
type TokenSigner struct {
	secret []byte
}

func NewTokenSigner(secret []byte) *TokenSigner { return &TokenSigner{secret: secret} }

const machineTokenPrefix = "mc1"

func (ts *TokenSigner) mac(parts ...string) []byte {
	m := hmac.New(sha256.New, ts.secret)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// MachineToken returns a bearer token in the protocol's "jwt" field. The
// upstream client treats this field as opaque.
func (ts *TokenSigner) MachineToken(machineID, tokenID string) string {
	mac := ts.mac("machine-token", machineID, tokenID)
	return machineTokenPrefix + "." +
		base64.RawURLEncoding.EncodeToString([]byte(machineID)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(tokenID)) + "." +
		base64.RawURLEncoding.EncodeToString(mac)
}

// VerifyMachineToken checks the token's MAC and returns its identifiers. The
// caller still checks the machine's status and current token id in the store.
func (ts *TokenSigner) VerifyMachineToken(token string) (machineID, tokenID string, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != machineTokenPrefix {
		return "", "", false
	}
	machineBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", false
	}
	tokenBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", false
	}
	given, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", "", false
	}
	mac := ts.mac("machine-token", string(machineBytes), string(tokenBytes))
	if !hmac.Equal(given, mac) {
		return "", "", false
	}
	return string(machineBytes), string(tokenBytes), true
}

// CallbackSecret is the unguessable path segment in a machine's report and
// activity callback URLs.
func (ts *TokenSigner) CallbackSecret(machineID, tokenID, kind string) string {
	return base64.RawURLEncoding.EncodeToString(ts.mac("callback", kind, machineID, tokenID))
}

func (ts *TokenSigner) VerifyCallback(machineID, tokenID, kind, given string) bool {
	expected := ts.CallbackSecret(machineID, tokenID, kind)
	return hmac.Equal([]byte(given), []byte(expected))
}
