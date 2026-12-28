// Package wsproto implements the subset of Duplicati's remote-control wire
// protocol (protocol version 2) that DupliConsole speaks: the transport JWE,
// the plaintext welcome envelope, authentication, ping/pong and control
// messages. Command payloads (the separate end-to-end layer) are not used.
package wsproto

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	ProtocolVersion = 2

	TypeWelcome = "welcome"
	TypeAuth    = "auth"
	TypePing    = "ping"
	TypePong    = "pong"
	TypeControl = "control"
	TypeCommand = "command"

	CommandUpdateSettings = "updatesettings"
	CommandRestoreTest    = "restoretest"

	ParamBackupIDs            = "backupids"
	ParamRestoreTestIntervals = "restoretestintervals"
	OutputQueuedBackupIDs     = "queuedbackupids"
)

// Envelope is the JSON object carried inside every WebSocket text frame, or
// wrapped in transport JWE after the welcome message. Payload is itself a
// JSON-encoded string.
type Envelope struct {
	From         string  `json:"from"`
	To           string  `json:"to"`
	Type         string  `json:"type"`
	MessageID    string  `json:"messageId"`
	Payload      *string `json:"payload"`
	ErrorMessage *string `json:"errorMessage"`
}

// NewEnvelope builds an envelope whose payload is the JSON encoding of v.
// A nil v leaves the payload null.
func NewEnvelope(from, to, typ, messageID string, v any) (Envelope, error) {
	e := Envelope{From: from, To: to, Type: typ, MessageID: messageID}
	if v == nil {
		return e, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return e, err
	}
	s := string(b)
	e.Payload = &s
	return e, nil
}

// PayloadJSON parses the envelope payload into v.
func (e Envelope) PayloadJSON(v any) error {
	if e.Payload == nil || *e.Payload == "" {
		return errors.New("message has no payload")
	}
	return json.Unmarshal([]byte(*e.Payload), v)
}

// ParseEnvelope parses a plaintext envelope JSON frame.
func ParseEnvelope(raw []byte) (Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return e, fmt.Errorf("invalid envelope: %w", err)
	}
	if e.Type == "" {
		return e, errors.New("envelope has no type")
	}
	return e, nil
}

// Welcome is the plaintext payload sent by the server immediately after the
// WebSocket upgrade.
type Welcome struct {
	PublicKeyHash             string `json:"publicKeyHash"`
	MachineName               string `json:"machineName"`
	ServerVersion             string `json:"serverVersion"`
	SupportedProtocolVersions []int  `json:"supportedProtocolVersions"`
}

// AuthMessage is sent encrypted by the client in reply to Welcome. The
// PublicKey field is the client's per-connection RSA public key in PEM form.
type AuthMessage struct {
	Token           string            `json:"token"`
	PublicKey       string            `json:"publicKey"`
	ClientVersion   string            `json:"clientVersion"`
	ProtocolVersion int               `json:"protocolVersion"`
	Metadata        map[string]string `json:"metadata"`
}

// AuthResultMessage is the server's encrypted reply to AuthMessage.
type AuthResultMessage struct {
	Accepted         bool    `json:"accepted"`
	WillReplaceToken bool    `json:"willReplaceToken"`
	NewToken         *string `json:"newToken"`
}

// ControlRequest is the payload of a server "control" message.
type ControlRequest struct {
	Command    string            `json:"command"`
	Parameters map[string]string `json:"parameters"`
}

// ControlResponse is the payload the client sends back with the same message
// id and type "control".
type ControlResponse struct {
	Success      bool              `json:"success"`
	Output       map[string]string `json:"output"`
	ErrorMessage *string           `json:"errorMessage"`
}

var transportRecipientAlgs = []jose.KeyAlgorithm{jose.RSA_OAEP_256}
var transportContentEncs = []jose.ContentEncryption{jose.A256CBC_HS512}

// EncryptTransport encrypts an envelope with the transport JWE parameters used
// by Duplicati: RSA-OAEP-256 and A256CBC-HS512, with the extra protected
// headers encrypted=true and version=1.
func EncryptTransport(env Envelope, publicKey *rsa.PublicKey) (string, error) {
	plaintext, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	opts := &jose.EncrypterOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"encrypted": "true",
			"version":   "1",
		},
	}
	enc, err := jose.NewEncrypter(jose.A256CBC_HS512, jose.Recipient{
		Algorithm: jose.RSA_OAEP_256,
		Key:       publicKey,
	}, opts)
	if err != nil {
		return "", err
	}
	obj, err := enc.Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// DecryptTransport decrypts a compact transport JWE and parses the envelope.
// Only RSA-OAEP-256 and A256CBC-HS512 are accepted.
func DecryptTransport(compact string, privateKey *rsa.PrivateKey) (Envelope, error) {
	obj, err := jose.ParseEncryptedCompact(compact, transportRecipientAlgs, transportContentEncs)
	if err != nil {
		return Envelope{}, fmt.Errorf("invalid transport JWE: %w", err)
	}
	// The upstream client marks every transport JWE this way. Accept a missing
	// header for forward compatibility, but never accept an explicit mismatch.
	if v, ok := obj.Header.ExtraHeaders["encrypted"]; ok && fmt.Sprint(v) != "true" {
		return Envelope{}, errors.New("transport JWE is not marked encrypted")
	}
	plaintext, err := obj.Decrypt(privateKey)
	if err != nil {
		return Envelope{}, fmt.Errorf("decrypt transport JWE: %w", err)
	}
	return ParseEnvelope(plaintext)
}
