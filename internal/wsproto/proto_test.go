package wsproto

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestTransportRoundTripAndHeaders(t *testing.T) {
	serverKey := testKey(t)
	clientKey := testKey(t)

	auth, err := NewEnvelope("server", "client", TypeAuth, "welcome-id", AuthResultMessage{Accepted: true})
	if err != nil {
		t.Fatal(err)
	}
	compact, err := EncryptTransport(auth, &clientKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(compact, ".")
	if len(parts) != 5 {
		t.Fatalf("expected compact JWE with 5 parts, got %d", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"alg": "RSA-OAEP-256", "enc": "A256CBC-HS512", "encrypted": "true", "version": "1"} {
		if got, _ := header[k].(string); got != want {
			t.Errorf("protected header %s = %q, want %q", k, got, want)
		}
	}

	got, err := DecryptTransport(compact, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != TypeAuth || got.MessageID != "welcome-id" || got.From != "server" || got.To != "client" {
		t.Fatalf("unexpected envelope: %+v", got)
	}
	var result AuthResultMessage
	if err := got.PayloadJSON(&result); err != nil {
		t.Fatal(err)
	}
	if !result.Accepted {
		t.Fatal("accepted flag lost")
	}

	if _, err := DecryptTransport(compact, serverKey); err == nil {
		t.Fatal("decrypting with the wrong key must fail")
	}
	tampered := compact[:len(compact)-2] + "AA"
	if tampered == compact {
		tampered = compact[:len(compact)-2] + "BB"
	}
	if _, err := DecryptTransport(tampered, clientKey); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
}

func TestEnvelopeNullPayload(t *testing.T) {
	env, err := NewEnvelope("server", "client", TypePong, "id", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"from":"server","to":"client","type":"pong","messageId":"id","payload":null,"errorMessage":null}`
	if string(b) != want {
		t.Fatalf("envelope JSON\n got: %s\nwant: %s", b, want)
	}
}

func TestWelcomePayloadIsAJSONString(t *testing.T) {
	env, err := NewEnvelope("server", "client", TypeWelcome, "id", Welcome{
		PublicKeyHash:             "hash",
		MachineName:               "console",
		ServerVersion:             "test",
		SupportedProtocolVersions: []int{2},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire["payload"].(string); !ok {
		t.Fatalf("payload must be a JSON string, got %T", wire["payload"])
	}
}
