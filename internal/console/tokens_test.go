package console

import (
	"strings"
	"testing"
)

func TestMachineTokenRoundTripAndTamper(t *testing.T) {
	ts := NewTokenSigner([]byte("0123456789abcdef0123456789abcdef"))
	token := ts.MachineToken("machine-1", "token-1")
	id, tid, ok := ts.VerifyMachineToken(token)
	if !ok || id != "machine-1" || tid != "token-1" {
		t.Fatalf("verify failed: %q %q %v", id, tid, ok)
	}
	parts := strings.Split(token, ".")
	parts[2] = "dG9rZW4tMg" // token-2
	if _, _, ok := ts.VerifyMachineToken(strings.Join(parts, ".")); ok {
		t.Fatal("tampered token id was accepted")
	}
	other := NewTokenSigner([]byte("ffffffffffffffffffffffffffffffff"))
	if _, _, ok := other.VerifyMachineToken(token); ok {
		t.Fatal("token verified with another secret")
	}
	for _, bad := range []string{"", "mc1.a.b", "mc2." + strings.Join(parts[1:], "."), "not-a-token"} {
		if _, _, ok := ts.VerifyMachineToken(bad); ok {
			t.Errorf("malformed token %q was accepted", bad)
		}
	}
}

func TestCallbackSecretIsBoundToMachineTokenAndKind(t *testing.T) {
	ts := NewTokenSigner([]byte("0123456789abcdef0123456789abcdef"))
	secret := ts.CallbackSecret("m1", "t1", "report")
	if !ts.VerifyCallback("m1", "t1", "report", secret) {
		t.Fatal("valid callback secret was rejected")
	}
	if ts.VerifyCallback("m2", "t1", "report", secret) {
		t.Fatal("secret accepted for a different machine")
	}
	if ts.VerifyCallback("m1", "t2", "report", secret) {
		t.Fatal("secret accepted for a rotated token")
	}
	if ts.VerifyCallback("m1", "t1", "activity", secret) {
		t.Fatal("secret accepted for a different callback kind")
	}
}

func TestPasswordHashing(t *testing.T) {
	hash, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}
	if !verifyPassword(hash, "correct horse battery") {
		t.Fatal("correct password did not verify")
	}
	if verifyPassword(hash, "wrong password!!") {
		t.Fatal("wrong password verified")
	}
	if _, err := hashPassword("short"); err == nil {
		t.Fatal("short password was accepted")
	}
	if verifyPassword("garbage", "anything") {
		t.Fatal("invalid hash verified")
	}
}
