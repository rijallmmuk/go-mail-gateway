package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestSecretBoxRoundTripAndTamperDetection(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	box, err := NewSecretBox(key)
	if err != nil {
		t.Fatalf("NewSecretBox failed: %v", err)
	}

	enc1, err := box.Encrypt("super-secret-app-password")
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	enc2, err := box.Encrypt("super-secret-app-password")
	if err != nil {
		t.Fatalf("Encrypt 2 failed: %v", err)
	}

	if enc1 == enc2 {
		t.Fatal("expected random nonce so identical plaintext produces different ciphertexts")
	}
	if strings.Contains(enc1, "super-secret") {
		t.Fatal("ciphertext leaked plaintext")
	}

	dec, err := box.Decrypt(enc1)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if dec != "super-secret-app-password" {
		t.Fatalf("unexpected decrypted value: %q", dec)
	}

	// Kunci berbeda harus gagal mendekripsi.
	otherBox, _ := NewSecretBox(bytes.Repeat([]byte{0x99}, 32))
	if _, err := otherBox.Decrypt(enc1); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}

	// Ciphertext rusak harus gagal.
	if _, err := box.Decrypt(enc1[:len(enc1)-2] + "AA"); err == nil {
		t.Fatal("expected decryption failure for tampered ciphertext")
	}
}

func TestGenerateAPIKeyAndHash(t *testing.T) {
	k1, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}
	k2, _ := GenerateAPIKey()

	if !strings.HasPrefix(k1, "gmg_") || len(k1) != 52 {
		t.Fatalf("unexpected api key format: %q", k1)
	}
	if k1 == k2 {
		t.Fatal("expected unique api keys")
	}
	if HashToken(k1) != HashToken(k1) || HashToken(k1) == HashToken(k2) {
		t.Fatal("unexpected HashToken behavior")
	}
}
