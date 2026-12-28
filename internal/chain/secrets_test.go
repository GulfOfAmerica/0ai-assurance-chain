package chain

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDeriveDeterministicKeyPairAndIsolation(t *testing.T) {
	seed := []byte("0ai-v2-deterministic-master-seed-material-32bytes!")
	kp1, err := DeriveDeterministicKeyPair(seed, "m/0ai/val-1", "val-1")
	if err != nil {
		t.Fatalf("derive kp1: %v", err)
	}
	kp2, err := DeriveDeterministicKeyPair(seed, "m/0ai/val-1", "val-1")
	if err != nil {
		t.Fatalf("derive kp2: %v", err)
	}
	if kp1.Address != kp2.Address || kp1.PubKeyHex() != kp2.PubKeyHex() || kp1.PrivKeyHex() != kp2.PrivKeyHex() {
		t.Fatalf("expected identical deterministic keys, got %s vs %s", kp1.Address, kp2.Address)
	}
	if err := ValidateAddress(kp1.Address); err != nil {
		t.Fatalf("derived address invalid: %v", err)
	}

	// Path isolation
	kpOtherPath, err := DeriveDeterministicKeyPair(seed, "m/0ai/val-2", "val-2")
	if err != nil {
		t.Fatalf("derive other path: %v", err)
	}
	if kpOtherPath.Address == kp1.Address || kpOtherPath.PubKeyHex() == kp1.PubKeyHex() {
		t.Fatalf("expected path isolation, got identical address %s", kp1.Address)
	}

	// Seed isolation
	kpOtherSeed, err := DeriveDeterministicKeyPair([]byte("different-seed"), "m/0ai/val-1", "val-1")
	if err != nil {
		t.Fatalf("derive other seed: %v", err)
	}
	if kpOtherSeed.Address == kp1.Address {
		t.Fatalf("expected seed isolation, got identical address %s", kp1.Address)
	}

	// Reject empty inputs
	if _, err := DeriveDeterministicKeyPair(nil, "m/0ai/val-1", "val-1"); err == nil {
		t.Fatal("expected error for empty seed")
	}
	if _, err := DeriveDeterministicKeyPair(seed, "   ", "val-1"); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestSealUnsealKeyPairAndSecurityProperties(t *testing.T) {
	kp, err := DeriveDeterministicKeyPair([]byte("seal-test-seed"), "m/0ai/val-9", "val-9")
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("correct-horse-battery-staple-v2")

	sealed, err := SealKeyPair(kp, pass)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if sealed.Version != SealedKeyVersion || sealed.KDF != SealedKeyKDF || sealed.Iterations != SealedKeyIterations || sealed.Cipher != SealedKeyCipher {
		t.Fatalf("unexpected sealed envelope metadata: %+v", sealed)
	}
	if sealed.Address != kp.Address || sealed.PubKey != kp.PubKeyHex() {
		t.Fatalf("sealed metadata mismatch: %+v", sealed)
	}

	// Round-trip unseal
	unsealed, err := UnsealKeyPair(sealed, pass)
	if err != nil {
		t.Fatalf("unseal: %v", err)
	}
	if unsealed.Address != kp.Address || unsealed.PrivKeyHex() != kp.PrivKeyHex() || unsealed.Name != kp.Name {
		t.Fatalf("unsealed key mismatch")
	}

	// Wrong passphrase rejected
	if _, err := UnsealKeyPair(sealed, []byte("wrong-passphrase")); err == nil {
		t.Fatal("expected error for wrong passphrase")
	}

	// Tampered ciphertext rejected
	tamperedCT := sealed
	if strings.HasPrefix(tamperedCT.CiphertextHex, "00") {
		tamperedCT.CiphertextHex = "ff" + tamperedCT.CiphertextHex[2:]
	} else {
		tamperedCT.CiphertextHex = "00" + tamperedCT.CiphertextHex[2:]
	}
	if _, err := UnsealKeyPair(tamperedCT, pass); err == nil {
		t.Fatal("expected error for tampered ciphertext")
	}

	// Tampered AAD (address) rejected
	tamperedAAD := sealed
	otherKP, _ := GenerateKeyPair("other")
	tamperedAAD.Address = otherKP.Address
	if _, err := UnsealKeyPair(tamperedAAD, pass); err == nil {
		t.Fatal("expected error for tampered AAD address")
	}

	// File persistence + 0600 permissions
	dir := t.TempDir()
	sealedPath := filepath.Join(dir, "val-9.sealed.json")
	if err := SaveSealedKeyFile(sealedPath, sealed); err != nil {
		t.Fatalf("save sealed key: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions on sealed key file, got %o", perm)
		}
	}
	loaded, err := LoadSealedKeyFile(sealedPath)
	if err != nil {
		t.Fatalf("load sealed key: %v", err)
	}
	unsealed2, err := UnsealKeyPair(loaded, pass)
	if err != nil {
		t.Fatalf("unseal loaded: %v", err)
	}
	if unsealed2.Address != kp.Address {
		t.Fatalf("loaded unsealed address mismatch")
	}
}
