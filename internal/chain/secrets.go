package chain

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// DeterministicKeyDomain is the domain separation prefix for v2 deterministic Ed25519 key derivation.
	DeterministicKeyDomain = "0ai-assurance-ed25519-v2:"

	// SealedKeyVersion identifies the v2 authenticated-encryption format for validator secret keys.
	SealedKeyVersion    = 2
	SealedKeyKDF        = "pbkdf2-hmac-sha256"
	SealedKeyIterations = 100_000
	SealedKeyCipher     = "aes-256-gcm"
	SealedKeyAADPrefix  = "0ai-sealed-key-v2:"
	sealedKeySaltBytes  = 16
	sealedKeyNonceBytes = 12
	sealedKeyAESBytes   = 32
)

// SealedKeyFile is the encrypted-at-rest JSON envelope for a validator or operator Ed25519 keypair.
type SealedKeyFile struct {
	Version       int    `json:"version"`
	KDF           string `json:"kdf"`
	Iterations    int    `json:"iterations"`
	Cipher        string `json:"cipher"`
	Name          string `json:"name,omitempty"`
	Address       string `json:"address"`
	PubKey        string `json:"pub_key"`
	SaltHex       string `json:"salt_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

// DeriveDeterministicKeyPair deterministically derives an Ed25519 KeyPair from seed and derivation path
// using domain-separated HMAC-SHA512 ("0ai-assurance-ed25519-v2:" + path).
func DeriveDeterministicKeyPair(seed []byte, path string, name string) (KeyPair, error) {
	if len(seed) == 0 {
		return KeyPair{}, errors.New("deterministic key derivation requires non-empty seed")
	}
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return KeyPair{}, errors.New("deterministic key derivation requires non-empty path")
	}
	mac := hmac.New(sha512.New, []byte(DeterministicKeyDomain+cleanPath))
	_, _ = mac.Write(seed)
	digest := mac.Sum(nil)

	priv := ed25519.NewKeyFromSeed(digest[:ed25519.SeedSize])
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return KeyPair{}, errors.New("failed to derive ed25519 public key")
	}
	return KeyPair{
		Name:       strings.TrimSpace(name),
		Address:    AddressFromPubKey(pub),
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

// SealKeyPair encrypts kp at rest using PBKDF2-HMAC-SHA256 (100,000 iterations) and AES-256-GCM
// with associated data bound to the key's 0ai1 address.
func SealKeyPair(kp KeyPair, passphrase []byte) (SealedKeyFile, error) {
	if len(passphrase) == 0 {
		return SealedKeyFile{}, errors.New("seal keypair requires non-empty passphrase")
	}
	if len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return SealedKeyFile{}, errors.New("invalid ed25519 private key")
	}
	pub, ok := kp.PrivateKey.Public().(ed25519.PublicKey)
	if !ok {
		return SealedKeyFile{}, errors.New("failed to derive ed25519 public key")
	}
	addr := AddressFromPubKey(pub)
	if kp.Address != "" && kp.Address != addr {
		return SealedKeyFile{}, errors.New("keypair address does not match private key")
	}
	kp.PublicKey = pub
	kp.Address = addr

	salt := make([]byte, sealedKeySaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return SealedKeyFile{}, fmt.Errorf("generate kdf salt: %w", err)
	}
	nonce := make([]byte, sealedKeyNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return SealedKeyFile{}, fmt.Errorf("generate gcm nonce: %w", err)
	}

	aesKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, SealedKeyIterations, sealedKeyAESBytes)
	if err != nil {
		return SealedKeyFile{}, fmt.Errorf("derive sealing key: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return SealedKeyFile{}, fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SealedKeyFile{}, fmt.Errorf("init aes-gcm: %w", err)
	}

	plaintext, err := json.Marshal(kp.ToKeyFile())
	if err != nil {
		return SealedKeyFile{}, fmt.Errorf("marshal key material: %w", err)
	}
	aad := []byte(SealedKeyAADPrefix + addr)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	return SealedKeyFile{
		Version:       SealedKeyVersion,
		KDF:           SealedKeyKDF,
		Iterations:    SealedKeyIterations,
		Cipher:        SealedKeyCipher,
		Name:          kp.Name,
		Address:       addr,
		PubKey:        hex.EncodeToString(pub),
		SaltHex:       hex.EncodeToString(salt),
		NonceHex:      hex.EncodeToString(nonce),
		CiphertextHex: hex.EncodeToString(ciphertext),
	}, nil
}

// UnsealKeyPair authenticates and decrypts a SealedKeyFile using passphrase.
func UnsealKeyPair(sf SealedKeyFile, passphrase []byte) (KeyPair, error) {
	if len(passphrase) == 0 {
		return KeyPair{}, errors.New("unseal keypair requires non-empty passphrase")
	}
	if sf.Version != SealedKeyVersion {
		return KeyPair{}, fmt.Errorf("unsupported sealed key version %d", sf.Version)
	}
	if sf.KDF != SealedKeyKDF {
		return KeyPair{}, fmt.Errorf("unsupported sealed key kdf %q", sf.KDF)
	}
	if sf.Iterations < SealedKeyIterations {
		return KeyPair{}, fmt.Errorf("sealed key iterations %d below minimum %d", sf.Iterations, SealedKeyIterations)
	}
	if sf.Cipher != SealedKeyCipher {
		return KeyPair{}, fmt.Errorf("unsupported sealed key cipher %q", sf.Cipher)
	}
	if err := ValidateAddress(sf.Address); err != nil {
		return KeyPair{}, fmt.Errorf("invalid sealed key address: %w", err)
	}
	salt, err := hex.DecodeString(strings.TrimSpace(sf.SaltHex))
	if err != nil || len(salt) != sealedKeySaltBytes {
		return KeyPair{}, errors.New("invalid sealed key salt")
	}
	nonce, err := hex.DecodeString(strings.TrimSpace(sf.NonceHex))
	if err != nil || len(nonce) != sealedKeyNonceBytes {
		return KeyPair{}, errors.New("invalid sealed key nonce")
	}
	ciphertext, err := hex.DecodeString(strings.TrimSpace(sf.CiphertextHex))
	if err != nil || len(ciphertext) == 0 {
		return KeyPair{}, errors.New("invalid sealed key ciphertext")
	}

	aesKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, sf.Iterations, sealedKeyAESBytes)
	if err != nil {
		return KeyPair{}, fmt.Errorf("derive unsealing key: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return KeyPair{}, fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return KeyPair{}, fmt.Errorf("init aes-gcm: %w", err)
	}

	aad := []byte(SealedKeyAADPrefix + sf.Address)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return KeyPair{}, errors.New("failed to unseal keypair: invalid passphrase or tampered key envelope")
	}

	var kf KeyFile
	if err := json.Unmarshal(plaintext, &kf); err != nil {
		return KeyPair{}, fmt.Errorf("decode unsealed key material: %w", err)
	}
	kp, err := KeyPairFromPrivateKeyHex(kf.Name, kf.PrivateKey)
	if err != nil {
		return KeyPair{}, err
	}
	if kp.Address != sf.Address {
		return KeyPair{}, errors.New("unsealed key address mismatch")
	}
	if sf.PubKey != "" && !strings.EqualFold(kp.PubKeyHex(), sf.PubKey) {
		return KeyPair{}, errors.New("unsealed key public key mismatch")
	}
	return kp, nil
}

// SaveSealedKeyFile writes a SealedKeyFile to disk and enforces 0600 permissions on POSIX systems.
func SaveSealedKeyFile(path string, sf SealedKeyFile) error {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o755); err != nil {
		return fmt.Errorf("create sealed key directory: %w", err)
	}
	encoded, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sealed key file: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(clean, encoded, 0o600); err != nil {
		return fmt.Errorf("write sealed key file: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(clean, 0o600); err != nil {
			return fmt.Errorf("chmod sealed key file: %w", err)
		}
	}
	return nil
}

// LoadSealedKeyFile reads and parses a SealedKeyFile from disk.
func LoadSealedKeyFile(path string) (SealedKeyFile, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return SealedKeyFile{}, fmt.Errorf("read sealed key file: %w", err)
	}
	var sf SealedKeyFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return SealedKeyFile{}, fmt.Errorf("parse sealed key file: %w", err)
	}
	return sf, nil
}

// ReadSecretFromEnvOrFile loads sensitive secret material (passphrase or seed) strictly from
// either an environment variable or a file path, never from CLI argv flags.
func ReadSecretFromEnvOrFile(envVar, filePath, label string) ([]byte, error) {
	envVar = strings.TrimSpace(envVar)
	filePath = strings.TrimSpace(filePath)
	if envVar == "" && filePath == "" {
		return nil, fmt.Errorf("%s requires either an environment variable or a file path", label)
	}
	if envVar != "" && filePath != "" {
		return nil, fmt.Errorf("%s must specify only one of env var or file path", label)
	}
	if envVar != "" {
		val := os.Getenv(envVar)
		if len(val) == 0 {
			return nil, fmt.Errorf("environment variable %s is empty or unset", envVar)
		}
		return []byte(val), nil
	}
	raw, err := os.ReadFile(filepath.Clean(filePath))
	if err != nil {
		return nil, fmt.Errorf("read %s file: %w", label, err)
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%s file %s is empty", label, filePath)
	}
	return trimmed, nil
}
