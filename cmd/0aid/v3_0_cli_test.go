package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestV3LightClientAndFederationCLI(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	kpA, err := chain.GenerateKeyPair("alpha-1")
	if err != nil {
		t.Fatalf("keygen A: %v", err)
	}
	kpB, err := chain.GenerateKeyPair("beta-1")
	if err != nil {
		t.Fatalf("keygen B: %v", err)
	}

	genA := mustBuildGenesis(t, kpA, "a1", "0ai-cli-alpha", chain.DefaultInitialBalance)
	genB := mustBuildGenesis(t, kpB, "b1", "0ai-cli-beta", chain.DefaultInitialBalance)

	if _, _, _, err := chain.InitStore(dirA, genA, kpA); err != nil {
		t.Fatalf("InitStore A: %v", err)
	}
	nodeA, err := chain.OpenNode(dirA)
	if err != nil {
		t.Fatalf("OpenNode A: %v", err)
	}
	if _, err := nodeA.ProduceBlock(true); err != nil {
		t.Fatalf("produce A block 1: %v", err)
	}

	if _, _, _, err := chain.InitStore(dirB, genB, kpB); err != nil {
		t.Fatalf("InitStore B: %v", err)
	}
	nodeB, err := chain.OpenNode(dirB)
	if err != nil {
		t.Fatalf("OpenNode B: %v", err)
	}

	srvA := httptest.NewServer(nodeA.HTTPHandler())
	defer srvA.Close()
	srvB := httptest.NewServer(nodeB.HTTPHandler())
	defer srvB.Close()

	// 1. Export proof from Chain A via CLI.
	proofPath := filepath.Join(t.TempDir(), "alpha-proof.json")
	if err := run([]string{"light-client", "proof", "--rpc", srvA.URL, "--out", proofPath}); err != nil {
		t.Fatalf("0aid light-client proof: %v", err)
	}

	// 2. Verify exported proof offline via CLI (both light-client verify and proof verify-crosschain).
	if err := run([]string{"light-client", "verify", proofPath, "--chain-id", "0ai-cli-alpha"}); err != nil {
		t.Fatalf("0aid light-client verify: %v", err)
	}
	if err := run([]string{"proof", "verify-crosschain", "--file", proofPath}); err != nil {
		t.Fatalf("0aid proof verify-crosschain: %v", err)
	}

	// 3. Tampered proof must fail offline CLI verification with non-zero error.
	raw, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read proof: %v", err)
	}
	var tampered chain.LightClientAssuranceProof
	if err := json.Unmarshal(raw, &tampered); err != nil {
		t.Fatalf("unmarshal proof: %v", err)
	}
	tampered.Header.Height = 999
	tamperedRaw, _ := json.MarshalIndent(tampered, "", "  ")
	tamperedPath := filepath.Join(t.TempDir(), "tampered-proof.json")
	_ = os.WriteFile(tamperedPath, tamperedRaw, 0o644)
	if err := run([]string{"light-client", "verify", tamperedPath}); err == nil {
		t.Fatal("expected 0aid light-client verify to fail on tampered proof")
	}

	// 4. Seal Chain B's validator key and use --sealed-key + --seal-passphrase-file for federation txs!
	pass := []byte("test-v3-passphrase")
	passFile := filepath.Join(t.TempDir(), "pass.txt")
	if err := os.WriteFile(passFile, pass, 0o600); err != nil {
		t.Fatalf("write passfile: %v", err)
	}
	sf, err := chain.SealKeyPair(kpB, pass)
	if err != nil {
		t.Fatalf("SealKeyPair: %v", err)
	}
	sealedKeyPath := filepath.Join(t.TempDir(), "valB.sealed.json")
	if err := chain.SaveSealedKeyFile(sealedKeyPath, sf); err != nil {
		t.Fatalf("SaveSealedKeyFile: %v", err)
	}

	// Register Chain A on Chain B using the proof bundle as --validators-file!
	if err := run([]string{
		"tx", "federation-register",
		"--sealed-key", sealedKeyPath,
		"--seal-passphrase-file", passFile,
		"--rpc", srvB.URL,
		"--commit",
		"--peer-chain-id", "0ai-cli-alpha",
		"--peer-rpc", srvA.URL,
		"--description", "Alpha CLI test peer",
		"--validators-file", proofPath,
	}); err != nil {
		t.Fatalf("0aid tx federation-register: %v", err)
	}

	// Submit Chain A proof to Chain B using --sealed-key + --seal-passphrase-file!
	if err := run([]string{
		"tx", "federation-submit-proof",
		"--sealed-key", sealedKeyPath,
		"--seal-passphrase-file", passFile,
		"--rpc", srvB.URL,
		"--commit",
		"--proof-file", proofPath,
	}); err != nil {
		t.Fatalf("0aid tx federation-submit-proof: %v", err)
	}

	// Query federation chains and proofs via CLI.
	if err := run([]string{"federation", "chains", "--rpc", srvB.URL}); err != nil {
		t.Fatalf("0aid federation chains: %v", err)
	}
	if err := run([]string{"federation", "proofs", "--rpc", srvB.URL, "--chain-id", "0ai-cli-alpha"}); err != nil {
		t.Fatalf("0aid federation proofs: %v", err)
	}
}
