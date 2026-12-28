package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestV2KeysConfigGenesisCLI(t *testing.T) {
	dir := t.TempDir()
	seedFile := filepath.Join(dir, "seed.txt")
	if err := os.WriteFile(seedFile, []byte("master-seed-for-v2-cli-tests"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "val1.json")
	sealedPath := filepath.Join(dir, "val1.sealed.json")
	unsealedPath := filepath.Join(dir, "val1.unsealed.json")

	if err := run([]string{"keys", "derive", "--seed-file", seedFile, "--path", "m/0ai/val-1", "--name", "val-1", "--out", keyPath}); err != nil {
		t.Fatalf("keys derive failed: %v", err)
	}
	t.Setenv("ZEROAI_TEST_PASS", "super-secret-passphrase")
	if err := run([]string{"keys", "seal", "--in", keyPath, "--out", sealedPath, "--passphrase-env", "ZEROAI_TEST_PASS"}); err != nil {
		t.Fatalf("keys seal failed: %v", err)
	}
	if err := run([]string{"keys", "unseal", "--in", sealedPath, "--out", unsealedPath, "--passphrase-env", "ZEROAI_TEST_PASS"}); err != nil {
		t.Fatalf("keys unseal failed: %v", err)
	}

	kpOrig, err := chain.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	kpUnsealed, err := chain.LoadKeyFile(unsealedPath)
	if err != nil {
		t.Fatal(err)
	}
	if kpOrig.Address != kpUnsealed.Address || kpOrig.PrivKeyHex() != kpUnsealed.PrivKeyHex() {
		t.Fatalf("unsealed key does not match original derived key")
	}

	// Config init & validate for all profiles
	for _, prof := range []string{"dev", "testnet", "mainnet"} {
		cfgPath := filepath.Join(dir, prof+".config.json")
		if err := run([]string{"config", "init", "--profile", prof, "--out", cfgPath}); err != nil {
			t.Fatalf("config init %s failed: %v", prof, err)
		}
		if err := run([]string{"config", "validate", "--file", cfgPath}); err != nil {
			t.Fatalf("config validate %s failed: %v", prof, err)
		}
	}

	// Genesis validate
	gen, err := chain.BuildGenesisFromProject("", kpOrig, "val-1", "0ai-v2-cli-test", 10_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	genPath := filepath.Join(dir, "genesis.json")
	rawGen, _ := json.MarshalIndent(gen, "", "  ")
	if err := os.WriteFile(genPath, rawGen, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"genesis", "validate", "--file", genPath}); err != nil {
		t.Fatalf("genesis validate failed: %v", err)
	}
}

func TestV2ModulesRegistryAuditCLI(t *testing.T) {
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := chain.BuildGenesisFromProject("", val, "val-1", "0ai-v2-rpc-test", 10_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := chain.InitStore(home, gen, val); err != nil {
		t.Fatal(err)
	}
	node, err := chain.OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	// Register a service and submit an attestation
	tx1, err := chain.NewSignedTx("0ai-v2-rpc-test", chain.TxTypeRegisterService, 0, 1, chain.RegisterServicePayload{
		ServiceID: "svc-core", Name: "Core Service",
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.SubmitTx(tx1); err != nil {
		t.Fatal(err)
	}
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()

	if err := run([]string{"modules", "list", "--rpc", srv.URL}); err != nil {
		t.Fatalf("modules list failed: %v", err)
	}
	if err := run([]string{"modules", "invariants", "--rpc", srv.URL}); err != nil {
		t.Fatalf("modules invariants failed: %v", err)
	}
	if err := run([]string{"registry", "list", "--rpc", srv.URL}); err != nil {
		t.Fatalf("registry list failed: %v", err)
	}
	if err := run([]string{"registry", "show", "--service-id", "svc-core", "--rpc", srv.URL}); err != nil {
		t.Fatalf("registry show failed: %v", err)
	}
	if err := run([]string{"attestation", "list", "--rpc", srv.URL}); err != nil {
		t.Fatalf("attestation list failed: %v", err)
	}

	bundlePath := filepath.Join(t.TempDir(), "audit-bundle.json")
	if err := run([]string{"audit", "bundle", "--rpc", srv.URL, "--out", bundlePath, "--verify"}); err != nil {
		t.Fatalf("audit bundle failed: %v", err)
	}
	if err := run([]string{"audit", "verify", "--file", bundlePath}); err != nil {
		t.Fatalf("audit verify failed: %v", err)
	}
}
