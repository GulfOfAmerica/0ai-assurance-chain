package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func mustBuildGenesis(t *testing.T, kp chain.KeyPair, moniker, chainID string, bal uint64) chain.GenesisConfig {
	t.Helper()
	g, err := chain.BuildGenesisFromProject("", kp, moniker, chainID, bal)
	if err != nil {
		t.Fatalf("BuildGenesisFromProject: %v", err)
	}
	return g
}

func TestV26CLIRotateValidatorKeySealedKeys(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "node-home")
	oldKey, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair old: %v", err)
	}
	newKey, err := chain.GenerateKeyPair("val-1-new")
	if err != nil {
		t.Fatalf("GenerateKeyPair new: %v", err)
	}

	pass := []byte("v26-sealed-rotation-passphrase")
	t.Setenv("TEST_V26_ROT_PASS", string(pass))

	oldSealedPath := filepath.Join(dir, "old.sealed.json")
	newSealedPath := filepath.Join(dir, "new.sealed.json")
	oldSF, err := chain.SealKeyPair(oldKey, pass)
	if err != nil {
		t.Fatalf("SealKeyPair old: %v", err)
	}
	if err := chain.SaveSealedKeyFile(oldSealedPath, oldSF); err != nil {
		t.Fatalf("SaveSealedKeyFile old: %v", err)
	}
	newSF, err := chain.SealKeyPair(newKey, pass)
	if err != nil {
		t.Fatalf("SealKeyPair new: %v", err)
	}
	if err := chain.SaveSealedKeyFile(newSealedPath, newSF); err != nil {
		t.Fatalf("SaveSealedKeyFile new: %v", err)
	}

	genesis := mustBuildGenesis(t, oldKey, "val-1", "0ai-v26-cli-1", chain.DefaultInitialBalance)
	if _, _, _, err := chain.InitStore(home, genesis, oldKey); err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	node, err := chain.OpenNode(home)
	if err != nil {
		t.Fatalf("OpenNode: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rpcCh := make(chan string, 1)
	go func() {
		_ = node.ServeWithOptions(ctx, chain.ServeOptions{
			RPCAddr: "127.0.0.1:0",
			OnListen: func(rpcAddr net.Addr, _ net.Addr) {
				rpcCh <- "http://" + rpcAddr.String()
			},
		})
	}()
	rpcURL := <-rpcCh

	if err := run([]string{
		"tx", "rotate-validator-key",
		"--sealed-key", oldSealedPath,
		"--new-sealed-key", newSealedPath,
		"--passphrase-env", "TEST_V26_ROT_PASS",
		"--reason", "cli sealed rotation test",
		"--fee", "1000",
		"--rpc", rpcURL,
		"--commit",
	}); err != nil {
		t.Fatalf("0aid tx rotate-validator-key failed: %v", err)
	}

	resp, err := http.Get(rpcURL + "/validators/key-rotations")
	if err != nil {
		t.Fatalf("GET /validators/key-rotations: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	var out struct {
		Rotations []chain.ValidatorKeyRotationRecord `json:"rotations"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode rotations: %v", err)
	}
	if len(out.Rotations) != 1 || out.Rotations[0].NewPubKey != newKey.PubKeyHex() {
		t.Fatalf("unexpected rotations: %+v", out.Rotations)
	}
}

func TestV26CLIConfigInitAndNodeStartOptions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sentry.config.json")
	if err := run([]string{
		"config", "init",
		"--profile", "mainnet",
		"--role", "sentry",
		"--private-peers", "http://10.0.0.5:26656,http://10.0.0.6:26656",
		"--disable-pex",
		"--signer-socket", "/run/0aid/signer.sock",
		"--out", cfgPath,
	}); err != nil {
		t.Fatalf("0aid config init failed: %v", err)
	}
	if err := run([]string{"config", "validate", "--file", cfgPath}); err != nil {
		t.Fatalf("0aid config validate failed: %v", err)
	}

	resolved, err := resolveNodeStartOptions([]string{
		"--config", cfgPath,
		"--home", filepath.Join(dir, "home"),
		"--block-time", (2 * time.Second).String(),
	})
	if err != nil {
		t.Fatalf("resolveNodeStartOptions: %v", err)
	}
	if resolved.Serve.Role != chain.NodeRoleSentry {
		t.Fatalf("expected role=sentry, got %q", resolved.Serve.Role)
	}
	if !resolved.Serve.DisablePEX {
		t.Fatalf("expected DisablePEX=true")
	}
	if len(resolved.Serve.PrivatePeers) != 2 {
		t.Fatalf("expected 2 private peers, got %v", resolved.Serve.PrivatePeers)
	}
	if resolved.SignerSocket != "/run/0aid/signer.sock" {
		t.Fatalf("expected SignerSocket=/run/0aid/signer.sock, got %q", resolved.SignerSocket)
	}
}
