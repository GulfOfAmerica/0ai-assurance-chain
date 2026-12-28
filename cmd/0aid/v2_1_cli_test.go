package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestVersionCLITextAndJSON(t *testing.T) {
	origVer, origCommit := version, commit
	t.Cleanup(func() {
		version, commit = origVer, origCommit
		chain.SetBuildInfo(version, commit)
	})
	version = "v2.1.0-test"
	commit = "abcdef123456"

	outText, err := captureStdout(t, func() error {
		return run([]string{"version"})
	})
	if err != nil {
		t.Fatalf("run version: %v", err)
	}
	if strings.TrimSpace(outText) != "0aid v2.1.0-test (abcdef123456)" {
		t.Fatalf("unexpected version text: %q", outText)
	}

	outJSON, err := captureStdout(t, func() error {
		return run([]string{"version", "--json"})
	})
	if err != nil {
		t.Fatalf("run version --json: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(outJSON), &payload); err != nil {
		t.Fatalf("unmarshal version json: %v", err)
	}
	if payload["version"] != "v2.1.0-test" || payload["commit"] != "abcdef123456" {
		t.Fatalf("unexpected version json payload: %+v", payload)
	}
}

func TestNodeStartConfigAndCLIOverridePrecedence(t *testing.T) {
	dir := t.TempDir()
	homeDir := filepath.Join(dir, "val-1")
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cfg, err := chain.DefaultValidatorValidatorNodeConfig(chain.ProfileTestnet)
	if err != nil {
		t.Fatalf("default config: %v", err)
	}
	cfg.Home = homeDir
	cfg.RPCAddr = "127.0.0.1:27657"
	cfg.P2PListen = "127.0.0.1:27656"
	cfg.P2PURL = "http://127.0.0.1:27656"
	cfg.MetricsListen = "127.0.0.1:27660"
	cfg.BlockTime = "3s"
	cfg.Peers = []string{"http://127.0.0.1:28656"}
	cfg.SealedKeyFile = "node_key.sealed.json"
	cfgPath := filepath.Join(dir, "validator.json")
	if err := chain.SaveValidatorValidatorNodeConfig(cfgPath, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	// 1. Config-only resolution.
	res1, err := resolveNodeStartOptions([]string{"--config", cfgPath})
	if err != nil {
		t.Fatalf("resolve config only: %v", err)
	}
	if res1.Home != homeDir || res1.Serve.RPCAddr != "127.0.0.1:27657" || res1.Serve.P2PAddr != "127.0.0.1:27656" || res1.Serve.BlockTime != 3*time.Second || len(res1.Serve.Peers) != 1 {
		t.Fatalf("unexpected config resolution: %+v", res1)
	}

	// 2. Explicit CLI flags override config values.
	res2, err := resolveNodeStartOptions([]string{
		"--config", cfgPath,
		"--rpc-addr", "127.0.0.1:29657",
		"--p2p-listen", "127.0.0.1:29656",
		"--p2p-url", "http://127.0.0.1:29656",
		"--metrics-listen", "127.0.0.1:29660",
		"--peers", "http://127.0.0.1:30656,http://127.0.0.1:31656",
		"--block-time", "500ms",
	})
	if err != nil {
		t.Fatalf("resolve with overrides: %v", err)
	}
	if res2.Serve.RPCAddr != "127.0.0.1:29657" || res2.Serve.P2PAddr != "127.0.0.1:29656" || res2.Serve.P2PURL != "http://127.0.0.1:29656" || res2.Serve.MetricsAddr != "127.0.0.1:29660" || res2.Serve.BlockTime != 500*time.Millisecond || len(res2.Serve.Peers) != 2 {
		t.Fatalf("CLI override precedence failed: %+v", res2)
	}
}

func TestGenesisInitAndSealedKeyBootCLI(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "net")
	t.Setenv("TEST_GENESIS_SEED", "v2.1-cli-deterministic-seed-0123456789")
	t.Setenv("TEST_SEAL_PASS", "v2.1-cli-seal-passphrase-0123456789")

	out, err := captureStdout(t, func() error {
		return run([]string{
			"genesis", "init",
			"--chain-id", "0ai-v21-cli-1",
			"--validators", "3",
			"--profile", "mainnet",
			"--out-dir", outDir,
			"--seed-env", "TEST_GENESIS_SEED",
			"--seal-passphrase-env", "TEST_SEAL_PASS",
		})
	})
	if err != nil {
		t.Fatalf("genesis init CLI: %v", err)
	}
	var manifest chain.GenesisInitManifest
	if err := json.Unmarshal([]byte(out), &manifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if !manifest.Deterministic || !manifest.SealedKeys || len(manifest.Validators) != 3 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	// Verify genesis validate passes.
	if _, err := captureStdout(t, func() error {
		return run([]string{"genesis", "validate", "--file", manifest.GenesisFile})
	}); err != nil {
		t.Fatalf("genesis validate CLI: %v", err)
	}

	// Boot val-1 with --config + --passphrase-env (no plaintext node_key.json!).
	val1 := manifest.Validators[0]
	resolved, err := resolveNodeStartOptions([]string{
		"--config", val1.ConfigFile,
		"--passphrase-env", "TEST_SEAL_PASS",
	})
	if err != nil {
		t.Fatalf("resolveNodeStartOptions sealed: %v", err)
	}
	node, err := openNodeForStart(resolved)
	if err != nil {
		t.Fatalf("openNodeForStart sealed: %v", err)
	}
	st, err := node.Status()
	if err != nil {
		t.Fatalf("node.Status: %v", err)
	}
	if st.Proposer != val1.Address || st.ChainID != "0ai-v21-cli-1" {
		t.Fatalf("unexpected status from sealed boot: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(val1.Home, "node_key.json")); !os.IsNotExist(err) {
		t.Fatalf("plaintext node_key.json must not exist after sealed boot")
	}
}

func TestAuditBundleSignAndVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "node")
	valKP, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	gen, err := chain.BuildGenesisFromProject("", valKP, "val-1", "", chain.DefaultInitialBalance)
	if err != nil {
		t.Fatalf("BuildGenesisFromProject: %v", err)
	}
	if _, _, _, err := chain.InitStore(home, gen, valKP); err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	node, err := chain.OpenNode(home)
	if err != nil {
		t.Fatalf("OpenNode: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go func() {
		_ = node.ServeWithOptions(ctx, chain.ServeOptions{
			RPCAddr:   "127.0.0.1:0",
			BlockTime: 0,
			OnListen: func(rAddr net.Addr, _ net.Addr) {
				ready <- "http://" + rAddr.String()
			},
		})
	}()
	rpcURL := <-ready

	// Create an auditor key (both plaintext and sealed).
	auditorKP, err := chain.GenerateKeyPair("auditor-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair auditor: %v", err)
	}
	otherKP, err := chain.GenerateKeyPair("auditor-2")
	if err != nil {
		t.Fatalf("GenerateKeyPair other: %v", err)
	}
	pass := []byte("audit-cli-passphrase-2026")
	t.Setenv("TEST_AUDIT_PASS", string(pass))

	sealedAuditor, err := chain.SealKeyPair(auditorKP, pass)
	if err != nil {
		t.Fatalf("SealKeyPair: %v", err)
	}
	sealedPath := filepath.Join(dir, "auditor.sealed.json")
	if err := chain.SaveSealedKeyFile(sealedPath, sealedAuditor); err != nil {
		t.Fatalf("SaveSealedKeyFile: %v", err)
	}
	bundlePath := filepath.Join(dir, "signed-audit.json")

	// Export + sign with sealed key + verify.
	outExport, err := captureStdout(t, func() error {
		return run([]string{
			"audit", "bundle",
			"--rpc", rpcURL,
			"--sign-sealed-key", sealedPath,
			"--passphrase-env", "TEST_AUDIT_PASS",
			"--verify",
			"--out", bundlePath,
		})
	})
	if err != nil {
		t.Fatalf("audit bundle --sign-sealed-key: %v", err)
	}
	var exportRes map[string]any
	if err := json.Unmarshal([]byte(outExport), &exportRes); err != nil {
		t.Fatalf("unmarshal export result: %v", err)
	}
	if exportRes["auditor_signed"] != true || exportRes["auditor_address"] != auditorKP.Address {
		t.Fatalf("unexpected export summary: %+v", exportRes)
	}

	// Verify with matching --expected-auditor.
	outVerify, err := captureStdout(t, func() error {
		return run([]string{
			"audit", "verify",
			"--file", bundlePath,
			"--expected-auditor", auditorKP.Address,
		})
	})
	if err != nil {
		t.Fatalf("audit verify matching auditor: %v", err)
	}
	var verifyRes map[string]any
	if err := json.Unmarshal([]byte(outVerify), &verifyRes); err != nil {
		t.Fatalf("unmarshal verify result: %v", err)
	}
	if verifyRes["verified"] != true || verifyRes["auditor_signed"] != true || verifyRes["auditor_verified"] != true || verifyRes["auditor_address"] != auditorKP.Address {
		t.Fatalf("unexpected verify output: %+v", verifyRes)
	}

	// Verify with wrong --expected-auditor must fail.
	_, err = captureStdout(t, func() error {
		return run([]string{
			"audit", "verify",
			"--file", bundlePath,
			"--expected-auditor", otherKP.Address,
		})
	})
	if err == nil {
		t.Fatalf("expected audit verify with wrong --expected-auditor to fail")
	}
}
