package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestTxSealedKeySigningAcrossSubcommands(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "node")
	valKP, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair val-1: %v", err)
	}
	recipientKP, err := chain.GenerateKeyPair("recipient-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair recipient: %v", err)
	}

	gen, err := chain.BuildGenesisFromProject("", valKP, "val-1", "0ai-v22-tx-1", chain.DefaultInitialBalance)
	if err != nil {
		t.Fatalf("BuildGenesisFromProject: %v", err)
	}
	state, err := chain.NewStateFromGenesis(gen)
	if err != nil {
		t.Fatalf("NewStateFromGenesis: %v", err)
	}
	stateRoot, err := state.StateRoot()
	if err != nil {
		t.Fatalf("StateRoot: %v", err)
	}
	genBlock := chain.Block{
		Header: chain.BlockHeader{
			Height:    0,
			ChainID:   gen.ChainID,
			Timestamp: gen.GenesisTime,
			PrevHash:  chain.ZeroHash,
			StateRoot: stateRoot,
		},
		Transactions: []chain.Transaction{},
	}
	if err := genBlock.Sign(valKP); err != nil {
		t.Fatalf("Sign genesis block: %v", err)
	}

	pass := "v2.2-sealed-tx-passphrase-2026"
	t.Setenv("TEST_V22_TX_PASS", pass)
	passFile := filepath.Join(dir, "tx.pass")
	if err := os.WriteFile(passFile, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatalf("write passFile: %v", err)
	}

	sealedVal, err := chain.SealKeyPair(valKP, []byte(pass))
	if err != nil {
		t.Fatalf("SealKeyPair: %v", err)
	}
	_, _, sealedPath, err := chain.InitStoreWithGenesisBlockSealed(home, gen, genBlock, sealedVal)
	if err != nil {
		t.Fatalf("InitStoreWithGenesisBlockSealed: %v", err)
	}

	node, err := chain.OpenNodeWithKey(home, &valKP)
	if err != nil {
		t.Fatalf("OpenNodeWithKey: %v", err)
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

	submitAndAssert := func(name string, args []string) {
		t.Helper()
		out, err := captureStdout(t, func() error {
			return run(args)
		})
		if err != nil {
			t.Fatalf("%s failed: %v", name, err)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("%s invalid json output %q: %v", name, out, err)
		}
		if accepted, ok := resp["accepted"].(bool); !ok || !accepted {
			t.Fatalf("%s expected accepted=true, got: %+v", name, resp)
		}
	}

	// 1. transfer (--passphrase-env)
	submitAndAssert("tx transfer", []string{
		"tx", "transfer",
		"--rpc", rpcURL,
		"--sealed-key", sealedPath,
		"--passphrase-env", "TEST_V22_TX_PASS",
		"--to", recipientKP.Address,
		"--amount", "5000",
		"--memo", "sealed-transfer",
		"--commit",
	})

	// 2. policy-set (--passphrase-file)
	submitAndAssert("tx policy-set", []string{
		"tx", "policy-set",
		"--rpc", rpcURL,
		"--sealed-key", sealedPath,
		"--passphrase-file", passFile,
		"--id", "pol-mainnet-core",
		"--name", "Mainnet Core Assurance",
		"--service-id", "*",
		"--require-passed-attestation",
		"--block-on-critical",
		"--enabled",
		"--commit",
	})

	// 3. multisig-create (--passphrase-env)
	submitAndAssert("tx multisig-create", []string{
		"tx", "multisig-create",
		"--rpc", rpcURL,
		"--sealed-key", sealedPath,
		"--passphrase-env", "TEST_V22_TX_PASS",
		"--id", "ms-treasury-1",
		"--title", "Core Treasury",
		"--owners", valKP.Address + "," + recipientKP.Address,
		"--threshold", "2",
		"--deposit", "10000",
		"--commit",
	})

	// 4. register-service (--passphrase-file)
	submitAndAssert("tx register-service", []string{
		"tx", "register-service",
		"--rpc", rpcURL,
		"--sealed-key", sealedPath,
		"--passphrase-file", passFile,
		"--id", "0ai-mainnet-core",
		"--name", "0AI Mainnet Core",
		"--repo-url", "https://github.com/GulfOfAmerica/0ai-assurance-chain",
		"--commit",
	})

	// 5. delegate (--passphrase-env)
	submitAndAssert("tx delegate", []string{
		"tx", "delegate",
		"--rpc", rpcURL,
		"--sealed-key", sealedPath,
		"--passphrase-env", "TEST_V22_TX_PASS",
		"--validator", "val-1",
		"--amount", "2500",
		"--commit",
	})

	// 6. security scope-register (--passphrase-env)
	submitAndAssert("security scope-register", []string{
		"security", "scope-register",
		"--rpc", rpcURL,
		"--sealed-key", sealedPath,
		"--passphrase-env", "TEST_V22_TX_PASS",
		"--scope-id", "scope-mainnet-1",
		"--service-id", "0ai-mainnet-core",
		"--title", "Mainnet Core Scope",
		"--targets", "rpc.0ai.local,p2p.0ai.local",
		"--rules-digest", "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"--max-bounty", "50000",
		"--commit",
	})

	// Verify zero plaintext node_key.json was ever written to disk.
	if _, err := os.Stat(filepath.Join(home, "node_key.json")); !os.IsNotExist(err) {
		t.Fatalf("plaintext node_key.json must not exist after sealed-key tx signing")
	}

	// Verify node height advanced by 6 committed blocks.
	st, err := node.Status()
	if err != nil {
		t.Fatalf("node.Status: %v", err)
	}
	if st.Height != 6 {
		t.Fatalf("expected height 6 after 6 sealed txs, got %d", st.Height)
	}
}

func TestTxSealedKeySigningErrors(t *testing.T) {
	dir := t.TempDir()
	kp, err := chain.GenerateKeyPair("err-signer")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	plainPath := filepath.Join(dir, "plain.key.json")
	if err := chain.SaveKeyFile(plainPath, kp); err != nil {
		t.Fatalf("SaveKeyFile: %v", err)
	}
	sealed, err := chain.SealKeyPair(kp, []byte("correct-passphrase-2026"))
	if err != nil {
		t.Fatalf("SealKeyPair: %v", err)
	}
	sealedPath := filepath.Join(dir, "sealed.key.json")
	if err := chain.SaveSealedKeyFile(sealedPath, sealed); err != nil {
		t.Fatalf("SaveSealedKeyFile: %v", err)
	}
	t.Setenv("TEST_V22_WRONG_PASS", "wrong-passphrase-2026")
	t.Setenv("TEST_V22_RIGHT_PASS", "correct-passphrase-2026")

	// 1. Both --key and --sealed-key rejected.
	if _, err := captureStdout(t, func() error {
		return run([]string{
			"tx", "transfer",
			"--key", plainPath,
			"--sealed-key", sealedPath,
			"--passphrase-env", "TEST_V22_RIGHT_PASS",
			"--to", kp.Address,
			"--amount", "10",
		})
	}); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected mutual-exclusion error for --key + --sealed-key, got: %v", err)
	}

	// 2. Neither --key nor --sealed-key rejected.
	if _, err := captureStdout(t, func() error {
		return run([]string{
			"tx", "transfer",
			"--to", kp.Address,
			"--amount", "10",
		})
	}); err == nil || !strings.Contains(err.Error(), "requires --key or --sealed-key") {
		t.Fatalf("expected missing key error, got: %v", err)
	}

	// 3. --sealed-key without passphrase rejected.
	if _, err := captureStdout(t, func() error {
		return run([]string{
			"tx", "transfer",
			"--sealed-key", sealedPath,
			"--to", kp.Address,
			"--amount", "10",
		})
	}); err == nil {
		t.Fatalf("expected error when passphrase env/file is missing")
	}

	// 4. --sealed-key with wrong passphrase rejected.
	if _, err := captureStdout(t, func() error {
		return run([]string{
			"tx", "transfer",
			"--sealed-key", sealedPath,
			"--passphrase-env", "TEST_V22_WRONG_PASS",
			"--to", kp.Address,
			"--amount", "10",
		})
	}); err == nil {
		t.Fatalf("expected decryption error with wrong passphrase")
	}
}

func TestNodeJoinMainnetGenesisAndBootCLI(t *testing.T) {
	genesisFile := filepath.Join("..", "..", "networks", "mainnet", "genesis.json")
	if _, err := os.Stat(genesisFile); err != nil {
		t.Fatalf("mainnet genesis fixture missing at %s: %v", genesisFile, err)
	}

	home := filepath.Join(t.TempDir(), "joined-mainnet")
	t.Setenv("TEST_JOIN_SEAL_PASS", "mainnet-join-seal-passphrase-2026")

	out, err := captureStdout(t, func() error {
		return run([]string{
			"node", "join",
			"--genesis", genesisFile,
			"--home", home,
			"--profile", "mainnet",
			"--peers", "http://127.0.0.1:36656,http://127.0.0.1:37656",
			"--rpc-addr", "127.0.0.1:46657",
			"--p2p-listen", "127.0.0.1:46656",
			"--metrics-listen", "127.0.0.1:46660",
			"--seal-passphrase-env", "TEST_JOIN_SEAL_PASS",
		})
	})
	if err != nil {
		t.Fatalf("node join failed: %v", err)
	}

	var res struct {
		Joined       bool     `json:"joined"`
		ChainID      string   `json:"chain_id"`
		GenesisHash  string   `json:"genesis_hash"`
		Home         string   `json:"home"`
		Address      string   `json:"address"`
		PubKey       string   `json:"pub_key"`
		Sealed       bool     `json:"sealed"`
		KeyFile      string   `json:"key_file"`
		ConfigFile   string   `json:"config_file"`
		Peers        []string `json:"peers"`
		StartCommand string   `json:"start_command"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal node join output: %v", err)
	}
	if !res.Joined || res.ChainID != "0ai-mainnet-1" || !res.Sealed || res.GenesisHash == "" || len(res.Peers) != 2 {
		t.Fatalf("unexpected node join output: %+v", res)
	}
	if !strings.Contains(res.StartCommand, "0aid node start --config") || !strings.Contains(res.StartCommand, "--passphrase-env TEST_JOIN_SEAL_PASS") {
		t.Fatalf("unexpected start_command: %q", res.StartCommand)
	}

	// Verify node_key.sealed.json exists with 0600 perms and zero plaintext node_key.json exists.
	sealedInfo, err := os.Stat(res.KeyFile)
	if err != nil {
		t.Fatalf("stat sealed key %s: %v", res.KeyFile, err)
	}
	if runtime.GOOS != "windows" && sealedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on %s, got %04o", res.KeyFile, sealedInfo.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(home, "node_key.json")); !os.IsNotExist(err) {
		t.Fatalf("plaintext node_key.json must not exist after sealed node join")
	}

	// Verify genesis.json passes genesis validate.
	if _, err := captureStdout(t, func() error {
		return run([]string{"genesis", "validate", "--file", filepath.Join(home, "genesis.json")})
	}); err != nil {
		t.Fatalf("genesis validate failed on joined home: %v", err)
	}

	// Verify validator.json passes config validate.
	if _, err := captureStdout(t, func() error {
		return run([]string{"config", "validate", "--file", res.ConfigFile})
	}); err != nil {
		t.Fatalf("config validate failed on joined validator.json: %v", err)
	}

	// Verify the joined node boots cleanly from --config + --passphrase-env.
	resolved, err := resolveNodeStartOptions([]string{
		"--config", res.ConfigFile,
		"--passphrase-env", "TEST_JOIN_SEAL_PASS",
	})
	if err != nil {
		t.Fatalf("resolveNodeStartOptions: %v", err)
	}
	node, err := openNodeForStart(resolved)
	if err != nil {
		t.Fatalf("openNodeForStart: %v", err)
	}
	st, err := node.Status()
	if err != nil {
		t.Fatalf("node.Status: %v", err)
	}
	if st.ChainID != "0ai-mainnet-1" || st.Proposer != res.Address || st.Height != 0 {
		t.Fatalf("unexpected booted node status: %+v", st)
	}
}

func TestNodeJoinMainnetGuardrailsAndDeterministicSeed(t *testing.T) {
	genesisFile := filepath.Join("..", "..", "networks", "mainnet", "genesis.json")

	// 1. Mainnet profile without seal passphrase or --sealed-key must fail.
	if _, err := captureStdout(t, func() error {
		return run([]string{
			"node", "join",
			"--genesis", genesisFile,
			"--home", filepath.Join(t.TempDir(), "unsealed-mainnet"),
			"--profile", "mainnet",
		})
	}); err == nil || !strings.Contains(err.Error(), "mainnet requires") {
		t.Fatalf("expected mainnet seal guardrail error, got: %v", err)
	}

	// 2. Deterministic seed + derive-path produces identical addresses, and --sealed-key reuse matches.
	t.Setenv("TEST_JOIN_SEED", "deterministic-join-seed-0123456789")
	t.Setenv("TEST_JOIN_PASS_2", "deterministic-join-pass-0123456789")

	homeA := filepath.Join(t.TempDir(), "join-a")
	outA, err := captureStdout(t, func() error {
		return run([]string{
			"node", "join",
			"--genesis", genesisFile,
			"--home", homeA,
			"--profile", "mainnet",
			"--seed-env", "TEST_JOIN_SEED",
			"--derive-path", "m/0ai/0ai-mainnet-1/external/7",
			"--seal-passphrase-env", "TEST_JOIN_PASS_2",
		})
	})
	if err != nil {
		t.Fatalf("deterministic node join A: %v", err)
	}
	var resA map[string]any
	if err := json.Unmarshal([]byte(outA), &resA); err != nil {
		t.Fatalf("unmarshal A: %v", err)
	}

	homeB := filepath.Join(t.TempDir(), "join-b")
	outB, err := captureStdout(t, func() error {
		return run([]string{
			"node", "join",
			"--genesis", genesisFile,
			"--home", homeB,
			"--profile", "mainnet",
			"--sealed-key", resA["key_file"].(string),
			"--passphrase-env", "TEST_JOIN_PASS_2",
		})
	})
	if err != nil {
		t.Fatalf("sealed-key reuse node join B: %v", err)
	}
	var resB map[string]any
	if err := json.Unmarshal([]byte(outB), &resB); err != nil {
		t.Fatalf("unmarshal B: %v", err)
	}
	if resA["address"] != resB["address"] {
		t.Fatalf("expected identical address across sealed-key reuse: A=%v B=%v", resA["address"], resB["address"])
	}
	if _, err := os.Stat(filepath.Join(homeB, "node_key.json")); !os.IsNotExist(err) {
		t.Fatalf("plaintext node_key.json must not exist in homeB")
	}
}
