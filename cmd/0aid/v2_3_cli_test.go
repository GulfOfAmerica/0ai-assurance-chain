package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestNodeJoinSyncFromHappyPathAndSealed(t *testing.T) {
	// Boot a source node and advance it to height 3
	srcHome := t.TempDir()
	val, err := chain.GenerateKeyPair("src-val")
	if err != nil {
		t.Fatal(err)
	}
	user, err := chain.GenerateKeyPair("src-user")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := chain.BuildGenesisFromProject("", val, "val-1", "0ai-v23-sync-cli", chain.DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := chain.InitStore(srcHome, genesis, val); err != nil {
		t.Fatal(err)
	}
	srcNode, err := chain.OpenNode(srcHome)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 3; i++ {
		tx, err := chain.NewSignedTx(genesis.ChainID, chain.TxTypeTransfer, i-1, 10, chain.TransferPayload{
			To:     user.Address,
			Amount: 50 * i,
			Memo:   "sync-test",
		}, val)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srcNode.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
		if _, err := srcNode.ProduceBlock(false); err != nil {
			t.Fatal(err)
		}
	}
	srcStatus, err := srcNode.Status()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrCh := make(chan string, 1)
	go func() {
		_ = srcNode.ServeWithOptions(ctx, chain.ServeOptions{
			RPCAddr: "127.0.0.1:0",
			OnListen: func(rpcAddr net.Addr, _ net.Addr) {
				addrCh <- "http://" + rpcAddr.String()
			},
		})
	}()
	rpcURL := <-addrCh

	genesisPath := filepath.Join(t.TempDir(), "genesis.json")
	rawGen, _ := json.MarshalIndent(genesis, "", "  ")
	if err := os.WriteFile(genesisPath, rawGen, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1) Dev profile fast-join via --sync-from
	newHome := filepath.Join(t.TempDir(), "joined-dev")
	out, err := captureStdout(t, func() error {
		return run([]string{
			"node", "join",
			"--genesis", genesisPath,
			"--home", newHome,
			"--profile", "dev",
			"--peers", rpcURL,
			"--sync-from", rpcURL,
		})
	})
	if err != nil {
		t.Fatalf("node join --sync-from failed: %v", err)
	}
	var joinResp map[string]any
	if err := json.Unmarshal([]byte(out), &joinResp); err != nil {
		t.Fatalf("decode join json: %v\n%s", err, out)
	}
	if uint64(joinResp["synced_height"].(float64)) != 3 {
		t.Fatalf("synced_height = %v, want 3", joinResp["synced_height"])
	}
	if joinResp["synced_state_root"] != srcStatus.StateRoot {
		t.Fatalf("synced_state_root = %v, want %s", joinResp["synced_state_root"], srcStatus.StateRoot)
	}

	// Boot joined node directly and confirm it starts at height 3 with identical state root
	joinedNode, err := chain.OpenNode(newHome)
	if err != nil {
		t.Fatalf("OpenNode on fast-synced home: %v", err)
	}
	joinedStatus, err := joinedNode.Status()
	if err != nil {
		t.Fatal(err)
	}
	if joinedStatus.Height != 3 {
		t.Fatalf("joined node height = %d, want 3", joinedStatus.Height)
	}
	if joinedStatus.StateRoot != srcStatus.StateRoot {
		t.Fatalf("joined node state_root = %s, want %s", joinedStatus.StateRoot, srcStatus.StateRoot)
	}

	// 2) Mainnet sealed-key fast-join via --sync-from (zero plaintext node_key.json)
	t.Setenv("TEST_V23_SEAL_PASS", "v23-sealed-passphrase")
	sealedHome := filepath.Join(t.TempDir(), "joined-mainnet")
	outSealed, err := captureStdout(t, func() error {
		return run([]string{
			"node", "join",
			"--genesis", genesisPath,
			"--home", sealedHome,
			"--profile", "mainnet",
			"--seal-passphrase-env", "TEST_V23_SEAL_PASS",
			"--sync-from", rpcURL,
		})
	})
	if err != nil {
		t.Fatalf("sealed node join --sync-from failed: %v", err)
	}
	if !strings.Contains(outSealed, srcStatus.StateRoot) {
		t.Fatalf("sealed join output missing synced state_root: %s", outSealed)
	}
	if _, err := os.Stat(filepath.Join(sealedHome, "node_key.json")); !os.IsNotExist(err) {
		t.Fatalf("plaintext node_key.json must not exist in sealed fast-join home")
	}
}

func TestNodeJoinSyncFromRejectsMismatchTamperAndUnreachable(t *testing.T) {
	srcHome := t.TempDir()
	val, err := chain.GenerateKeyPair("src-val-neg")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := chain.BuildGenesisFromProject("", val, "val-1", "0ai-v23-neg-a", chain.DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := chain.InitStore(srcHome, genesis, val); err != nil {
		t.Fatal(err)
	}
	srcNode, err := chain.OpenNode(srcHome)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := srcNode.LatestSnapshotBundle()
	if err != nil {
		t.Fatal(err)
	}

	// 1) Mismatched chain_id
	otherGenesis := genesis
	otherGenesis.ChainID = "0ai-v23-neg-b"
	otherGenPath := filepath.Join(t.TempDir(), "other-genesis.json")
	rawOther, _ := json.MarshalIndent(otherGenesis, "", "  ")
	_ = os.WriteFile(otherGenPath, rawOther, 0o644)

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(bundle)
	}))
	defer goodSrv.Close()

	if err := run([]string{
		"node", "join",
		"--genesis", otherGenPath,
		"--home", filepath.Join(t.TempDir(), "mismatch"),
		"--profile", "dev",
		"--sync-from", goodSrv.URL,
	}); err == nil || !strings.Contains(err.Error(), "chain_id") {
		t.Fatalf("expected chain_id mismatch error, got: %v", err)
	}

	// 2) Tampered state_root
	tampered := bundle
	tampered.StateRoot = strings.Repeat("e", 64)
	tamperedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(tampered)
	}))
	defer tamperedSrv.Close()

	goodGenPath := filepath.Join(t.TempDir(), "good-genesis.json")
	rawGood, _ := json.MarshalIndent(genesis, "", "  ")
	_ = os.WriteFile(goodGenPath, rawGood, 0o644)

	if err := run([]string{
		"node", "join",
		"--genesis", goodGenPath,
		"--home", filepath.Join(t.TempDir(), "tampered"),
		"--profile", "dev",
		"--sync-from", tamperedSrv.URL,
	}); err == nil || !strings.Contains(err.Error(), "state_root") {
		t.Fatalf("expected state_root verification error, got: %v", err)
	}

	// 3) Unreachable RPC
	if err := run([]string{
		"node", "join",
		"--genesis", goodGenPath,
		"--home", filepath.Join(t.TempDir(), "unreachable"),
		"--profile", "dev",
		"--sync-from", "http://127.0.0.1:1",
	}); err == nil {
		t.Fatalf("expected error for unreachable --sync-from RPC")
	}
}

func TestP2PPeersCLI(t *testing.T) {
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("p2p-cli-val")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := chain.BuildGenesisFromProject("", val, "val-1", "0ai-v23-p2p-cli", chain.DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := chain.InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := chain.OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrCh := make(chan string, 1)
	go func() {
		_ = node.ServeWithOptions(ctx, chain.ServeOptions{
			RPCAddr: "127.0.0.1:0",
			OnListen: func(rpcAddr net.Addr, _ net.Addr) {
				addrCh <- "http://" + rpcAddr.String()
			},
		})
	}()
	select {
	case rpcURL := <-addrCh:
		jsonOut, err := captureStdout(t, func() error {
			return run([]string{"p2p", "peers", "--rpc", rpcURL})
		})
		if err != nil {
			t.Fatalf("0aid p2p peers failed: %v", err)
		}
		var book chain.PeerBookSnapshot
		if err := json.Unmarshal([]byte(jsonOut), &book); err != nil {
			t.Fatalf("decode p2p peers json: %v\n%s", err, jsonOut)
		}
		if book.Self != rpcURL {
			t.Fatalf("book.Self = %q, want %q", book.Self, rpcURL)
		}
		textOut, err := captureStdout(t, func() error {
			return run([]string{"p2p", "peers", "--rpc", rpcURL, "--json=false"})
		})
		if err != nil {
			t.Fatalf("0aid p2p peers --json=false failed: %v", err)
		}
		if !strings.Contains(textOut, "Self: "+rpcURL) {
			t.Fatalf("unexpected text output: %s", textOut)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for node")
	}
}
