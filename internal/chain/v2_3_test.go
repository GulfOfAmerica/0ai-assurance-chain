package chain

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSnapshotLatestEndpointAndDeterminism(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val-snap")
	if err != nil {
		t.Fatal(err)
	}
	user, err := GenerateKeyPair("user-snap")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v23-snap-test", DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}

	// Commit 2 blocks with transfers
	for i := uint64(1); i <= 2; i++ {
		tx, err := NewSignedTx(genesis.ChainID, TxTypeTransfer, i-1, 10, TransferPayload{
			To:     user.Address,
			Amount: 100 * i,
			Memo:   fmt.Sprintf("memo-%d", i),
		}, val)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := node.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
		if _, err := node.ProduceBlock(false); err != nil {
			t.Fatal(err)
		}
	}

	handler := node.HTTPHandler()
	fetch := func() LatestSnapshotBundle {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/snapshot/latest", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /snapshot/latest status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var b LatestSnapshotBundle
		if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
			t.Fatalf("decode /snapshot/latest: %v", err)
		}
		return b
	}

	b1 := fetch()
	b2 := fetch()

	if b1.ChainID != genesis.ChainID {
		t.Fatalf("chain_id = %q, want %q", b1.ChainID, genesis.ChainID)
	}
	if b1.Height != 2 {
		t.Fatalf("height = %d, want 2", b1.Height)
	}
	if b1.StateRoot == "" || b1.BlockHash == "" || b1.Timestamp == "" {
		t.Fatalf("expected non-empty state_root/block_hash/timestamp, got %+v", b1)
	}
	if b1.Commit == nil || len(b1.Commit.Votes) == 0 {
		t.Fatalf("expected non-empty BFT commit certificate in bundle")
	}
	if len(b1.ValidatorSet) != 1 || b1.ValidatorSet[0].Address != val.Address {
		t.Fatalf("unexpected validator_set: %+v", b1.ValidatorSet)
	}
	if b1.StateRoot != b2.StateRoot || b1.BlockHash != b2.BlockHash || b1.Snapshot.SnapshotHash != b2.Snapshot.SnapshotHash || b1.Snapshot.Signature != b2.Snapshot.Signature {
		t.Fatalf("GET /snapshot/latest is not deterministic at height %d", b1.Height)
	}
	if err := VerifyLatestSnapshotBundle(b1, genesis.ChainID, ""); err != nil {
		t.Fatalf("VerifyLatestSnapshotBundle failed: %v", err)
	}

	// Reject mismatched chain_id
	if err := VerifyLatestSnapshotBundle(b1, "wrong-chain-id", ""); err == nil {
		t.Fatalf("expected error for mismatched chain_id")
	}

	// Reject tampered state_root
	tampered := b1
	tampered.StateRoot = strings.Repeat("f", 64)
	if err := VerifyLatestSnapshotBundle(tampered, genesis.ChainID, ""); err == nil {
		t.Fatalf("expected error for tampered top-level state_root")
	}
	tamperedInner := b1
	tamperedInner.Snapshot.StateRoot = strings.Repeat("a", 64)
	tamperedInner.StateRoot = tamperedInner.Snapshot.StateRoot
	if err := VerifyLatestSnapshotBundle(tamperedInner, genesis.ChainID, ""); err == nil {
		t.Fatalf("expected error for tampered inner state_root")
	}

	// Method not allowed on POST /snapshot/latest
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/snapshot/latest", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /snapshot/latest status = %d, want 405", postRec.Code)
	}
}

func TestP2PPeerBookAndPEXMultiNodeDiscovery(t *testing.T) {
	// 3-node topology: Seed A, Peer B (connected to A), Node C (configured ONLY with Seed A).
	// Node C must discover and connect to Peer B dynamically via PEX and expose it in GET /p2p/peers.
	kpA, err := GenerateKeyPair("seed-a")
	if err != nil {
		t.Fatal(err)
	}
	kpB, err := GenerateKeyPair("peer-b")
	if err != nil {
		t.Fatal(err)
	}
	kpC, err := GenerateKeyPair("node-c")
	if err != nil {
		t.Fatal(err)
	}
	genesis := GenesisConfig{
		ChainID:     "0ai-v23-pex-test",
		GenesisTime: "2026-12-27T00:00:00Z",
		BaseDenom:   "u0aig",
		Accounts: []GenesisAccount{
			{Address: kpA.Address, Balance: 1_000_000},
			{Address: kpB.Address, Balance: 1_000_000},
			{Address: kpC.Address, Balance: 1_000_000},
		},
		Validators: []Validator{
			{ID: "val-a", Address: kpA.Address, PubKey: kpA.PubKeyHex(), VotingPower: 10, Active: true},
			{ID: "val-b", Address: kpB.Address, PubKey: kpB.PubKeyHex(), VotingPower: 10, Active: true},
			{ID: "val-c", Address: kpC.Address, PubKey: kpC.PubKeyHex(), VotingPower: 10, Active: true},
		},
	}

	// Build shared deterministic genesis block 0 signed by kpA
	st0, err := NewStateFromGenesis(genesis)
	if err != nil {
		t.Fatal(err)
	}
	root0, err := st0.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	genBlock := Block{
		Header: BlockHeader{
			Height:    0,
			ChainID:   genesis.ChainID,
			Timestamp: genesis.GenesisTime,
			PrevHash:  ZeroHash,
			StateRoot: root0,
		},
		Transactions: []Transaction{},
	}
	if err := genBlock.Sign(kpA); err != nil {
		t.Fatal(err)
	}

	startNode := func(kp KeyPair, peers []string) (*Node, string, context.CancelFunc) {
		home := t.TempDir()
		if _, _, err := InitStoreWithGenesisBlock(home, genesis, genBlock, kp); err != nil {
			t.Fatal(err)
		}
		n, err := OpenNode(home)
		if err != nil {
			t.Fatal(err)
		}
		n.SetSecurityConfig(NodeConfig{DisableRPCRateLimit: true})
		ctx, cancel := context.WithCancel(context.Background())
		addrCh := make(chan string, 1)
		go func() {
			_ = n.ServeWithOptions(ctx, ServeOptions{
				RPCAddr:   "127.0.0.1:0",
				Peers:     peers,
				BlockTime: 0,
				OnListen: func(rpcAddr net.Addr, _ net.Addr) {
					addrCh <- "http://" + rpcAddr.String()
				},
			})
		}()
		select {
		case addr := <-addrCh:
			return n, addr, cancel
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("timed out waiting for node listener")
			return nil, "", cancel
		}
	}

	_, urlA, cancelA := startNode(kpA, nil)
	defer cancelA()

	nodeB, urlB, cancelB := startNode(kpB, []string{urlA})
	defer cancelB()
	if err := nodeB.ConnectPeer(urlA); err != nil {
		t.Fatalf("Peer B ConnectPeer(Seed A): %v", err)
	}

	// Node C points ONLY at Seed A
	nodeC, urlC, cancelC := startNode(kpC, []string{urlA})
	defer cancelC()

	// Wait until Node C discovers & connects to Peer B via PEX
	deadline := time.Now().Add(5 * time.Second)
	var book PeerBookSnapshot
	for time.Now().Before(deadline) {
		_ = nodeC.ConnectPeer(urlA)
		nodeC.ExchangePeers()
		resp, err := http.Get(urlC + "/p2p/peers")
		if err == nil {
			_ = json.NewDecoder(resp.Body).Decode(&book)
			_ = resp.Body.Close()
			if book.ConnectedCount >= 2 && len(book.DiscoveredPeers) >= 1 {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	if book.Self != urlC {
		t.Fatalf("self = %q, want %q", book.Self, urlC)
	}
	if book.ConnectedCount != 2 {
		t.Fatalf("connected_count = %d, want 2 (book=%+v)", book.ConnectedCount, book)
	}
	if len(book.ConfiguredPeers) != 1 || book.ConfiguredPeers[0] != urlA {
		t.Fatalf("configured_peers = %v, want [%s]", book.ConfiguredPeers, urlA)
	}
	if len(book.DiscoveredPeers) != 1 || book.DiscoveredPeers[0] != urlB {
		t.Fatalf("discovered_peers = %v, want [%s]", book.DiscoveredPeers, urlB)
	}

	seen := map[string]PeerInfo{}
	for _, p := range book.Peers {
		if p.P2PURL == urlC {
			t.Fatalf("peer book must never contain self %s", urlC)
		}
		seen[p.P2PURL] = p
	}
	if pA, ok := seen[urlA]; !ok || pA.Source != PeerSourceConfigured || !pA.Connected || pA.LastSeen == "" {
		t.Fatalf("unexpected Seed A record: %+v", pA)
	}
	if pB, ok := seen[urlB]; !ok || pB.Source != PeerSourceDiscovered || !pB.Connected || pB.LastSeen == "" {
		t.Fatalf("unexpected Peer B record: %+v", pB)
	}

	// Verify MaxDiscoveredPeers cap (64) and self-exclusion
	local := nodeC.LocalPeerInfo()
	for i := 0; i < MaxDiscoveredPeers+20; i++ {
		_ = nodeC.validateAndRegisterPeer(PeerInfo{
			NodeID:      fmt.Sprintf("peer-%d", i),
			Address:     fmt.Sprintf("0ai1peer%d", i),
			P2PURL:      fmt.Sprintf("http://127.0.0.1:%d", 30000+i),
			ChainID:     local.ChainID,
			GenesisHash: local.GenesisHash,
		}, "")
	}
	cappedBook := nodeC.PeerBook()
	if len(cappedBook.DiscoveredPeers) > MaxDiscoveredPeers {
		t.Fatalf("discovered_peers len = %d exceeds cap %d", len(cappedBook.DiscoveredPeers), MaxDiscoveredPeers)
	}
}

func TestExplorerV23SSEReconnectPeersAndBlockDiff(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("exp-v23")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v23-exp", DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	node.HTTPHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/explorer", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /explorer status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "innerHTML") {
		t.Fatalf("GET /explorer must not use innerHTML")
	}
	for _, marker := range []string{
		"P2P Peers &amp; Sync (/p2p/peers)",
		"p2p-sync-kv",
		"p2p-sync-badge",
		"discovered_peers",
		"Live Block Diff",
		"tbl-block-diff",
		"recordLiveBlockDiff",
		"prev_state_root",
		"scheduleReconnect",
		"maxBackoffMs = 15000",
		"Reconnecting (attempt ",
		"Offline",
		"Live",
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("GET /explorer missing v2.3.0 marker %q", marker)
		}
	}
}
