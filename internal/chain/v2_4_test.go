package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func totalAccountSupply(s *ChainState) uint64 {
	var total uint64
	for _, acc := range s.Accounts {
		if acc != nil {
			total += acc.Balance
		}
	}
	return total
}

func TestSyncFromPeersPreservesConnectedCount(t *testing.T) {
	val1, err := GenerateKeyPair("v24-p2p-1")
	if err != nil {
		t.Fatal(err)
	}
	val2, err := GenerateKeyPair("v24-p2p-2")
	if err != nil {
		t.Fatal(err)
	}
	val3, err := GenerateKeyPair("v24-p2p-3")
	if err != nil {
		t.Fatal(err)
	}

	genesis, err := BuildGenesisFromProject("", val1, "val-1", "0ai-v24-p2p-test", DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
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
	if err := genBlock.Sign(val1); err != nil {
		t.Fatal(err)
	}

	mkNode := func(kp KeyPair) (*Node, *httptest.Server) {
		home := t.TempDir()
		if _, _, err := InitStoreWithGenesisBlock(home, genesis, genBlock, kp); err != nil {
			t.Fatal(err)
		}
		node, err := OpenNode(home)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(node.HTTPHandler())
		node.SetP2PURL(srv.URL)
		return node, srv
	}

	n1, srv1 := mkNode(val1)
	defer srv1.Close()
	_, srv2 := mkNode(val2)
	defer srv2.Close()
	_, srv3 := mkNode(val3)

	n1.SetConfiguredPeers([]string{srv2.URL})
	if err := n1.ConnectPeer(srv2.URL); err != nil {
		t.Fatalf("ConnectPeer(srv2): %v", err)
	}
	if err := n1.ConnectPeer(srv3.URL); err != nil {
		t.Fatalf("ConnectPeer(srv3): %v", err)
	}

	// Run multiple SyncFromPeers() cycles and verify connected_count stays 2 every time.
	for cycle := 1; cycle <= 3; cycle++ {
		if _, err := n1.SyncFromPeers(); err != nil {
			t.Fatalf("SyncFromPeers cycle %d: %v", cycle, err)
		}
		rec := httptest.NewRecorder()
		n1.HTTPHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/p2p/peers", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /p2p/peers status = %d", rec.Code)
		}
		var book PeerBookSnapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &book); err != nil {
			t.Fatalf("decode /p2p/peers: %v", err)
		}
		if book.ConnectedCount != 2 {
			t.Fatalf("cycle %d: expected connected_count=2, got %d (peers=%+v)", cycle, book.ConnectedCount, book.Peers)
		}
		byURL := make(map[string]PeerInfo, len(book.Peers))
		for _, p := range book.Peers {
			byURL[p.P2PURL] = p
		}
		if !byURL[srv2.URL].Connected || byURL[srv2.URL].Source != PeerSourceConfigured || byURL[srv2.URL].LastSeen == "" {
			t.Fatalf("cycle %d: unexpected configured peer record: %+v", cycle, byURL[srv2.URL])
		}
		if !byURL[srv3.URL].Connected || byURL[srv3.URL].Source != PeerSourceDiscovered || byURL[srv3.URL].LastSeen == "" {
			t.Fatalf("cycle %d: unexpected discovered peer record: %+v", cycle, byURL[srv3.URL])
		}
	}

	// Shut down srv3 and confirm SyncFromPeers marks it disconnected while srv2 remains connected.
	srv3.Close()
	if _, err := n1.SyncFromPeers(); err != nil {
		t.Fatalf("SyncFromPeers after srv3 close: %v", err)
	}
	book := n1.PeerBook()
	if book.ConnectedCount != 1 {
		t.Fatalf("expected connected_count=1 after peer shutdown, got %d (peers=%+v)", book.ConnectedCount, book.Peers)
	}
}

func TestOrderMempoolForBlockPriorityAndPerSenderNonce(t *testing.T) {
	alice, err := GenerateKeyPair("alice-prio")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := GenerateKeyPair("bob-prio")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := GenerateKeyPair("carol-prio")
	if err != nil {
		t.Fatal(err)
	}
	chainID := "0ai-v24-order-test"

	// Alice nonce 0 has low priority (100), Alice nonce 1 has highest priority (900).
	// Bob nonce 0 has medium priority (400).
	// Carol nonce 0 has priority 400 and higher base fee (2000 vs Bob's 1000).
	alice0, err := NewSignedTxWithPriorityFee(chainID, TxTypeTransfer, 0, 1000, 100, TransferPayload{To: bob.Address, Amount: 10}, alice)
	if err != nil {
		t.Fatal(err)
	}
	alice1, err := NewSignedTxWithPriorityFee(chainID, TxTypeTransfer, 1, 1000, 900, TransferPayload{To: bob.Address, Amount: 20}, alice)
	if err != nil {
		t.Fatal(err)
	}
	bob0, err := NewSignedTxWithPriorityFee(chainID, TxTypeTransfer, 0, 1000, 400, TransferPayload{To: alice.Address, Amount: 15}, bob)
	if err != nil {
		t.Fatal(err)
	}
	carol0, err := NewSignedTxWithPriorityFee(chainID, TxTypeTransfer, 0, 2000, 400, TransferPayload{To: alice.Address, Amount: 25}, carol)
	if err != nil {
		t.Fatal(err)
	}

	// Pass in scrambled order.
	ordered := OrderMempoolForBlock([]Transaction{alice1, alice0, bob0, carol0})
	if len(ordered) != 4 {
		t.Fatalf("expected 4 ordered txs, got %d", len(ordered))
	}
	// Expected order:
	// 1. carol0 (prio=400, fee=2000)
	// 2. bob0   (prio=400, fee=1000)
	// 3. alice0 (prio=100 — must precede alice1 despite alice1 having prio=900)
	// 4. alice1 (prio=900 — now unlocked after alice0)
	want := []string{carol0.Hash, bob0.Hash, alice0.Hash, alice1.Hash}
	for i, w := range want {
		if ordered[i].Hash != w {
			t.Fatalf("ordered[%d] = %s (from=%s nonce=%d prio=%d), want %s",
				i, ordered[i].Hash, ordered[i].From, ordered[i].Nonce, ordered[i].PriorityFee, w)
		}
	}
}

func TestPriorityFeeBurnTipSplitAndInvariants(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val-fee")
	if err != nil {
		t.Fatal(err)
	}
	sender, err := GenerateKeyPair("sender-fee")
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := GenerateKeyPair("recipient-fee")
	if err != nil {
		t.Fatal(err)
	}

	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v24-fee-test", DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	genesis.Accounts = append(genesis.Accounts, GenesisAccount{
		Address: sender.Address,
		Balance: 500_000,
	})
	if _, _, _, err := InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}

	initialState := node.StateSnapshot()
	initialSupply := totalAccountSupply(initialState)
	initialValBal := initialState.Accounts[val.Address].Balance

	// Submit tx with Fee=1000 and PriorityFee=5000 (20% burned = 1000, 80% proposer tip = 4000).
	tx, err := NewSignedTxWithPriorityFee(genesis.ChainID, TxTypeTransfer, 0, 1000, 5000, TransferPayload{
		To:     recipient.Address,
		Amount: 10_000,
		Memo:   "priority-transfer",
	}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.SubmitTx(tx); err != nil {
		t.Fatalf("SubmitTx: %v", err)
	}
	blk, err := node.ProduceBlock(false)
	if err != nil || blk == nil {
		t.Fatalf("ProduceBlock: blk=%v err=%v", blk, err)
	}

	post := node.StateSnapshot()
	if got := post.Accounts[sender.Address].Balance; got != 500_000-10_000-1000-5000 {
		t.Fatalf("sender balance = %d, want %d", got, 500_000-16_000)
	}
	if got := post.Accounts[recipient.Address].Balance; got != 10_000 {
		t.Fatalf("recipient balance = %d, want 10000", got)
	}
	if post.BurnedFees != 1000 {
		t.Fatalf("burned_fees = %d, want 1000", post.BurnedFees)
	}
	if got := post.Accounts[val.Address].Balance; got != initialValBal+4000 {
		t.Fatalf("proposer balance = %d, want %d (+4000 validator tip)", got, initialValBal+4000)
	}
	if gotSupply := totalAccountSupply(post) + post.BurnedFees; gotSupply != initialSupply {
		t.Fatalf("supply conservation violated: accounts(%d) + burned(%d) = %d, want %d",
			totalAccountSupply(post), post.BurnedFees, gotSupply, initialSupply)
	}

	inv := CheckInvariants(post)
	if !inv.Healthy {
		t.Fatalf("expected CheckInvariants healthy=true, got %+v", inv)
	}
}

func TestLegacyZeroPriorityFeeBackwardCompatibility(t *testing.T) {
	val, err := GenerateKeyPair("val-legacy")
	if err != nil {
		t.Fatal(err)
	}
	user, err := GenerateKeyPair("user-legacy")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v24-legacy-test", DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStateFromGenesis(genesis)
	if err != nil {
		t.Fatal(err)
	}
	rootBefore, err := st.StateRoot()
	if err != nil {
		t.Fatal(err)
	}

	rawState, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState), "burned_fees") {
		t.Fatalf("zero burned_fees should be omitted from JSON, got: %s", string(rawState))
	}

	tx, err := NewSignedTx(genesis.ChainID, TxTypeTransfer, 0, 500, TransferPayload{
		To:     user.Address,
		Amount: 2500,
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	rawTx, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawTx), "priority_fee") {
		t.Fatalf("zero priority_fee should be omitted from tx JSON, got: %s", string(rawTx))
	}
	signBytes, err := tx.SignBytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(signBytes), "priority_fee") {
		t.Fatalf("zero priority_fee should be omitted from tx SignBytes, got: %s", string(signBytes))
	}
	if err := st.ApplyTransaction(tx, 1, genesis.GenesisTime); err != nil {
		t.Fatalf("ApplyTransaction legacy tx: %v", err)
	}
	if st.BurnedFees != 0 {
		t.Fatalf("legacy tx should leave BurnedFees=0, got %d", st.BurnedFees)
	}
	rootAfter, err := st.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if rootAfter == rootBefore {
		t.Fatal("expected state root to change after transfer")
	}
	if inv := CheckInvariants(st); !inv.Healthy {
		t.Fatalf("expected healthy invariants, got %+v", inv)
	}
}

func TestTxReceiptPersistenceMerkleProofAndFallback(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val-rcpt")
	if err != nil {
		t.Fatal(err)
	}
	user, err := GenerateKeyPair("user-rcpt")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v24-receipt-test", DefaultInitialBalance)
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

	tx1, err := NewSignedTxWithPriorityFee(genesis.ChainID, TxTypeTransfer, 0, 1000, 2500, TransferPayload{
		To:     user.Address,
		Amount: 5000,
		Memo:   "receipt-test-1",
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	tx2, err := NewSignedTxWithPriorityFee(genesis.ChainID, TxTypeTransfer, 1, 1000, 500, TransferPayload{
		To:     user.Address,
		Amount: 7000,
		Memo:   "receipt-test-2",
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.SubmitTx(tx1); err != nil {
		t.Fatal(err)
	}
	if _, err := node.SubmitTx(tx2); err != nil {
		t.Fatal(err)
	}
	blk, err := node.ProduceBlock(false)
	if err != nil || blk == nil {
		t.Fatalf("ProduceBlock: blk=%v err=%v", blk, err)
	}

	// Verify receipt file persisted on disk.
	rcptPath, err := node.store.ReceiptPath(tx1.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rcptPath); err != nil {
		t.Fatalf("expected persisted receipt at %s: %v", rcptPath, err)
	}

	// Re-open node (simulating restart) and query GET /txs/<hash>/receipt.
	restarted, err := OpenNode(home)
	if err != nil {
		t.Fatalf("OpenNode after restart: %v", err)
	}
	handler := restarted.HTTPHandler()

	fetchReceipt := func(hash string, wantCode int) TxReceipt {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/txs/"+hash+"/receipt", nil))
		if rec.Code != wantCode {
			t.Fatalf("GET /txs/%s/receipt status = %d, want %d (body=%s)", hash, rec.Code, wantCode, rec.Body.String())
		}
		var rc TxReceipt
		if wantCode == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &rc); err != nil {
				t.Fatalf("decode receipt: %v", err)
			}
		}
		return rc
	}

	rc := fetchReceipt(tx1.Hash, http.StatusOK)
	if rc.Status != "ok" || rc.BlockHeight != 1 || rc.BlockHash != blk.Hash || rc.TxIndex != 0 {
		t.Fatalf("unexpected receipt metadata: %+v", rc)
	}
	if rc.Fee != 1000 || rc.PriorityFee != 2500 || rc.BurnedFee != 500 || rc.ValidatorTip != 2000 {
		t.Fatalf("unexpected receipt fee breakdown: %+v", rc)
	}
	if len(rc.Events) < 3 {
		t.Fatalf("expected >= 3 events (tx_executed, fee_paid, transfer), got %d: %+v", len(rc.Events), rc.Events)
	}
	if err := VerifyMerkleProof(rc.MerkleProof); err != nil {
		t.Fatalf("receipt MerkleProof failed VerifyMerkleProof: %v", err)
	}

	// Delete receipt file to simulate a historical pre-v2.4.0 block and confirm fallback lookup works + backfills.
	if err := os.Remove(rcptPath); err != nil {
		t.Fatal(err)
	}
	fallback := fetchReceipt(tx1.Hash, http.StatusOK)
	if fallback.TxHash != tx1.Hash || fallback.MerkleProof.TxMerkleRoot != rc.MerkleProof.TxMerkleRoot {
		t.Fatalf("fallback receipt mismatch: %+v", fallback)
	}
	if _, err := os.Stat(rcptPath); err != nil {
		t.Fatalf("expected fallback lookup to backfill receipt file: %v", err)
	}

	// Unknown tx hash -> 404.
	fetchReceipt(strings.Repeat("a", 64), http.StatusNotFound)
}

func TestFeeMarketAndExplorerV24HTTP(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val-exp24")
	if err != nil {
		t.Fatal(err)
	}
	user, err := GenerateKeyPair("user-exp24")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v24-http-test", DefaultInitialBalance)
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
	handler := node.HTTPHandler()

	// Idle fee market
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fees", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /fees status = %d", rec.Code)
	}
	var idle FeeMarketStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &idle); err != nil {
		t.Fatal(err)
	}
	if idle.MinBaseFee != DefaultMinBaseFee || idle.CurrentBaseFee != DefaultMinBaseFee || idle.BurnBps != DefaultFeeBurnBps || idle.ProposerTipBps != DefaultProposerTipBps {
		t.Fatalf("unexpected idle /fees response: %+v", idle)
	}

	// Submit a pending priority tx and verify /fees updates suggested_priority_fee and mempool_size
	tx, err := NewSignedTxWithPriorityFee(genesis.ChainID, TxTypeTransfer, 0, 1000, 2000, TransferPayload{
		To:     user.Address,
		Amount: 100,
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/fees", nil))
	var busy FeeMarketStatus
	if err := json.Unmarshal(rec2.Body.Bytes(), &busy); err != nil {
		t.Fatal(err)
	}
	if busy.MempoolSize != 1 || busy.SuggestedPriorityFee <= 2000 {
		t.Fatalf("expected mempool_size=1 and suggested_priority_fee > 2000, got %+v", busy)
	}

	// Verify /explorer HTML contains v2.4.0 Fee Market and Tx Receipt Lookup hooks and zero innerHTML.
	expRec := httptest.NewRecorder()
	handler.ServeHTTP(expRec, httptest.NewRequest(http.MethodGet, "/explorer", nil))
	if expRec.Code != http.StatusOK {
		t.Fatalf("GET /explorer status = %d", expRec.Code)
	}
	body := expRec.Body.String()
	for _, needle := range []string{
		"fee-market-card",
		"fee-market-badge",
		"tx-receipt-card",
		"receipt-hash-input",
		"btn-receipt-lookup",
		`fetchJSON("/fees")`,
		`"/txs/" + encodeURIComponent(hash) + "/receipt"`,
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("GET /explorer missing expected v2.4.0 hook %q", needle)
		}
	}
	if strings.Contains(body, "innerHTML") {
		t.Fatal("GET /explorer must not use innerHTML")
	}
}
