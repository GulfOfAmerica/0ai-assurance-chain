package chain

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func proofTestBlock(t *testing.T, n int, proposer KeyPair) Block {
	t.Helper()
	txs := make([]Transaction, n)
	for i := 0; i < n; i++ {
		txs[i] = Transaction{Hash: SHA256Hex([]byte(fmt.Sprintf("proof-tx-%d-%d", n, i)))}
	}
	b := Block{
		Header:       BlockHeader{Height: 7, ChainID: "0ai-proof-test", Timestamp: "2026-12-27T00:00:00Z", PrevHash: ZeroHash, StateRoot: ZeroHash},
		Transactions: txs,
	}
	if err := b.Sign(proposer); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMerkleProofAllIndexes(t *testing.T) {
	kp, err := GenerateKeyPair("p")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 2, 3, 4, 5, 7} {
		block := proofTestBlock(t, n, kp)
		for i := 0; i < n; i++ {
			proof, err := BuildTxMerkleProof(block, block.Transactions[i].Hash)
			if err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			if proof.Steps == nil {
				t.Fatalf("n=%d i=%d: steps must be non-nil", n, i)
			}
			if proof.TxIndex != i || proof.TxCount != n || proof.BlockHeight != 7 || proof.BlockHash != block.Hash || proof.TxMerkleRoot != block.Header.TxRoot {
				t.Fatalf("n=%d i=%d: unexpected proof fields %+v", n, i, proof)
			}
			if n == 1 && len(proof.Steps) != 0 {
				t.Fatalf("single-tx proof should have no steps")
			}
			if err := VerifyMerkleProof(proof); err != nil {
				t.Fatalf("n=%d i=%d: verify: %v", n, i, err)
			}
			raw, _ := json.Marshal(proof)
			if n == 1 && !strings.Contains(string(raw), `"steps":[]`) {
				t.Fatalf("single-tx proof JSON must encode steps as []: %s", raw)
			}
		}
		if _, err := BuildTxMerkleProof(block, SHA256Hex([]byte("absent"))); err == nil {
			t.Fatalf("n=%d: expected error for absent tx", n)
		}
	}
	if _, err := BuildTxMerkleProof(proofTestBlock(t, 2, kp), " "); err == nil {
		t.Fatal("expected error for empty hash")
	}
}

func TestMerkleProofNonHexLeafMatchesRoot(t *testing.T) {
	kp, _ := GenerateKeyPair("p")
	b := proofTestBlock(t, 3, kp)
	b.Transactions[1].Hash = "not-hex-leaf"
	b.Header.TxRoot = b.ComputeTxRoot()
	for i := range b.Transactions {
		p, err := BuildTxMerkleProof(b, b.Transactions[i].Hash)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyMerkleProof(p); err != nil {
			t.Fatalf("i=%d: %v", i, err)
		}
	}
}

func TestMerkleProofTamperingRejected(t *testing.T) {
	kp, _ := GenerateKeyPair("p")
	block := proofTestBlock(t, 5, kp)
	base, err := BuildTxMerkleProof(block, block.Transactions[3].Hash)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() TxMerkleProof {
		c := base
		c.Steps = append([]MerkleProofStep(nil), base.Steps...)
		return c
	}
	flip := func(h string) string {
		raw, _ := hex.DecodeString(h)
		raw[0] ^= 0xff
		return hex.EncodeToString(raw)
	}

	cases := map[string]func(p *TxMerkleProof){
		"tx hash":       func(p *TxMerkleProof) { p.TxHash = block.Transactions[2].Hash },
		"step hash":     func(p *TxMerkleProof) { p.Steps[0].Hash = flip(p.Steps[0].Hash) },
		"step side":     func(p *TxMerkleProof) { p.Steps[0].Side = MerkleSideRight; p.Steps[0].Hash = flip(p.Steps[0].Hash) },
		"bad side":      func(p *TxMerkleProof) { p.Steps[1].Side = "up" },
		"bad step hex":  func(p *TxMerkleProof) { p.Steps[0].Hash = "zz" },
		"root":          func(p *TxMerkleProof) { p.TxMerkleRoot = flip(p.TxMerkleRoot) },
		"bad root":      func(p *TxMerkleProof) { p.TxMerkleRoot = "abc" },
		"missing step":  func(p *TxMerkleProof) { p.Steps = p.Steps[:len(p.Steps)-1] },
		"extra step":    func(p *TxMerkleProof) { p.Steps = append(p.Steps, p.Steps[0]) },
		"index":         func(p *TxMerkleProof) { p.TxIndex = 2 },
		"index range":   func(p *TxMerkleProof) { p.TxIndex = 5 },
		"negative":      func(p *TxMerkleProof) { p.TxIndex = -1 },
		"zero count":    func(p *TxMerkleProof) { p.TxCount = 0 },
		"swapped steps": func(p *TxMerkleProof) { p.Steps[0], p.Steps[1] = p.Steps[1], p.Steps[0] },
	}
	for name, mutate := range cases {
		p := clone()
		mutate(&p)
		if err := VerifyMerkleProof(p); err == nil {
			t.Errorf("%s: tampered proof verified", name)
		}
	}

	// Odd-leaf duplication: the last leaf of a 5-tx tree is paired with itself at level 0.
	last, err := BuildTxMerkleProof(block, block.Transactions[4].Hash)
	if err != nil {
		t.Fatal(err)
	}
	if last.Steps[0].Side != MerkleSideRight || last.Steps[0].Hash != hex.EncodeToString(func() []byte { l := merkleLeaf(last.TxHash); return l[:] }()) {
		t.Fatalf("expected duplicated odd leaf sibling, got %+v", last.Steps[0])
	}
	last.Steps[0].Hash = flip(last.Steps[0].Hash)
	if err := VerifyMerkleProof(last); err == nil {
		t.Fatal("tampered duplicated odd leaf verified")
	}
}

type proofFixture struct {
	node *Node
	vals []KeyPair
	srv  *httptest.Server
}

func newProofFixture(t *testing.T, chainID string, validators int) *proofFixture {
	t.Helper()
	home := t.TempDir()
	vals := make([]KeyPair, validators)
	genVals := make([]Validator, validators)
	accounts := make([]GenesisAccount, validators)
	for i := 0; i < validators; i++ {
		kp, err := GenerateKeyPair(fmt.Sprintf("val-%d", i+1))
		if err != nil {
			t.Fatal(err)
		}
		vals[i] = kp
		genVals[i] = Validator{ID: fmt.Sprintf("validator-%d", i+1), Moniker: kp.Name, Address: kp.Address, PubKey: kp.PubKeyHex(), VotingPower: 100, SelfBond: 1_000_000_000, Active: true}
		accounts[i] = GenesisAccount{Address: kp.Address, Balance: 20_000_000_000}
	}
	gen := GenesisConfig{ChainID: chainID, GenesisTime: "2026-01-01T00:00:00Z", BaseDenom: DefaultBaseDenom, DisplayDenom: DefaultDisplayDenom,
		ProposalBond: DefaultProposalBond, MinSelfBond: DefaultMinSelfBond, MinAuditorBond: DefaultMinAuditorBond, Accounts: accounts, Validators: genVals}
	if _, _, _, err := InitStore(home, gen, vals[0]); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(node.HTTPHandler())
	t.Cleanup(srv.Close)
	return &proofFixture{node: node, vals: vals, srv: srv}
}

// commitTxs submits count transfers from vals[0] and commits them in one block.
func (f *proofFixture) commitTxs(t *testing.T, chainID string, nonceStart uint64, count int) *Block {
	t.Helper()
	for i := 0; i < count; i++ {
		tx := mustTx(t, chainID, TxTypeTransfer, nonceStart+uint64(i), 1, TransferPayload{To: f.vals[1%len(f.vals)].Address, Amount: uint64(10 + i)}, f.vals[0])
		if len(f.vals) == 1 {
			tx = mustTx(t, chainID, TxTypeTransfer, nonceStart+uint64(i), 1, TransferPayload{To: f.vals[0].Address, Amount: uint64(10 + i)}, f.vals[0])
		}
		if _, err := f.node.SubmitTx(tx); err != nil {
			t.Fatalf("submit: %v", err)
		}
	}
	b, err := f.node.ProduceBlock(false)
	if err != nil {
		t.Fatal(err)
	}
	if b == nil || len(b.Transactions) != count {
		t.Fatalf("expected block with %d txs, got %+v", count, b)
	}
	return b
}

func (f *proofFixture) validators(t *testing.T) []Validator {
	t.Helper()
	resp, err := http.Get(f.srv.URL + "/validators")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Validators []Validator `json:"validators"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Validators
}

func TestLightClientProofWithCommit(t *testing.T) {
	f := newProofFixture(t, "0ai-proof-lc", 1)
	block := f.commitTxs(t, "0ai-proof-lc", 0, 3)
	if block.Commit == nil {
		t.Fatal("expected commit certificate")
	}
	vals := f.validators(t)
	for _, tx := range block.Transactions {
		bundle, found, err := f.node.TxProofBundle(tx.Hash)
		if err != nil || !found {
			t.Fatalf("bundle: found=%v err=%v", found, err)
		}
		if !bundle.Verified || bundle.Commit == nil || bundle.QuorumVotingPower == 0 {
			t.Fatalf("unexpected bundle %+v", bundle)
		}
		if err := VerifyLightClientProof(bundle, vals); err != nil {
			t.Fatalf("light client verify: %v", err)
		}
	}

	good, _, _ := f.node.TxProofBundle(block.Transactions[1].Hash)

	tamperedHeader := good
	tamperedHeader.Header.Timestamp = "2027-01-01T00:00:00Z"
	if err := VerifyLightClientProof(tamperedHeader, vals); err == nil {
		t.Error("tampered header verified")
	}

	tamperedRoot := good
	tamperedRoot.Header.TxRoot = ZeroHash
	if err := VerifyLightClientProof(tamperedRoot, vals); err == nil {
		t.Error("tampered header tx_root verified")
	}

	wrongHeight := good
	wrongHeight.Proof.BlockHeight++
	if err := VerifyLightClientProof(wrongHeight, vals); err == nil {
		t.Error("mismatched proof height verified")
	}

	forged := good
	cc := *good.Commit
	cc.Votes = append([]PrecommitVote(nil), good.Commit.Votes...)
	sig, _ := hex.DecodeString(cc.Votes[0].Signature)
	sig[0] ^= 0xff
	cc.Votes[0].Signature = hex.EncodeToString(sig)
	forged.Commit = &cc
	if err := VerifyLightClientProof(forged, vals); err == nil {
		t.Error("forged commit signature verified")
	}

	empty := good
	ec := *good.Commit
	ec.Votes = nil
	empty.Commit = &ec
	if err := VerifyLightClientProof(empty, vals); err == nil {
		t.Error("commit without votes verified")
	}

	if err := VerifyLightClientProof(good, nil); err == nil {
		t.Error("commit verified against empty validator set")
	}

	outsider, _ := GenerateKeyPair("outsider")
	wrongVals := []Validator{{ID: "x", Address: outsider.Address, PubKey: outsider.PubKeyHex(), VotingPower: 100, Active: true}}
	if err := VerifyLightClientProof(good, wrongVals); err == nil {
		t.Error("commit verified against unrelated validator set")
	}

	noCommit := good
	noCommit.Commit = nil
	if err := VerifyLightClientProof(noCommit, nil); err != nil {
		t.Errorf("bundle without commit should verify merkle+header only: %v", err)
	}
}

func TestLightClientInsufficientQuorum(t *testing.T) {
	f := newProofFixture(t, "0ai-proof-quorum", 3)
	// Build a block manually with a commit carrying only one of three equal validators.
	kp := f.vals[0]
	block := proofTestBlock(t, 2, kp)
	block.Header.ChainID = "0ai-proof-quorum"
	if err := block.Sign(kp); err != nil {
		t.Fatal(err)
	}
	vote, err := SignPrecommit(block.Header.ChainID, block.Header.Height, 0, block.Hash, kp)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BuildTxMerkleProof(block, block.Transactions[0].Hash)
	if err != nil {
		t.Fatal(err)
	}
	bundle := TxProofBundle{Proof: proof, Header: block.Header, Commit: &CommitCertificate{Height: block.Header.Height, BlockHash: block.Hash, Votes: []PrecommitVote{vote}}}
	if err := VerifyLightClientProof(bundle, f.validators(t)); err == nil || !strings.Contains(err.Error(), "quorum") {
		t.Fatalf("expected insufficient quorum error, got %v", err)
	}
}

func TestProofTxHTTPEndpoint(t *testing.T) {
	f := newProofFixture(t, "0ai-proof-http", 1)
	b1 := f.commitTxs(t, "0ai-proof-http", 0, 1)
	b2 := f.commitTxs(t, "0ai-proof-http", 1, 7)
	vals := f.validators(t)

	check := func(hash string, wantIdx, wantCount int, wantHeight uint64) {
		resp, err := http.Get(f.srv.URL + "/proof/tx?hash=" + hash)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /proof/tx status %d", resp.StatusCode)
		}
		var bundle TxProofBundle
		if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
			t.Fatal(err)
		}
		if bundle.Proof.TxIndex != wantIdx || bundle.Proof.TxCount != wantCount || bundle.Proof.BlockHeight != wantHeight {
			t.Fatalf("unexpected proof %+v", bundle.Proof)
		}
		if bundle.Proof.Steps == nil {
			t.Fatal("steps must be non-nil")
		}
		if !bundle.Verified {
			t.Fatal("node reported verified=false")
		}
		if err := VerifyLightClientProof(bundle, vals); err != nil {
			t.Fatalf("client verification failed: %v", err)
		}
	}
	check(b1.Transactions[0].Hash, 0, 1, b1.Header.Height)
	for i, tx := range b2.Transactions {
		check(tx.Hash, i, 7, b2.Header.Height)
	}

	for _, tc := range []struct {
		path string
		want int
	}{
		{"/proof/tx", http.StatusBadRequest},
		{"/proof/tx?hash=", http.StatusBadRequest},
		{"/proof/tx?hash=" + SHA256Hex([]byte("missing")), http.StatusNotFound},
	} {
		resp, err := http.Get(f.srv.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("GET %s status %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}
	resp, err := http.Post(f.srv.URL+"/proof/tx?hash=x", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /proof/tx status %d, want 405", resp.StatusCode)
	}

	// Pending mempool transactions are not committed and must 404.
	pending := mustTx(t, "0ai-proof-http", TxTypeTransfer, 8, 1, TransferPayload{To: f.vals[0].Address, Amount: 3}, f.vals[0])
	if _, err := f.node.SubmitTx(pending); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Get(f.srv.URL + "/proof/tx?hash=" + pending.Hash)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("pending tx proof status %d, want 404", resp.StatusCode)
	}
}
