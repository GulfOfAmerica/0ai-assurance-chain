package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func checkpointTestNode(t *testing.T, blocks int) *Node {
	t.Helper()
	home := t.TempDir()
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", "0ai-checkpoint-test", 10_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, gen, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	nonce := uint64(0)
	for b := 0; b < blocks; b++ {
		tx, err := NewSignedTx("0ai-checkpoint-test", TxTypeTransfer, nonce, 1, TransferPayload{To: TreasuryAddress, Amount: 7}, val)
		if err != nil {
			t.Fatal(err)
		}
		nonce++
		if _, err := node.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
		if _, err := node.ProduceBlock(false); err != nil {
			t.Fatal(err)
		}
	}
	return node
}

func TestBuildAndVerifyCheckpoint(t *testing.T) {
	node := checkpointTestNode(t, 3)
	cp, vals, found, err := BuildCheckpoint(node, 0)
	if err != nil || !found {
		t.Fatalf("build latest: found=%v err=%v", found, err)
	}
	if cp.Height != 3 || cp.ChainID != "0ai-checkpoint-test" || cp.Commit == nil {
		t.Fatalf("unexpected latest checkpoint %+v", cp)
	}
	block, _ := node.GetBlock(3)
	if cp.BlockHash != block.Hash || cp.StateRoot != block.Header.StateRoot || cp.TxRoot != block.Header.TxRoot {
		t.Fatalf("checkpoint does not match block header: %+v", cp)
	}
	if cp.ValidatorSetHash != ValidatorSetHash(vals) {
		t.Fatal("validator_set_hash mismatch")
	}
	if err := VerifyCheckpoint(cp, vals); err != nil {
		t.Fatalf("verify latest: %v", err)
	}

	cp1, vals1, found, err := BuildCheckpoint(node, 1)
	if err != nil || !found || cp1.Height != 1 {
		t.Fatalf("build height 1: %+v %v %v", cp1, found, err)
	}
	if err := VerifyCheckpoint(cp1, vals1); err != nil {
		t.Fatalf("verify height 1: %v", err)
	}

	g, gvals, found, err := buildCheckpointExact(node, 0)
	if err != nil || !found || g.Height != 0 || g.Commit != nil {
		t.Fatalf("genesis checkpoint: %+v %v %v", g, found, err)
	}
	if err := VerifyCheckpoint(g, gvals); err != nil {
		t.Fatalf("verify genesis: %v", err)
	}

	if _, _, found, err := BuildCheckpoint(node, 99); err != nil || found {
		t.Fatalf("missing height should not be found: %v %v", found, err)
	}
}

func TestVerifyCheckpointRejectsTampering(t *testing.T) {
	node := checkpointTestNode(t, 2)
	cp, vals, _, err := BuildCheckpoint(node, 0)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() AssuranceCheckpoint {
		raw, _ := json.Marshal(cp)
		var c AssuranceCheckpoint
		_ = json.Unmarshal(raw, &c)
		return c
	}
	mutations := map[string]func(c *AssuranceCheckpoint){
		"state root": func(c *AssuranceCheckpoint) { c.StateRoot = ZeroHash },
		"hash":       func(c *AssuranceCheckpoint) { c.CheckpointHash = ZeroHash },
		"signature": func(c *AssuranceCheckpoint) {
			suffix := "00"
			if strings.HasSuffix(cp.NodeSignature, "00") {
				suffix = "ff"
			}
			c.NodeSignature = cp.NodeSignature[:len(cp.NodeSignature)-2] + suffix
		},
		"signer":      func(c *AssuranceCheckpoint) { c.NodeSigner = TreasuryAddress },
		"block hash":  func(c *AssuranceCheckpoint) { c.BlockHash = ZeroHash },
		"commit vote": func(c *AssuranceCheckpoint) { c.Commit.Votes[0].Signature = "00" },
	}
	for name, mutate := range mutations {
		c := clone()
		mutate(&c)
		if err := VerifyCheckpoint(c, vals); err == nil {
			t.Fatalf("%s tampering was accepted", name)
		}
	}
	wrong := append([]Validator(nil), vals...)
	wrong[0].VotingPower += 1
	if err := VerifyCheckpoint(cp, wrong); err == nil {
		t.Fatal("validator set change was accepted")
	}
}

func TestCheckpointRPC(t *testing.T) {
	node := checkpointTestNode(t, 2)
	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()
	fetch := func(path string) (int, CheckpointResponse) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var cp CheckpointResponse
		_ = json.NewDecoder(resp.Body).Decode(&cp)
		return resp.StatusCode, cp
	}
	code, latest := fetch("/checkpoint/latest")
	if code != http.StatusOK || latest.Height != 2 || len(latest.Validators) == 0 {
		t.Fatalf("latest: %d %+v", code, latest)
	}
	if err := VerifyCheckpoint(latest.AssuranceCheckpoint, latest.Validators); err != nil {
		t.Fatal(err)
	}
	code, zero := fetch("/checkpoint/latest?height=0")
	if code != http.StatusOK || zero.Height != 0 {
		t.Fatalf("height 0: %d %+v", code, zero)
	}
	if err := VerifyCheckpoint(zero.AssuranceCheckpoint, zero.Validators); err != nil {
		t.Fatal(err)
	}
	if code, _ := fetch("/checkpoint/latest?height=50"); code != http.StatusNotFound {
		t.Fatalf("missing height: HTTP %d", code)
	}
	if code, _ := fetch("/checkpoint/latest?height=abc"); code != http.StatusBadRequest {
		t.Fatalf("bad height: HTTP %d", code)
	}
}
