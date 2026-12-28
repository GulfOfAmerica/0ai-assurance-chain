package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func proofCLINode(t *testing.T) (*httptest.Server, []string) {
	t.Helper()
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := chain.BuildGenesisFromProject("", val, "validator-1", "0ai-proof-cli", 10_000_000_000)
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
	hashes := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		tx, err := chain.NewSignedTx("0ai-proof-cli", chain.TxTypeTransfer, uint64(i), 1, chain.TransferPayload{To: val.Address, Amount: uint64(5 + i)}, val)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := node.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, tx.Hash)
	}
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(node.HTTPHandler())
	t.Cleanup(srv.Close)
	return srv, hashes
}

func TestProofTxCLI(t *testing.T) {
	srv, hashes := proofCLINode(t)

	out, err := captureSecurityStdout(t, func() error {
		return run([]string{"proof", "tx", "--rpc", srv.URL, "--hash", hashes[1]})
	})
	if err != nil {
		t.Fatalf("proof tx: %v", err)
	}
	var plain map[string]any
	if err := json.Unmarshal([]byte(out), &plain); err != nil {
		t.Fatalf("decode: %v (%s)", err, out)
	}
	if _, ok := plain["light_client_verified"]; ok {
		t.Fatal("light_client_verified should only appear with --verify")
	}
	proof := plain["proof"].(map[string]any)
	if proof["tx_hash"] != hashes[1] || proof["tx_index"].(float64) != 1 || proof["tx_count"].(float64) != 3 {
		t.Fatalf("unexpected proof %v", proof)
	}

	out, err = captureSecurityStdout(t, func() error {
		return run([]string{"proof", "tx", "--rpc", srv.URL + "/", "--hash", hashes[2], "--verify"})
	})
	if err != nil {
		t.Fatalf("proof tx --verify: %v", err)
	}
	var verified map[string]any
	if err := json.Unmarshal([]byte(out), &verified); err != nil {
		t.Fatal(err)
	}
	if verified["light_client_verified"] != true || verified["commit_verified"] != true {
		t.Fatalf("expected light_client_verified true: %s", out)
	}
}

func TestProofTxCLIErrors(t *testing.T) {
	srv, hashes := proofCLINode(t)
	for name, args := range map[string][]string{
		"no subcommand":  {"proof"},
		"bad subcommand": {"proof", "block"},
		"missing hash":   {"proof", "tx", "--rpc", srv.URL},
		"unknown hash":   {"proof", "tx", "--rpc", srv.URL, "--hash", strings.Repeat("a", 64), "--verify"},
		"unreachable":    {"proof", "tx", "--rpc", "http://127.0.0.1:1", "--hash", hashes[0]},
	} {
		if _, err := captureSecurityStdout(t, func() error { return run(args) }); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestProofTxCLIRejectsTamperedBundle(t *testing.T) {
	srv, hashes := proofCLINode(t)
	resp, err := http.Get(srv.URL + "/proof/tx?hash=" + hashes[0])
	if err != nil {
		t.Fatal(err)
	}
	var bundle chain.TxProofBundle
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	vresp, err := http.Get(srv.URL + "/validators")
	if err != nil {
		t.Fatal(err)
	}
	var vals struct {
		Validators []chain.Validator `json:"validators"`
	}
	if err := json.NewDecoder(vresp.Body).Decode(&vals); err != nil {
		t.Fatal(err)
	}
	_ = vresp.Body.Close()

	raw, _ := hex.DecodeString(bundle.Proof.Steps[0].Hash)
	raw[0] ^= 0xff
	bundle.Proof.Steps[0].Hash = hex.EncodeToString(raw)
	tampered, _ := json.Marshal(bundle)
	validators, _ := json.Marshal(vals)

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/validators" {
			_, _ = w.Write(validators)
			return
		}
		_, _ = w.Write(tampered)
	}))
	defer bad.Close()

	out, err := captureSecurityStdout(t, func() error {
		return run([]string{"proof", "tx", "--rpc", bad.URL, "--hash", hashes[0], "--verify"})
	})
	if err == nil || !strings.Contains(err.Error(), "light-client verification failed") {
		t.Fatalf("expected verification failure, got %v", err)
	}
	if !strings.Contains(out, `"light_client_verified": false`) {
		t.Fatalf("expected light_client_verified false in output: %s", out)
	}

	mismatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, strings.Replace(string(tampered), bundle.Proof.TxHash, strings.Repeat("b", 64), 1))
	}))
	defer mismatch.Close()
	if _, err := captureSecurityStdout(t, func() error {
		return run([]string{"proof", "tx", "--rpc", mismatch.URL, "--hash", hashes[0]})
	}); err == nil {
		t.Fatal("expected error when RPC returns a proof for a different tx")
	}
}
