package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestFeesAndTxReceiptCLI(t *testing.T) {
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("cli-v24-val")
	if err != nil {
		t.Fatal(err)
	}
	user, err := chain.GenerateKeyPair("cli-v24-user")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := chain.BuildGenesisFromProject("", val, "val-1", "0ai-v24-cli-test", chain.DefaultInitialBalance)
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
	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()

	keyPath := filepath.Join(home, "node_key.json")

	// Submit a transfer with --priority-fee 2500 and --commit
	submitOut, err := captureStdout(t, func() error {
		return run([]string{
			"tx", "transfer",
			"--key", keyPath,
			"--rpc", srv.URL,
			"--to", user.Address,
			"--amount", "5000",
			"--fee", "1000",
			"--priority-fee", "2500",
			"--commit",
		})
	})
	if err != nil {
		t.Fatalf("0aid tx transfer --priority-fee failed: %v", err)
	}
	var submitResp struct {
		Hash   string `json:"hash"`
		TxHash string `json:"tx_hash"`
	}
	if err := json.Unmarshal([]byte(submitOut), &submitResp); err != nil {
		t.Fatalf("decode submit output: %v (raw=%s)", err, submitOut)
	}
	txHash := submitResp.Hash
	if txHash == "" {
		txHash = submitResp.TxHash
	}
	if txHash == "" {
		t.Fatalf("unexpected tx submit response (missing hash): %s", submitOut)
	}

	// Query 0aid fees --rpc <url> --json
	feesOut, err := captureStdout(t, func() error {
		return run([]string{"fees", "--rpc", srv.URL, "--json"})
	})
	if err != nil {
		t.Fatalf("0aid fees --json failed: %v", err)
	}
	var feeStatus chain.FeeMarketStatus
	if err := json.Unmarshal([]byte(feesOut), &feeStatus); err != nil {
		t.Fatalf("decode 0aid fees output: %v", err)
	}
	if feeStatus.BurnedFees != 500 || feeStatus.MinBaseFee != chain.DefaultMinBaseFee {
		t.Fatalf("unexpected fee status: %+v", feeStatus)
	}

	// Query 0aid fees --rpc <url> --json=false
	feesText, err := captureStdout(t, func() error {
		return run([]string{"fees", "--rpc", srv.URL, "--json=false"})
	})
	if err != nil {
		t.Fatalf("0aid fees --json=false failed: %v", err)
	}
	if !strings.Contains(feesText, "burned_fees:") {
		t.Fatalf("expected human-readable fees output, got: %s", feesText)
	}

	// Query 0aid tx receipt <hash> --rpc <url> --json
	rcptOut, err := captureStdout(t, func() error {
		return run([]string{"tx", "receipt", txHash, "--rpc", srv.URL, "--json"})
	})
	if err != nil {
		t.Fatalf("0aid tx receipt --json failed: %v", err)
	}
	var rcpt chain.TxReceipt
	if err := json.Unmarshal([]byte(rcptOut), &rcpt); err != nil {
		t.Fatalf("decode 0aid tx receipt output: %v", err)
	}
	if rcpt.TxHash != txHash || rcpt.Status != "ok" || rcpt.PriorityFee != 2500 || rcpt.BurnedFee != 500 || rcpt.ValidatorTip != 2000 {
		t.Fatalf("unexpected tx receipt: %+v", rcpt)
	}
	if err := chain.VerifyMerkleProof(rcpt.MerkleProof); err != nil {
		t.Fatalf("CLI receipt merkle proof invalid: %v", err)
	}
}
