package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func checkpointCLINode(t *testing.T) *httptest.Server {
	t.Helper()
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := chain.BuildGenesisFromProject("", val, "validator-1", "0ai-checkpoint-cli", 10_000_000_000)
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
	for i := 0; i < 2; i++ {
		tx, err := chain.NewSignedTx("0ai-checkpoint-cli", chain.TxTypeTransfer, uint64(i), 1, chain.TransferPayload{To: chain.TreasuryAddress, Amount: 3}, val)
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
	srv := httptest.NewServer(node.HTTPHandler())
	t.Cleanup(srv.Close)
	return srv
}

func TestCheckpointCLI(t *testing.T) {
	srv := checkpointCLINode(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "checkpoint.json")

	stdout, err := captureSecurityStdout(t, func() error {
		return run([]string{"checkpoint", "latest", "--rpc", srv.URL, "--verify", "--out", out})
	})
	if err != nil {
		t.Fatalf("checkpoint latest: %v (%s)", err, stdout)
	}
	var res struct {
		Checkpoint chain.AssuranceCheckpoint `json:"checkpoint"`
		Validators []chain.Validator         `json:"validators"`
		Verified   bool                      `json:"verified"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("decode: %v (%s)", err, stdout)
	}
	if !res.Verified || res.Checkpoint.Height != 2 {
		t.Fatalf("unexpected result %+v", res)
	}

	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"checkpoint", "latest", "--rpc", srv.URL, "--height", "1"})
	})
	if err != nil {
		t.Fatalf("checkpoint latest --height 1: %v", err)
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || res.Checkpoint.Height != 1 {
		t.Fatalf("height 1: %v %+v", err, res.Checkpoint)
	}

	valsPath := filepath.Join(dir, "validators.json")
	raw, _ := json.Marshal(map[string]any{"validators": res.Validators})
	if err := os.WriteFile(valsPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"checkpoint", "verify", "--file", out, "--validators", valsPath})
	})
	if err != nil {
		t.Fatalf("checkpoint verify: %v (%s)", err, stdout)
	}

	// Tamper with the saved checkpoint.
	saved, _ := os.ReadFile(out)
	var cp chain.AssuranceCheckpoint
	_ = json.Unmarshal(saved, &cp)
	cp.StateRoot = chain.ZeroHash
	tampered, _ := json.Marshal(cp)
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, tampered, 0o644)
	if _, err := captureSecurityStdout(t, func() error {
		return run([]string{"checkpoint", "verify", "--file", badPath, "--validators", valsPath})
	}); err == nil {
		t.Fatal("tampered checkpoint must fail verification")
	}

	if err := run([]string{"checkpoint"}); err == nil {
		t.Fatal("missing subcommand must error")
	}
	if err := run([]string{"checkpoint", "verify"}); err == nil {
		t.Fatal("verify without files must error")
	}
	if err := run([]string{"checkpoint", "bogus"}); err == nil {
		t.Fatal("unknown subcommand must error")
	}
}
