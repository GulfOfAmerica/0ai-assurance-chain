package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestUpgradePlanAndSealedKeyUpgradeProposeCLI(t *testing.T) {
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("cli-v25-val")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := chain.BuildGenesisFromProject("", val, "val-1", "0ai-v25-cli-test", chain.DefaultInitialBalance)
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
	node.SetSoftwareVersion("v2.5.0")

	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()

	// Seal the validator key (zero plaintext key signing)
	sealedPath := filepath.Join(home, "node_key.sealed.json")
	t.Setenv("TEST_V25_PASSPHRASE", "super-secret-v25-passphrase")
	sf, err := chain.SealKeyPair(val, []byte("super-secret-v25-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.SaveSealedKeyFile(sealedPath, sf); err != nil {
		t.Fatal(err)
	}

	// Submit upgrade-propose using --sealed-key + --passphrase-env
	propOut, err := captureStdout(t, func() error {
		return run([]string{
			"tx", "upgrade-propose",
			"--sealed-key", sealedPath,
			"--passphrase-env", "TEST_V25_PASSPHRASE",
			"--rpc", srv.URL,
			"--name", "v2.6.0-hsm-sentry",
			"--target-version", "v2.6.0",
			"--height", "12",
			"--info", "HSM & sentry release",
			"--commit",
		})
	})
	if err != nil {
		t.Fatalf("0aid tx upgrade-propose failed: %v", err)
	}
	if !strings.Contains(propOut, "tx_hash") && !strings.Contains(propOut, "hash") {
		t.Fatalf("unexpected upgrade-propose output: %s", propOut)
	}

	// Vote, tally, and execute proposal #1 using --sealed-key
	for _, cmdArgs := range [][]string{
		{"tx", "gov-vote", "--sealed-key", sealedPath, "--passphrase-env", "TEST_V25_PASSPHRASE", "--rpc", srv.URL, "--proposal-id", "1", "--option", "yes", "--commit"},
		{"tx", "gov-tally", "--sealed-key", sealedPath, "--passphrase-env", "TEST_V25_PASSPHRASE", "--rpc", srv.URL, "--proposal-id", "1", "--commit"},
		{"tx", "gov-execute", "--sealed-key", sealedPath, "--passphrase-env", "TEST_V25_PASSPHRASE", "--rpc", srv.URL, "--proposal-id", "1", "--commit"},
	} {
		if _, err := captureStdout(t, func() error { return run(cmdArgs) }); err != nil {
			t.Fatalf("0aid %v failed: %v", cmdArgs[:2], err)
		}
	}

	// Query 0aid upgrade plan --rpc <url> --json
	planJSON, err := captureStdout(t, func() error {
		return run([]string{"upgrade", "plan", "--rpc", srv.URL, "--json"})
	})
	if err != nil {
		t.Fatalf("0aid upgrade plan --json failed: %v", err)
	}
	var planResp chain.UpgradePlanResponse
	if err := json.Unmarshal([]byte(planJSON), &planResp); err != nil {
		t.Fatalf("decode upgrade plan output: %v (raw=%s)", err, planJSON)
	}
	if planResp.ActivePlan == nil || planResp.ActivePlan.Name != "v2.6.0-hsm-sentry" || planResp.ActivePlan.UpgradeHeight != 12 {
		t.Fatalf("unexpected active upgrade plan: %+v", planResp)
	}

	// Query 0aid upgrade plan --rpc <url> --json=false
	planText, err := captureStdout(t, func() error {
		return run([]string{"upgrade", "plan", "--rpc", srv.URL, "--json=false"})
	})
	if err != nil {
		t.Fatalf("0aid upgrade plan --json=false failed: %v", err)
	}
	if !strings.Contains(planText, "v2.6.0-hsm-sentry") || !strings.Contains(planText, "halt_required:") {
		t.Fatalf("unexpected human-readable upgrade plan output: %s", planText)
	}

	// Submit upgrade-cancel using --sealed-key + --passphrase-env
	if _, err := captureStdout(t, func() error {
		return run([]string{
			"tx", "upgrade-cancel",
			"--sealed-key", sealedPath,
			"--passphrase-env", "TEST_V25_PASSPHRASE",
			"--rpc", srv.URL,
			"--description", "deferring upgrade",
			"--commit",
		})
	}); err != nil {
		t.Fatalf("0aid tx upgrade-cancel failed: %v", err)
	}
}
