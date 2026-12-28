package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func policyCLINode(t *testing.T) (*chain.Node, *httptest.Server, chain.KeyPair, string) {
	t.Helper()
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := chain.BuildGenesisFromProject("", val, "validator-1", "0ai-policy-cli", 10_000_000_000)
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
	keyPath := filepath.Join(t.TempDir(), "val.json")
	if err := chain.SaveKeyFile(keyPath, val); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(node.HTTPHandler())
	t.Cleanup(srv.Close)
	return node, srv, val, keyPath
}

func signedTxFromCLI(t *testing.T, args ...string) chain.Transaction {
	t.Helper()
	stdout, err := captureSecurityStdout(t, func() error { return run(args) })
	if err != nil {
		t.Fatalf("%v: %v (%s)", args, err, stdout)
	}
	var tx chain.Transaction
	if err := json.Unmarshal([]byte(stdout), &tx); err != nil {
		t.Fatalf("decode signed tx for %v: %v (%s)", args, err, stdout)
	}
	if err := tx.VerifySignature(); err != nil {
		t.Fatalf("signature for %v: %v", args, err)
	}
	return tx
}

func TestTxCLIMultisigStakingPolicy(t *testing.T) {
	node, srv, val, key := policyCLINode(t)

	other, _ := chain.GenerateKeyPair("other")
	tx := signedTxFromCLI(t, "tx", "multisig-create", "--key", key, "--id", "vault-1", "--title", "Ops",
		"--owners", val.Address+","+other.Address, "--threshold", "1", "--deposit", "5000", "--chain-id", "0ai-policy-cli")
	var mc chain.MultisigCreatePayload
	if tx.Type != chain.TxTypeMultisigCreate || json.Unmarshal(tx.Payload, &mc) != nil || mc.MultisigID != "vault-1" || mc.Title != "Ops" ||
		len(mc.Owners) != 2 || mc.Threshold != 1 || mc.InitialDepositU0AIG != 5000 {
		t.Fatalf("multisig-create tx %+v %s", tx, tx.Payload)
	}

	tx = signedTxFromCLI(t, "tx", "multisig-propose", "--key", key, "--proposal-id", "mp-1", "--multisig-id", "vault-1",
		"--to", other.Address, "--amount", "100", "--memo", "grant", "--chain-id", "0ai-policy-cli")
	var mp chain.MultisigProposePayload
	if tx.Type != chain.TxTypeMultisigPropose || json.Unmarshal(tx.Payload, &mp) != nil || mp.ProposalID != "mp-1" || mp.MultisigID != "vault-1" ||
		mp.Recipient != other.Address || mp.Amount != 100 || mp.Memo != "grant" {
		t.Fatalf("multisig-propose tx %s", tx.Payload)
	}

	tx = signedTxFromCLI(t, "tx", "multisig-approve", "--key", key, "--proposal-id", "mp-1", "--chain-id", "0ai-policy-cli")
	var ma chain.MultisigApprovePayload
	if tx.Type != chain.TxTypeMultisigApprove || json.Unmarshal(tx.Payload, &ma) != nil || ma.ProposalID != "mp-1" {
		t.Fatalf("multisig-approve tx %s", tx.Payload)
	}

	tx = signedTxFromCLI(t, "tx", "delegate", "--key", key, "--validator", "val-1", "--amount", "700", "--chain-id", "0ai-policy-cli")
	var dp chain.DelegatePayload
	if tx.Type != chain.TxTypeDelegate || json.Unmarshal(tx.Payload, &dp) != nil || dp.Validator != "val-1" || dp.Amount != 700 {
		t.Fatalf("delegate tx %s", tx.Payload)
	}
	tx = signedTxFromCLI(t, "tx", "undelegate", "--key", key, "--validator", "val-1", "--amount", "70", "--chain-id", "0ai-policy-cli")
	var up chain.UndelegatePayload
	if tx.Type != chain.TxTypeUndelegate || json.Unmarshal(tx.Payload, &up) != nil || up.Amount != 70 {
		t.Fatalf("undelegate tx %s", tx.Payload)
	}
	tx = signedTxFromCLI(t, "tx", "claim-rewards", "--key", key, "--chain-id", "0ai-policy-cli")
	if tx.Type != chain.TxTypeClaimRewards {
		t.Fatalf("claim-rewards tx type %s", tx.Type)
	}

	tx = signedTxFromCLI(t, "tx", "policy-set", "--key", key, "--id", "pol-1", "--name", "Baseline", "--service-id", "*",
		"--require-passed-attestation", "--block-on-critical", "--block-on-high", "--max-open-findings", "2", "--chain-id", "0ai-policy-cli")
	var pp chain.PolicySetPayload
	if tx.Type != chain.TxTypePolicySet || json.Unmarshal(tx.Payload, &pp) != nil || pp.PolicyID != "pol-1" || pp.Name != "Baseline" ||
		pp.ServiceID != "*" || !pp.RequirePassedAttestation || !pp.BlockOnCriticalCVD || !pp.BlockOnHighCVD || pp.MaxOpenFindings != 2 ||
		pp.Enabled == nil || !*pp.Enabled {
		t.Fatalf("policy-set tx %s", tx.Payload)
	}
	tx = signedTxFromCLI(t, "tx", "policy-set", "--key", key, "--id", "pol-1", "--name", "Baseline", "--service-id", "svc",
		"--enabled=false", "--chain-id", "0ai-policy-cli")
	if json.Unmarshal(tx.Payload, &pp) != nil || pp.Enabled == nil || *pp.Enabled {
		t.Fatalf("policy-set --enabled=false tx %s", tx.Payload)
	}

	if err := run([]string{"tx", "policy-set", "--id", "x"}); err == nil {
		t.Fatal("missing --key must error")
	}
	if err := run([]string{"tx", "bogus"}); err == nil || !strings.Contains(err.Error(), "policy-set") {
		t.Fatalf("unknown tx subcommand usage should list policy-set: %v", err)
	}

	// End-to-end submission through --rpc --commit.
	for _, args := range [][]string{
		{"tx", "delegate", "--key", key, "--validator", "val-1", "--amount", "1000", "--rpc", srv.URL, "--commit"},
		{"tx", "policy-set", "--key", key, "--id", "pol-live", "--name", "Live", "--service-id", "*", "--block-on-critical", "--rpc", srv.URL, "--commit"},
	} {
		if _, err := captureSecurityStdout(t, func() error { return run(args) }); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	snap := node.StateSnapshot()
	if len(snap.Delegations) != 1 || len(snap.Policies) != 1 || snap.Policies["pol-live"].UpdatedBy != val.Address {
		t.Fatalf("rpc submission did not land: delegations=%d policies=%d", len(snap.Delegations), len(snap.Policies))
	}
}

func TestPolicyCLI(t *testing.T) {
	_, srv, _, key := policyCLINode(t)

	stdout, err := captureSecurityStdout(t, func() error { return run([]string{"policy", "list", "--rpc", srv.URL}) })
	if err != nil || !strings.Contains(stdout, `"policies": []`) {
		t.Fatalf("policy list empty: %v (%s)", err, stdout)
	}
	if _, err := captureSecurityStdout(t, func() error {
		return run([]string{"tx", "policy-set", "--key", key, "--id", "pol-live", "--name", "Live", "--service-id", "svc-a",
			"--require-passed-attestation", "--rpc", srv.URL, "--commit"})
	}); err != nil {
		t.Fatal(err)
	}
	stdout, err = captureSecurityStdout(t, func() error { return run([]string{"policy", "list", "--rpc", srv.URL}) })
	if err != nil || !strings.Contains(stdout, `"policy_id": "pol-live"`) {
		t.Fatalf("policy list: %v (%s)", err, stdout)
	}
	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"policy", "evaluate", "--service-id", "svc-a", "--rpc", srv.URL})
	})
	if err != nil {
		t.Fatalf("policy evaluate: %v (%s)", err, stdout)
	}
	var ev chain.PolicyEvaluation
	if err := json.Unmarshal([]byte(stdout), &ev); err != nil || ev.ServiceID != "svc-a" || ev.Compliant || len(ev.Violations) != 1 {
		t.Fatalf("unexpected evaluation %v %+v (%s)", err, ev, stdout)
	}
	if err := run([]string{"policy", "evaluate", "--rpc", srv.URL}); err == nil {
		t.Fatal("evaluate without --service-id must error")
	}
	if err := run([]string{"policy"}); err == nil {
		t.Fatal("missing subcommand must error")
	}
	if err := run([]string{"policy", "bogus"}); err == nil {
		t.Fatal("unknown subcommand must error")
	}
}
