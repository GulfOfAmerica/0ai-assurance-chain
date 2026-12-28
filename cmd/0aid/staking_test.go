package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func stakingCLINode(t *testing.T) (*httptest.Server, chain.KeyPair) {
	t.Helper()
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := chain.BuildGenesisFromProject("", val, "validator-1", "0ai-staking-cli", 10_000_000_000)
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
	tx, err := chain.NewSignedTx(gen.ChainID, chain.TxTypeDelegate, 0, 5, chain.DelegatePayload{Validator: "val-1", Amount: 1000}, val)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	tx, err = chain.NewSignedTx(gen.ChainID, chain.TxTypeUndelegate, 1, 5, chain.UndelegatePayload{Validator: "val-1", Amount: 100}, val)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(node.HTTPHandler())
	t.Cleanup(srv.Close)
	return srv, val
}

func TestStakingCLI(t *testing.T) {
	srv, val := stakingCLINode(t)

	stdout, err := captureSecurityStdout(t, func() error {
		return run([]string{"staking", "delegations", "--rpc", srv.URL, "--delegator", val.Address, "--validator", "val-1"})
	})
	if err != nil {
		t.Fatalf("delegations: %v (%s)", err, stdout)
	}
	var dels struct {
		Delegations []chain.Delegation `json:"delegations"`
	}
	if err := json.Unmarshal([]byte(stdout), &dels); err != nil {
		t.Fatalf("decode delegations: %v (%s)", err, stdout)
	}
	if len(dels.Delegations) != 1 || dels.Delegations[0].Amount != 900 {
		t.Fatalf("unexpected delegations %+v", dels.Delegations)
	}

	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"staking", "unbonding", "--rpc", srv.URL, "--delegator", val.Address})
	})
	if err != nil {
		t.Fatalf("unbonding: %v (%s)", err, stdout)
	}
	var unb struct {
		Unbonding []chain.UnbondingEntry `json:"unbonding"`
	}
	if err := json.Unmarshal([]byte(stdout), &unb); err != nil || len(unb.Unbonding) != 1 || unb.Unbonding[0].Amount != 100 {
		t.Fatalf("unexpected unbonding %v %+v (%s)", err, unb, stdout)
	}

	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"staking", "rewards", "--rpc", srv.URL, "--address", val.Address})
	})
	if err != nil {
		t.Fatalf("rewards: %v (%s)", err, stdout)
	}
	if !strings.Contains(stdout, "rewards") {
		t.Fatalf("rewards output missing rewards: %s", stdout)
	}

	if err := run([]string{"staking"}); err == nil {
		t.Fatal("missing subcommand must error")
	}
	if err := run([]string{"staking", "bogus"}); err == nil {
		t.Fatal("unknown subcommand must error")
	}
}
