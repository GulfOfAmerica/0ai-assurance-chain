package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type multisigFixture struct {
	state  *ChainState
	owners []KeyPair
	other  KeyPair
}

func newMultisigFixture(t *testing.T) *multisigFixture {
	t.Helper()
	f := &multisigFixture{}
	accounts := []GenesisAccount{{Address: TreasuryAddress, Balance: 1_000_000_000}}
	for i := 0; i < 3; i++ {
		kp, err := GenerateKeyPair("owner")
		if err != nil {
			t.Fatal(err)
		}
		f.owners = append(f.owners, kp)
		accounts = append(accounts, GenesisAccount{Address: kp.Address, Balance: 1_000_000_000})
	}
	other, err := GenerateKeyPair("outsider")
	if err != nil {
		t.Fatal(err)
	}
	f.other = other
	accounts = append(accounts, GenesisAccount{Address: other.Address, Balance: 1_000_000_000})
	st, err := NewStateFromGenesis(GenesisConfig{
		ChainID: "0ai-multisig-test", BaseDenom: DefaultBaseDenom, DisplayDenom: DefaultDisplayDenom,
		Accounts: accounts,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.state = st
	return f
}

func (f *multisigFixture) apply(t *testing.T, kp KeyPair, txType string, payload any, height uint64) error {
	t.Helper()
	nonce := f.state.Accounts[kp.Address].Nonce
	tx, err := NewSignedTx(f.state.ChainID, txType, nonce, 10, payload, kp)
	if err != nil {
		t.Fatal(err)
	}
	sim := f.state.Clone()
	if err := sim.ApplyTransaction(tx, height, "2026-12-27T00:00:00Z"); err != nil {
		return err
	}
	f.state = sim
	return nil
}

func (f *multisigFixture) balance(addr string) uint64 {
	if acc, ok := f.state.Accounts[addr]; ok {
		return acc.Balance
	}
	return 0
}

func TestDeriveMultisigAddress(t *testing.T) {
	addr := DeriveMultisigAddress("vault-a")
	if err := ValidateAddress(addr); err != nil {
		t.Fatalf("derived address invalid: %v", err)
	}
	if addr != DeriveMultisigAddress("vault-a") || addr == DeriveMultisigAddress("vault-b") {
		t.Fatal("derived address must be deterministic and ID-specific")
	}
	if want := AddressPrefix + SHA256Hex([]byte("0ai-multisig:vault-a"))[:40]; addr != want {
		t.Fatalf("derived %s, want %s", addr, want)
	}
}

func TestMultisigTwoOfThreeLifecycle(t *testing.T) {
	f := newMultisigFixture(t)
	o := f.owners
	recipient := f.other.Address

	// Owners deliberately unsorted to check deterministic sorting.
	owners := []string{o[2].Address, o[0].Address, o[1].Address}
	if err := f.apply(t, o[0], TxTypeMultisigCreate, MultisigCreatePayload{
		MultisigID: "vault-2of3", Title: "Treasury vault", Owners: owners, Threshold: 2, InitialDepositU0AIG: 5_000,
	}, 1); err != nil {
		t.Fatalf("create: %v", err)
	}
	ms := f.state.MultisigAccounts["vault-2of3"]
	vault := DeriveMultisigAddress("vault-2of3")
	if ms.Address != vault || ms.Threshold != 2 || ms.CreatedHeight != 1 || ms.Creator != o[0].Address {
		t.Fatalf("unexpected vault %+v", ms)
	}
	for i := 1; i < len(ms.Owners); i++ {
		if ms.Owners[i-1] > ms.Owners[i] {
			t.Fatalf("owners not sorted: %v", ms.Owners)
		}
	}
	if f.balance(vault) != 5_000 {
		t.Fatalf("vault balance %d, want 5000", f.balance(vault))
	}
	if f.balance(o[0].Address) != 1_000_000_000-5_000-10 {
		t.Fatalf("creator balance %d", f.balance(o[0].Address))
	}

	if err := f.apply(t, o[0], TxTypeMultisigCreate, MultisigCreatePayload{MultisigID: "vault-2of3", Owners: owners, Threshold: 2}, 1); err == nil {
		t.Fatal("duplicate multisig_id must be rejected")
	}

	if err := f.apply(t, f.other, TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "p1", MultisigID: "vault-2of3", Recipient: recipient, Amount: 1_000}, 2); err == nil || !strings.Contains(err.Error(), "not an owner") {
		t.Fatalf("non-owner propose should fail, got %v", err)
	}
	if err := f.apply(t, o[1], TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "p1", MultisigID: "vault-2of3", Recipient: recipient, Amount: 1_000, Memo: "audit"}, 2); err != nil {
		t.Fatalf("propose: %v", err)
	}
	p := f.state.MultisigProposals["p1"]
	if p.Status != MultisigStatusPending || len(p.Approvals) != 1 || p.Approvals[0] != o[1].Address {
		t.Fatalf("unexpected proposal %+v", p)
	}
	if err := f.apply(t, o[1], TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "p1", MultisigID: "vault-2of3", Recipient: recipient, Amount: 1}, 2); err == nil {
		t.Fatal("duplicate proposal_id must be rejected")
	}

	if err := f.apply(t, f.other, TxTypeMultisigApprove, MultisigApprovePayload{ProposalID: "p1"}, 3); err == nil || !strings.Contains(err.Error(), "not an owner") {
		t.Fatalf("non-owner approve should fail, got %v", err)
	}
	if err := f.apply(t, o[1], TxTypeMultisigApprove, MultisigApprovePayload{ProposalID: "p1"}, 3); err == nil || !strings.Contains(err.Error(), "already approved") {
		t.Fatalf("duplicate approval should fail, got %v", err)
	}

	before := f.balance(recipient)
	if err := f.apply(t, o[2], TxTypeMultisigApprove, MultisigApprovePayload{ProposalID: "p1"}, 3); err != nil {
		t.Fatalf("second approval: %v", err)
	}
	p = f.state.MultisigProposals["p1"]
	if p.Status != MultisigStatusExecuted || p.ExecutedHeight != 3 || len(p.Approvals) != 2 {
		t.Fatalf("proposal not executed at threshold: %+v", p)
	}
	if f.balance(recipient) != before+1_000 || f.balance(vault) != 4_000 {
		t.Fatalf("transfer mismatch recipient=%d vault=%d", f.balance(recipient), f.balance(vault))
	}
	if err := f.apply(t, o[0], TxTypeMultisigApprove, MultisigApprovePayload{ProposalID: "p1"}, 4); err == nil || !strings.Contains(err.Error(), "not pending") {
		t.Fatalf("approving executed proposal should fail, got %v", err)
	}

	views := f.state.MultisigAccountViews()
	if len(views) != 1 || views[0].Balance != 4_000 {
		t.Fatalf("unexpected views %+v", views)
	}
	if got := f.state.MultisigProposalList("vault-2of3", "executed"); len(got) != 1 {
		t.Fatalf("executed filter returned %d", len(got))
	}
	if got := f.state.MultisigProposalList("", "pending"); len(got) != 0 || got == nil {
		t.Fatalf("pending filter should be empty non-nil, got %#v", got)
	}

	root, err := f.state.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(f.state.Clone())
	var loaded ChainState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatal(err)
	}
	root2, err := loaded.StateRoot()
	if err != nil || root2 != root {
		t.Fatalf("state root changed across reload: %s vs %s (%v)", root, root2, err)
	}
}

func TestMultisigInsufficientVaultBalance(t *testing.T) {
	f := newMultisigFixture(t)
	o := f.owners
	if err := f.apply(t, o[0], TxTypeMultisigCreate, MultisigCreatePayload{
		MultisigID: "vault-poor", Owners: []string{o[0].Address, o[1].Address, o[2].Address}, Threshold: 2, InitialDepositU0AIG: 100,
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := f.apply(t, o[0], TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "big", MultisigID: "vault-poor", Recipient: f.other.Address, Amount: 500}, 2); err != nil {
		t.Fatal(err)
	}
	err := f.apply(t, o[1], TxTypeMultisigApprove, MultisigApprovePayload{ProposalID: "big"}, 3)
	if err == nil || !strings.Contains(err.Error(), "insufficient multisig vault balance") {
		t.Fatalf("expected insufficient vault balance, got %v", err)
	}
	p := f.state.MultisigProposals["big"]
	if p.Status != MultisigStatusPending || len(p.Approvals) != 1 {
		t.Fatalf("failed execution must leave proposal pending: %+v", p)
	}

	// Fund the vault, then the same owner can approve and execute.
	if err := f.apply(t, o[2], TxTypeTransfer, TransferPayload{To: DeriveMultisigAddress("vault-poor"), Amount: 400}, 4); err != nil {
		t.Fatal(err)
	}
	if err := f.apply(t, o[1], TxTypeMultisigApprove, MultisigApprovePayload{ProposalID: "big"}, 5); err != nil {
		t.Fatalf("approve after funding: %v", err)
	}
	if p := f.state.MultisigProposals["big"]; p.Status != MultisigStatusExecuted || p.ExecutedHeight != 5 {
		t.Fatalf("expected execution after funding: %+v", p)
	}
	if f.balance(f.other.Address) != 1_000_000_000+500 || f.balance(DeriveMultisigAddress("vault-poor")) != 0 {
		t.Fatal("balances wrong after funded execution")
	}
}

func TestMultisigOneOfNExecutesImmediately(t *testing.T) {
	f := newMultisigFixture(t)
	o := f.owners
	if err := f.apply(t, o[0], TxTypeMultisigCreate, MultisigCreatePayload{
		MultisigID: "vault-1of2", Owners: []string{o[0].Address, o[1].Address}, Threshold: 1, InitialDepositU0AIG: 1_000,
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := f.apply(t, o[1], TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "fast", MultisigID: "vault-1of2", Recipient: f.other.Address, Amount: 250}, 7); err != nil {
		t.Fatal(err)
	}
	if p := f.state.MultisigProposals["fast"]; p.Status != MultisigStatusExecuted || p.ExecutedHeight != 7 {
		t.Fatalf("1-of-N proposal should execute immediately: %+v", p)
	}
	if f.balance(f.other.Address) != 1_000_000_000+250 {
		t.Fatal("recipient not paid")
	}
	if err := f.apply(t, o[0], TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "slow", MultisigID: "vault-1of2", Recipient: f.other.Address, Amount: 10_000}, 8); err != nil {
		t.Fatal(err)
	}
	if p := f.state.MultisigProposals["slow"]; p.Status != MultisigStatusPending {
		t.Fatalf("unfunded 1-of-N proposal should stay pending: %+v", p)
	}
}

func TestMultisigCreateValidation(t *testing.T) {
	f := newMultisigFixture(t)
	o := f.owners
	cases := map[string]MultisigCreatePayload{
		"empty id":       {MultisigID: " ", Owners: []string{o[0].Address}, Threshold: 1},
		"no owners":      {MultisigID: "v", Threshold: 1},
		"bad owner":      {MultisigID: "v", Owners: []string{"0ai1zz"}, Threshold: 1},
		"dup owner":      {MultisigID: "v", Owners: []string{o[0].Address, o[0].Address}, Threshold: 1},
		"zero threshold": {MultisigID: "v", Owners: []string{o[0].Address}, Threshold: 0},
		"high threshold": {MultisigID: "v", Owners: []string{o[0].Address}, Threshold: 2},
		"huge deposit":   {MultisigID: "v", Owners: []string{o[0].Address}, Threshold: 1, InitialDepositU0AIG: 1 << 62},
	}
	for name, p := range cases {
		if err := f.apply(t, o[0], TxTypeMultisigCreate, p, 1); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}
	if len(f.state.MultisigAccounts) != 0 {
		t.Fatal("rejected creates must not store vaults")
	}
	if err := f.apply(t, o[0], TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "x", MultisigID: "missing", Recipient: o[1].Address, Amount: 1}, 1); err == nil {
		t.Fatal("propose on missing multisig must fail")
	}
	if err := f.apply(t, o[0], TxTypeMultisigApprove, MultisigApprovePayload{ProposalID: "missing"}, 1); err == nil {
		t.Fatal("approve missing proposal must fail")
	}
}

func TestMultisigStateRootBackwardCompatibility(t *testing.T) {
	f := newMultisigFixture(t)
	legacy := `{"chain_id":"0ai-multisig-test","base_denom":"u0aig","height":0,"last_block_hash":"","paused":false}`
	var loaded ChainState
	if err := json.Unmarshal([]byte(legacy), &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.MultisigAccounts == nil || loaded.MultisigProposals == nil {
		t.Fatal("legacy state.json must load with initialized multisig maps")
	}

	root, err := f.state.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	f.state.MultisigAccounts = nil
	f.state.MultisigProposals = nil
	nilRoot, err := f.state.StateRoot()
	if err != nil || nilRoot != root {
		t.Fatalf("empty vs nil multisig maps changed state root")
	}
	raw, _ := json.Marshal(f.state)
	if strings.Contains(string(raw), "multisig_") {
		t.Fatalf("empty multisig maps must be omitted from state JSON: %s", raw)
	}

	f.state.ensureMultisigMaps()
	f.state.MultisigAccounts["v"] = MultisigAccount{MultisigID: "v", Owners: []string{f.owners[0].Address}, Threshold: 1}
	withRoot, err := f.state.StateRoot()
	if err != nil || withRoot == root {
		t.Fatal("non-empty multisig accounts must be committed to the state root")
	}
}

func TestMultisigRPCEndpoints(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", "0ai-multisig-rpc", 10_000_000_000)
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
	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()

	get := func(path string) string {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: HTTP %d", path, resp.StatusCode)
		}
		var buf strings.Builder
		b := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(b)
			buf.Write(b[:n])
			if err != nil {
				break
			}
		}
		return buf.String()
	}
	if body := get("/multisig/accounts"); !strings.Contains(body, `"accounts": []`) {
		t.Fatalf("empty accounts must be []: %s", body)
	}
	if body := get("/multisig/proposals?status=pending"); !strings.Contains(body, `"proposals": []`) {
		t.Fatalf("empty proposals must be []: %s", body)
	}

	txs := []struct {
		typ     string
		payload any
	}{
		{TxTypeMultisigCreate, MultisigCreatePayload{MultisigID: "b-vault", Owners: []string{val.Address}, Threshold: 1, InitialDepositU0AIG: 900}},
		{TxTypeMultisigCreate, MultisigCreatePayload{MultisigID: "a-vault", Owners: []string{val.Address}, Threshold: 1}},
		{TxTypeMultisigPropose, MultisigProposePayload{ProposalID: "s1", MultisigID: "b-vault", Recipient: TreasuryAddress, Amount: 100}},
	}
	for i, tx := range txs {
		signed, err := NewSignedTx("0ai-multisig-rpc", tx.typ, uint64(i), 0, tx.payload, val)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := node.SubmitTx(signed); err != nil {
			t.Fatalf("submit %s: %v", tx.typ, err)
		}
	}
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	var accounts struct {
		Accounts []MultisigAccountView `json:"accounts"`
	}
	if err := json.Unmarshal([]byte(get("/multisig/accounts")), &accounts); err != nil {
		t.Fatal(err)
	}
	if len(accounts.Accounts) != 2 || accounts.Accounts[0].MultisigID != "a-vault" || accounts.Accounts[1].Balance != 800 {
		t.Fatalf("unexpected accounts %+v", accounts.Accounts)
	}
	var proposals struct {
		Proposals []MultisigProposal `json:"proposals"`
	}
	if err := json.Unmarshal([]byte(get("/multisig/proposals?multisig_id=b-vault&status=executed")), &proposals); err != nil {
		t.Fatal(err)
	}
	if len(proposals.Proposals) != 1 || proposals.Proposals[0].Status != MultisigStatusExecuted {
		t.Fatalf("unexpected proposals %+v", proposals.Proposals)
	}
	if err := json.Unmarshal([]byte(get("/multisig/proposals?multisig_id=a-vault")), &proposals); err != nil {
		t.Fatal(err)
	}
	if len(proposals.Proposals) != 0 {
		t.Fatalf("filter should exclude other vaults: %+v", proposals.Proposals)
	}
}
