package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stakingFixture struct {
	state     *ChainState
	validator KeyPair
	delegator KeyPair
	other     KeyPair
	valID     string
}

func newStakingFixture(t *testing.T) *stakingFixture {
	t.Helper()
	val, err := GenerateKeyPair("validator")
	if err != nil {
		t.Fatal(err)
	}
	delegator, err := GenerateKeyPair("delegator")
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKeyPair("other")
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStateFromGenesis(GenesisConfig{
		ChainID: "0ai-staking-test", BaseDenom: DefaultBaseDenom, DisplayDenom: DefaultDisplayDenom,
		Accounts: []GenesisAccount{
			{Address: TreasuryAddress, Balance: 1_000_000},
			{Address: val.Address, Balance: 1_000_000_000},
			{Address: delegator.Address, Balance: 1_000_000_000},
			{Address: other.Address, Balance: 1_000_000_000},
		},
		Validators: []Validator{{
			ID: "val-1", Moniker: "validator-1", Address: val.Address, PubKey: val.PubKeyHex(),
			VotingPower: 20, SelfBond: DefaultMinSelfBond, Active: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &stakingFixture{state: st, validator: val, delegator: delegator, other: other, valID: "val-1"}
}

func (f *stakingFixture) apply(t *testing.T, kp KeyPair, txType string, payload any, height uint64, fee uint64) error {
	t.Helper()
	nonce := f.state.Accounts[kp.Address].Nonce
	tx, err := NewSignedTx(f.state.ChainID, txType, nonce, fee, payload, kp)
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

func (f *stakingFixture) endBlock(t *testing.T, height uint64, proposer string, fees ...uint64) {
	t.Helper()
	txs := make([]Transaction, 0, len(fees))
	for _, fee := range fees {
		txs = append(txs, Transaction{Fee: fee})
	}
	if err := f.state.EndBlockStaking(height, proposer, txs); err != nil {
		t.Fatalf("end block %d: %v", height, err)
	}
}

func (f *stakingFixture) balance(addr string) uint64 {
	if acc, ok := f.state.Accounts[addr]; ok {
		return acc.Balance
	}
	return 0
}

func (f *stakingFixture) supply() uint64 {
	var total uint64
	for _, acc := range f.state.Accounts {
		total += acc.Balance
	}
	for _, d := range f.state.Delegations {
		total += d.Amount
	}
	for _, e := range f.state.UnbondingEntries {
		total += e.Amount
	}
	for _, r := range f.state.StakingRewards {
		total += r
	}
	return total
}

func TestStakingDelegateCreateTopUpAndReject(t *testing.T) {
	f := newStakingFixture(t)
	startSupply := f.supply()
	powerBefore := f.state.Validators[f.valID].VotingPower

	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: f.valID, Amount: 0}, 1, 1); err == nil {
		t.Fatal("zero delegate amount must be rejected")
	}
	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: "missing", Amount: 10}, 1, 1); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("unknown validator: %v", err)
	}
	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: f.valID, Amount: 2_000_000_000}, 1, 1); err == nil || !strings.Contains(err.Error(), "insufficient balance") {
		t.Fatalf("insufficient balance: %v", err)
	}

	f.state.Validators[f.valID].Jailed = true
	f.state.Validators[f.valID].Active = false
	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: f.valID, Amount: 10}, 1, 1); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("jailed validator: %v", err)
	}
	f.state.Validators[f.valID].Jailed = false
	f.state.Validators[f.valID].Active = true

	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: f.validator.Address, Amount: 1000}, 1, 5); err != nil {
		t.Fatalf("delegate by address: %v", err)
	}
	key := delegationKey(f.delegator.Address, f.valID)
	del := f.state.Delegations[key]
	if del.Amount != 1000 || del.CreatedHeight != 1 || del.UpdatedHeight != 1 || del.Validator != f.valID {
		t.Fatalf("unexpected delegation %+v", del)
	}
	if f.balance(f.delegator.Address) != 1_000_000_000-1000-5 {
		t.Fatalf("delegator balance %d fee? treasury %d nonce %d", f.balance(f.delegator.Address), f.balance(TreasuryAddress), f.state.Accounts[f.delegator.Address].Nonce)
	}

	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: f.valID, Amount: 500}, 2, 5); err != nil {
		t.Fatalf("top-up: %v", err)
	}
	del = f.state.Delegations[key]
	if del.Amount != 1500 || del.CreatedHeight != 1 || del.UpdatedHeight != 2 {
		t.Fatalf("top-up delegation %+v", del)
	}
	if f.state.Validators[f.valID].VotingPower != powerBefore {
		t.Fatal("delegation must not mutate validator voting power")
	}
	if f.supply() != startSupply {
		t.Fatalf("supply changed: %d -> %d", startSupply, f.supply())
	}
}

func TestStakingUndelegateAndMaturity(t *testing.T) {
	f := newStakingFixture(t)
	startSupply := f.supply()
	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: f.valID, Amount: 1000}, 1, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.apply(t, f.delegator, TxTypeUndelegate, UndelegatePayload{Validator: f.valID, Amount: 0}, 2, 0); err == nil {
		t.Fatal("zero undelegate must fail")
	}
	if err := f.apply(t, f.other, TxTypeUndelegate, UndelegatePayload{Validator: f.valID, Amount: 1}, 2, 0); err == nil {
		t.Fatal("undelegate without delegation must fail")
	}
	if err := f.apply(t, f.delegator, TxTypeUndelegate, UndelegatePayload{Validator: f.valID, Amount: 400}, 2, 0); err != nil {
		t.Fatalf("partial undelegate: %v", err)
	}
	key := delegationKey(f.delegator.Address, f.valID)
	if f.state.Delegations[key].Amount != 600 {
		t.Fatalf("remaining delegation %d", f.state.Delegations[key].Amount)
	}
	if len(f.state.UnbondingEntries) != 1 || f.state.UnbondingEntries[0].CompletionHeight != 2+DefaultUnbondingPeriodBlocks {
		t.Fatalf("unbonding %+v", f.state.UnbondingEntries)
	}
	before := f.balance(f.delegator.Address)
	f.endBlock(t, 2+DefaultUnbondingPeriodBlocks-1, f.validator.Address)
	if len(f.state.UnbondingEntries) != 1 || f.balance(f.delegator.Address) != before {
		t.Fatal("unbonding must not mature before completion height")
	}
	f.endBlock(t, 2+DefaultUnbondingPeriodBlocks, f.validator.Address)
	if len(f.state.UnbondingEntries) != 0 {
		t.Fatalf("matured entry still queued: %+v", f.state.UnbondingEntries)
	}
	if f.balance(f.delegator.Address) != before+400 {
		t.Fatalf("maturity payout balance %d, want %d", f.balance(f.delegator.Address), before+400)
	}

	if err := f.apply(t, f.delegator, TxTypeUndelegate, UndelegatePayload{Validator: f.valID, Amount: 600}, 8, 0); err != nil {
		t.Fatalf("full undelegate: %v", err)
	}
	if _, ok := f.state.Delegations[key]; ok {
		t.Fatal("full undelegate must delete the delegation")
	}
	before = f.balance(f.delegator.Address)
	f.endBlock(t, 8+DefaultUnbondingPeriodBlocks, f.validator.Address)
	if f.balance(f.delegator.Address) != before+600 {
		t.Fatalf("full maturity payout %d", f.balance(f.delegator.Address))
	}
	if f.supply() != startSupply {
		t.Fatalf("supply changed: %d -> %d", startSupply, f.supply())
	}
}

func TestStakingBlockFeeRewardsAndClaim(t *testing.T) {
	f := newStakingFixture(t)
	startSupply := f.supply()
	treasuryBefore := f.balance(TreasuryAddress)

	// No delegations: fees stay in the treasury.
	if err := f.apply(t, f.other, TxTypeTransfer, TransferPayload{To: f.delegator.Address, Amount: 1}, 1, 7); err != nil {
		t.Fatal(err)
	}
	f.endBlock(t, 1, f.validator.Address, 7)
	if f.balance(TreasuryAddress) != treasuryBefore+7 {
		t.Fatalf("treasury fee accounting changed with no delegations: %d", f.balance(TreasuryAddress))
	}
	if len(f.state.StakingRewards) != 0 {
		t.Fatal("rewards must not accrue without delegations")
	}

	if err := f.apply(t, f.delegator, TxTypeDelegate, DelegatePayload{Validator: f.valID, Amount: 1}, 2, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.apply(t, f.other, TxTypeDelegate, DelegatePayload{Validator: f.valID, Amount: 2}, 2, 0); err != nil {
		t.Fatal(err)
	}

	treasuryBefore = f.balance(TreasuryAddress)
	if err := f.apply(t, f.validator, TxTypeTransfer, TransferPayload{To: TreasuryAddress, Amount: 1}, 3, 7); err != nil {
		t.Fatal(err)
	}
	f.endBlock(t, 3, f.validator.Address, 7)
	if f.balance(TreasuryAddress) != treasuryBefore+1 {
		t.Fatalf("block fees were not routed out of treasury: treasury %d, before %d", f.balance(TreasuryAddress), treasuryBefore)
	}
	// fee 7: commission 0, remainder 7; shares floor(7*1/3)=2 and floor(7*2/3)=4; dust 1 to proposer.
	if got := f.state.StakingRewards[f.delegator.Address]; got != 2 {
		t.Fatalf("delegator reward %d, want 2", got)
	}
	if got := f.state.StakingRewards[f.other.Address]; got != 4 {
		t.Fatalf("other reward %d, want 4", got)
	}
	if got := f.state.StakingRewards[f.validator.Address]; got != 1 {
		t.Fatalf("proposer dust/commission %d, want 1", got)
	}
	var rewarded uint64
	for _, amt := range f.state.StakingRewards {
		rewarded += amt
	}
	if rewarded != 7 {
		t.Fatalf("rewards %d != block fees 7", rewarded)
	}

	if err := f.apply(t, f.delegator, TxTypeClaimRewards, map[string]any{}, 4, 0); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, ok := f.state.StakingRewards[f.delegator.Address]; ok {
		t.Fatal("claim must delete the reward entry")
	}
	if err := f.apply(t, f.delegator, TxTypeClaimRewards, map[string]any{}, 4, 0); err == nil {
		t.Fatal("second claim with no rewards must fail")
	}
	if f.supply() != startSupply {
		t.Fatalf("supply changed: %d -> %d", startSupply, f.supply())
	}

	// 10% commission on a larger fee.
	treasuryBefore = f.balance(TreasuryAddress)
	if err := f.apply(t, f.validator, TxTypeTransfer, TransferPayload{To: TreasuryAddress, Amount: 1}, 5, 1000); err != nil {
		t.Fatal(err)
	}
	proposerBefore := f.state.StakingRewards[f.validator.Address]
	otherBefore := f.state.StakingRewards[f.other.Address]
	f.endBlock(t, 5, f.validator.Address, 1000)
	if f.balance(TreasuryAddress) != treasuryBefore+1 {
		t.Fatalf("treasury after fee route %d", f.balance(TreasuryAddress))
	}
	// commission 100; remainder 900; delegator share 300, other share 600.
	if got := f.state.StakingRewards[f.validator.Address] - proposerBefore; got != 100 {
		t.Fatalf("commission delta %d, want 100", got)
	}
	if got := f.state.StakingRewards[f.delegator.Address]; got != 300 {
		t.Fatalf("delegator reward %d, want 300", got)
	}
	if got := f.state.StakingRewards[f.other.Address] - otherBefore; got != 600 {
		t.Fatalf("other reward delta %d, want 600", got)
	}
	if f.supply() != startSupply {
		t.Fatalf("supply changed after commission split: %d -> %d", startSupply, f.supply())
	}
}

func TestStakingReplayDeterminismAndBackwardCompatibility(t *testing.T) {
	f := newStakingFixture(t)
	root, err := f.state.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	f.state.Delegations = nil
	f.state.UnbondingEntries = nil
	f.state.StakingRewards = nil
	nilRoot, err := f.state.StateRoot()
	if err != nil || nilRoot != root {
		t.Fatal("empty staking state changed the state root")
	}
	raw, _ := json.Marshal(f.state)
	if strings.Contains(string(raw), "delegations") || strings.Contains(string(raw), "unbonding_entries") || strings.Contains(string(raw), "staking_rewards") {
		t.Fatalf("empty staking fields must be omitted: %s", raw)
	}
	var loaded ChainState
	if err := json.Unmarshal([]byte(`{"chain_id":"0ai-staking-test","base_denom":"u0aig"}`), &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Delegations == nil || loaded.StakingRewards == nil {
		t.Fatal("legacy state.json must load with initialized staking maps")
	}

	home := t.TempDir()
	val, err := GenerateKeyPair("val")
	if err != nil {
		t.Fatal(err)
	}
	delegator, err := GenerateKeyPair("delegator")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", "0ai-staking-replay", 10_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	gen.Accounts = append(gen.Accounts, GenesisAccount{Address: delegator.Address, Balance: 5_000_000})
	if _, _, _, err := InitStore(home, gen, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	submit := func(kp KeyPair, typ string, payload any, fee uint64) {
		t.Helper()
		nonce := node.StateSnapshot().Accounts[kp.Address].Nonce
		tx, err := NewSignedTx(gen.ChainID, typ, nonce, fee, payload, kp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := node.SubmitTx(tx); err != nil {
			t.Fatalf("submit %s: %v", typ, err)
		}
	}
	submit(delegator, TxTypeDelegate, DelegatePayload{Validator: "val-1", Amount: 100_000}, 11)
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	submit(delegator, TxTypeUndelegate, UndelegatePayload{Validator: "val-1", Amount: 40_000}, 3)
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < int(DefaultUnbondingPeriodBlocks); i++ {
		if _, err := node.ProduceBlock(true); err != nil {
			t.Fatalf("empty block: %v", err)
		}
	}
	if len(node.StateSnapshot().UnbondingEntries) != 0 {
		t.Fatalf("unbonding did not mature across empty blocks: %+v", node.StateSnapshot().UnbondingEntries)
	}
	if node.StateSnapshot().StakingRewards[delegator.Address] == 0 {
		t.Fatal("expected accrued delegator rewards")
	}
	submit(delegator, TxTypeClaimRewards, map[string]any{}, 1)
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyChain(home)
	if err != nil || !report.Valid {
		t.Fatalf("verify chain: %v %+v", err, report)
	}
	reopened, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := node.StateSnapshot().StateRoot()
	b, _ := reopened.StateSnapshot().StateRoot()
	if a != b {
		t.Fatalf("replay state root mismatch %s vs %s", a, b)
	}
}

func TestStakingRPCEndpoints(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val")
	if err != nil {
		t.Fatal(err)
	}
	delegator, err := GenerateKeyPair("delegator")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", "0ai-staking-rpc", 10_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	gen.Accounts = append(gen.Accounts, GenesisAccount{Address: delegator.Address, Balance: 5_000_000})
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
	if body := get("/staking/delegations"); !strings.Contains(body, `"delegations": []`) {
		t.Fatalf("empty delegations must be []: %s", body)
	}
	if body := get("/staking/unbonding"); !strings.Contains(body, `"unbonding": []`) {
		t.Fatalf("empty unbonding must be []: %s", body)
	}
	if body := get("/staking/rewards"); !strings.Contains(body, `"rewards": []`) {
		t.Fatalf("empty rewards must be []: %s", body)
	}

	nonce := uint64(0)
	submit := func(kp KeyPair, typ string, payload any, fee uint64) {
		t.Helper()
		n := node.StateSnapshot().Accounts[kp.Address].Nonce
		tx, err := NewSignedTx(gen.ChainID, typ, n, fee, payload, kp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := node.SubmitTx(tx); err != nil {
			t.Fatalf("submit %s: %v", typ, err)
		}
		nonce++
	}
	submit(delegator, TxTypeDelegate, DelegatePayload{Validator: "val-1", Amount: 50_000}, 20)
	submit(val, TxTypeDelegate, DelegatePayload{Validator: "val-1", Amount: 10_000}, 20)
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	submit(delegator, TxTypeUndelegate, UndelegatePayload{Validator: "val-1", Amount: 5_000}, 2)
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}

	var dels struct {
		Delegations []Delegation `json:"delegations"`
	}
	if err := json.Unmarshal([]byte(get("/staking/delegations")), &dels); err != nil {
		t.Fatal(err)
	}
	if len(dels.Delegations) != 2 {
		t.Fatalf("delegations %+v", dels.Delegations)
	}
	if err := json.Unmarshal([]byte(get("/staking/delegations?delegator="+delegator.Address)), &dels); err != nil {
		t.Fatal(err)
	}
	if len(dels.Delegations) != 1 || dels.Delegations[0].Delegator != delegator.Address {
		t.Fatalf("delegator filter %+v", dels.Delegations)
	}
	if err := json.Unmarshal([]byte(get("/staking/delegations?validator="+val.Address)), &dels); err != nil {
		t.Fatal(err)
	}
	if len(dels.Delegations) != 2 {
		t.Fatalf("validator address filter %+v", dels.Delegations)
	}

	var unb struct {
		Unbonding []UnbondingEntry `json:"unbonding"`
	}
	if err := json.Unmarshal([]byte(get("/staking/unbonding?delegator="+delegator.Address)), &unb); err != nil {
		t.Fatal(err)
	}
	if len(unb.Unbonding) != 1 || unb.Unbonding[0].Amount != 5_000 {
		t.Fatalf("unbonding %+v", unb.Unbonding)
	}

	var rew struct {
		Rewards      []StakingReward `json:"rewards"`
		TotalAccrued uint64          `json:"total_accrued"`
	}
	if err := json.Unmarshal([]byte(get("/staking/rewards")), &rew); err != nil {
		t.Fatal(err)
	}
	if len(rew.Rewards) == 0 || rew.TotalAccrued == 0 {
		t.Fatalf("expected rewards %+v", rew)
	}
	if err := json.Unmarshal([]byte(get("/staking/rewards?address="+delegator.Address)), &rew); err != nil {
		t.Fatal(err)
	}
	if len(rew.Rewards) != 1 || rew.Rewards[0].Address != delegator.Address || rew.TotalAccrued != rew.Rewards[0].Amount {
		t.Fatalf("reward filter %+v", rew)
	}
	_ = nonce
}
