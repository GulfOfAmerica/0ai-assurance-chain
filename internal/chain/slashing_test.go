package chain

import (
	"encoding/json"
	"strings"
	"testing"
)

type slashFixture struct {
	state *ChainState
	vals  []KeyPair
	ids   []string
}

func newSlashFixture(t *testing.T, n int) *slashFixture {
	t.Helper()
	f := &slashFixture{}
	accounts := []GenesisAccount{{Address: TreasuryAddress, Balance: 1_000_000_000}}
	validators := []Validator{}
	for i := 0; i < n; i++ {
		kp, err := GenerateKeyPair("slash-val")
		if err != nil {
			t.Fatal(err)
		}
		id := "val-" + string(rune('1'+i))
		f.vals = append(f.vals, kp)
		f.ids = append(f.ids, id)
		accounts = append(accounts, GenesisAccount{Address: kp.Address, Balance: 5_000_000_000})
		validators = append(validators, Validator{
			ID: id, Moniker: id, Address: kp.Address, PubKey: kp.PubKeyHex(),
			VotingPower: 10, SelfBond: 1_000_000_000, Active: true,
		})
	}
	st, err := NewStateFromGenesis(GenesisConfig{
		ChainID: "0ai-slash-test", BaseDenom: DefaultBaseDenom, DisplayDenom: DefaultDisplayDenom,
		ProposalBond: DefaultProposalBond, MinSelfBond: DefaultMinSelfBond, MinAuditorBond: DefaultMinAuditorBond,
		Accounts: accounts, Validators: validators,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.state = st
	return f
}

func (f *slashFixture) apply(t *testing.T, kp KeyPair, txType string, payload any, height uint64) error {
	t.Helper()
	nonce := f.state.Accounts[kp.Address].Nonce
	tx, err := NewSignedTx(f.state.ChainID, txType, nonce, 0, payload, kp)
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

func signEvidence(t *testing.T, kp KeyPair, chainID, kind string, height uint64, round int, hash string) string {
	t.Helper()
	msg, err := EvidenceSignBytes(chainID, kind, height, round, hash)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignBytes(kp.PrivateKey, msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func doubleSignPayload(t *testing.T, kp KeyPair, chainID, id, kind string, height uint64, hashA, hashB string) SubmitEvidencePayload {
	t.Helper()
	return SubmitEvidencePayload{
		EvidenceID: id,
		Validator:  kp.Address,
		Height:     height,
		Kind:       kind,
		BlockHashA: hashA,
		SignatureA: signEvidence(t, kp, chainID, kind, height, 0, hashA),
		BlockHashB: hashB,
		SignatureB: signEvidence(t, kp, chainID, kind, height, 0, hashB),
	}
}

func validatorByID(t *testing.T, st *ChainState, id string) *Validator {
	t.Helper()
	v, ok := st.Validators[id]
	if !ok {
		t.Fatalf("missing validator %s", id)
	}
	return v
}

func TestValidDoubleSignSlashesJailsAndRejectsDuplicate(t *testing.T) {
	f := newSlashFixture(t, 3)
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	treasuryBefore := f.state.Accounts[TreasuryAddress].Balance
	powerBefore := TotalVotingPower(f.state.Validators)
	bondBefore := validatorByID(t, f.state, "val-2").SelfBond

	p := doubleSignPayload(t, f.vals[1], f.state.ChainID, "ev-1", EvidenceKindDoublePrecommit, 4, hashA, hashB)
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, p, 5); err != nil {
		t.Fatalf("valid evidence rejected: %v", err)
	}
	v := validatorByID(t, f.state, "val-2")
	wantSlash := bondBefore / 10
	if v.SelfBond != bondBefore-wantSlash {
		t.Fatalf("self bond = %d, want %d", v.SelfBond, bondBefore-wantSlash)
	}
	if got := f.state.Accounts[TreasuryAddress].Balance; got != treasuryBefore+wantSlash {
		t.Fatalf("treasury = %d, want %d", got, treasuryBefore+wantSlash)
	}
	if !v.Jailed || v.Active {
		t.Fatalf("validator should be jailed and inactive: %+v", v)
	}
	if v.SlashCount != 1 {
		t.Fatalf("slash count = %d", v.SlashCount)
	}
	if v.JailedUntilHeight != f.state.Height+JailDurationBlocks {
		t.Fatalf("jailed until %d, state height %d", v.JailedUntilHeight, f.state.Height)
	}
	if got := TotalVotingPower(f.state.Validators); got != powerBefore-v.VotingPower {
		t.Fatalf("voting power %d, want %d", got, powerBefore-v.VotingPower)
	}
	ev := f.state.SlashingEvidence["ev-1"]
	if ev.SlashedAmount != wantSlash || ev.SubmittedBy != f.vals[0].Address || ev.RecordedHeight != 5 {
		t.Fatalf("unexpected evidence record: %+v", ev)
	}

	dupID := p
	dupID.EvidenceID = "ev-1"
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, dupID, 6); err == nil {
		t.Fatal("duplicate evidence_id accepted")
	}
	dupSign := p
	dupSign.EvidenceID = "ev-other-id"
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, dupSign, 6); err == nil {
		t.Fatal("same double-sign slashed twice under a new evidence_id")
	}
	if validatorByID(t, f.state, "val-2").SlashCount != 1 {
		t.Fatal("duplicate evidence changed slash count")
	}

	header := doubleSignPayload(t, f.vals[1], f.state.ChainID, "ev-header", EvidenceKindDoubleHeader, 4, hashA, hashB)
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, header, 6); err != nil {
		t.Fatalf("distinct kind at same height rejected: %v", err)
	}
}

func TestInvalidEvidenceRejected(t *testing.T) {
	f := newSlashFixture(t, 3)
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)

	same := doubleSignPayload(t, f.vals[1], f.state.ChainID, "ev-same", EvidenceKindDoublePrecommit, 2, hashA, hashA)
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, same, 3); err == nil {
		t.Fatal("identical block hashes accepted")
	}

	forged := doubleSignPayload(t, f.vals[1], f.state.ChainID, "ev-forged", EvidenceKindDoublePrecommit, 2, hashA, hashB)
	forged.SignatureB = strings.Repeat("ab", 64)
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, forged, 3); err == nil {
		t.Fatal("forged signature accepted")
	}

	wrong := doubleSignPayload(t, f.vals[2], f.state.ChainID, "ev-wrong", EvidenceKindDoubleHeader, 2, hashA, hashB)
	wrong.Validator = f.vals[1].Address
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, wrong, 3); err == nil {
		t.Fatal("signatures from the wrong validator key accepted")
	}

	missing := doubleSignPayload(t, f.vals[1], f.state.ChainID, "ev-missing", EvidenceKindDoublePrecommit, 2, hashA, hashB)
	outsider, err := GenerateKeyPair("outsider")
	if err != nil {
		t.Fatal(err)
	}
	missing.Validator = outsider.Address
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, missing, 3); err == nil {
		t.Fatal("evidence against unknown validator accepted")
	}
	if len(f.state.SlashingEvidence) != 0 {
		t.Fatal("invalid evidence was recorded")
	}
}

func TestLastValidatorProtection(t *testing.T) {
	f := newSlashFixture(t, 1)
	p := doubleSignPayload(t, f.vals[0], f.state.ChainID, "ev-last", EvidenceKindDoublePrecommit, 1, strings.Repeat("c", 64), strings.Repeat("d", 64))
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, p, 2); err == nil {
		t.Fatal("slashing the last active validator was accepted")
	}
	if validatorByID(t, f.state, "val-1").Jailed {
		t.Fatal("last validator was jailed")
	}
}

func TestUnjailCooldownAndRestore(t *testing.T) {
	f := newSlashFixture(t, 2)
	p := doubleSignPayload(t, f.vals[1], f.state.ChainID, "ev-unjail", EvidenceKindDoubleHeader, 3, strings.Repeat("1", 64), strings.Repeat("2", 64))
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, p, 1); err != nil {
		t.Fatal(err)
	}
	v := validatorByID(t, f.state, "val-2")
	if !v.Jailed {
		t.Fatal("expected jailed")
	}
	until := v.JailedUntilHeight

	if err := f.apply(t, f.vals[1], TxTypeUnjailValidator, map[string]any{}, 2); err == nil {
		t.Fatal("premature unjail accepted")
	}
	if err := f.apply(t, f.vals[0], TxTypeUnjailValidator, map[string]any{}, until+1); err == nil {
		t.Fatal("unjail by a different sender accepted")
	}

	f.state.Height = until
	if err := f.apply(t, f.vals[1], TxTypeUnjailValidator, map[string]any{}, until+1); err != nil {
		t.Fatalf("unjail after cooldown rejected: %v", err)
	}
	v = validatorByID(t, f.state, "val-2")
	if v.Jailed || !v.Active || v.JailedUntilHeight != 0 {
		t.Fatalf("unjail did not restore validator: %+v", v)
	}
	if v.SlashCount != 1 {
		t.Fatalf("slash count should be retained, got %d", v.SlashCount)
	}
	found := false
	for _, active := range ActiveValidators(f.state.Validators) {
		if active.ID == "val-2" {
			found = true
		}
	}
	if !found {
		t.Fatal("unjailed validator missing from active set")
	}
}

func TestSlashingStateRootCompatibilityWhenEmpty(t *testing.T) {
	f := newSlashFixture(t, 2)
	rootBefore, err := f.state.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(f.state)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "slashing_evidence") || strings.Contains(string(raw), "jailed") || strings.Contains(string(raw), "slash_count") {
		t.Fatalf("empty slashing fields leaked into state json: %s", raw)
	}
	var legacy ChainState
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.SlashingEvidence == nil {
		t.Fatal("load must initialize slashing evidence map")
	}
	rootAfter, err := legacy.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if rootBefore != rootAfter {
		t.Fatalf("state root changed: %s vs %s", rootBefore, rootAfter)
	}
	report := legacy.SlashingReport()
	if report.Evidence == nil || report.JailedValidators == nil {
		t.Fatal("slashing report slices must not be nil")
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"evidence":[]`) || !strings.Contains(string(encoded), `"jailed_validators":[]`) {
		t.Fatalf("empty report must encode empty arrays: %s", encoded)
	}
}

func TestJailedValidatorCannotSelfActivateViaUpdate(t *testing.T) {
	f := newSlashFixture(t, 2)
	p := doubleSignPayload(t, f.vals[1], f.state.ChainID, "ev-upd", EvidenceKindDoublePrecommit, 2, strings.Repeat("3", 64), strings.Repeat("4", 64))
	if err := f.apply(t, f.vals[0], TxTypeSubmitEvidence, p, 3); err != nil {
		t.Fatal(err)
	}
	upd := ValidatorUpdatePayload{ValidatorID: "val-2", Moniker: "val-2", VotingPower: 10, SelfBond: validatorByID(t, f.state, "val-2").SelfBond, Active: true}
	if err := f.apply(t, f.vals[1], TxTypeValidatorUpdate, upd, 4); err != nil {
		t.Fatalf("validator update rejected: %v", err)
	}
	v := validatorByID(t, f.state, "val-2")
	if !v.Jailed || v.Active {
		t.Fatalf("validator_update cleared jail: %+v", v)
	}
}
