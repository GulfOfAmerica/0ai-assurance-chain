package chain

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type policyFixture struct {
	state     *ChainState
	validator KeyPair
	outsider  KeyPair
}

func newPolicyFixture(t *testing.T) *policyFixture {
	t.Helper()
	val, err := GenerateKeyPair("validator")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := GenerateKeyPair("outsider")
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStateFromGenesis(GenesisConfig{
		ChainID: "0ai-policy-test", BaseDenom: DefaultBaseDenom, DisplayDenom: DefaultDisplayDenom,
		Accounts: []GenesisAccount{
			{Address: TreasuryAddress, Balance: 1_000_000},
			{Address: val.Address, Balance: 1_000_000_000},
			{Address: outsider.Address, Balance: 1_000_000_000},
		},
		Validators: []Validator{{
			ID: "val-1", Moniker: "validator-1", Address: val.Address, PubKey: val.PubKeyHex(),
			VotingPower: 20, SelfBond: DefaultMinSelfBond, Active: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &policyFixture{state: st, validator: val, outsider: outsider}
}

func (f *policyFixture) apply(t *testing.T, kp KeyPair, payload any, height uint64) error {
	t.Helper()
	nonce := f.state.Accounts[kp.Address].Nonce
	tx, err := NewSignedTx(f.state.ChainID, TxTypePolicySet, nonce, 0, payload, kp)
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

func boolPtr(b bool) *bool { return &b }

func violationCodes(e PolicyEvaluation) []string {
	out := make([]string, 0, len(e.Violations))
	for _, v := range e.Violations {
		out = append(out, v.PolicyID+":"+v.Code)
	}
	return out
}

func TestPolicySetValidatorAuthAndValidation(t *testing.T) {
	f := newPolicyFixture(t)
	if err := f.apply(t, f.outsider, PolicySetPayload{PolicyID: "p1", Name: "P1", ServiceID: "*"}, 1); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("non-validator policy_set must be rejected, got %v", err)
	}
	if len(f.state.Policies) != 0 {
		t.Fatal("rejected policy_set must not mutate state")
	}

	// Jailed validators cannot set policies.
	f.state.Validators["val-1"].Jailed = true
	if err := f.apply(t, f.validator, PolicySetPayload{PolicyID: "p1", Name: "P1", ServiceID: "*"}, 1); err == nil {
		t.Fatal("jailed validator policy_set must be rejected")
	}
	f.state.Validators["val-1"].Jailed = false

	for _, bad := range []PolicySetPayload{
		{PolicyID: "", Name: "n", ServiceID: "*"},
		{PolicyID: "p", Name: " ", ServiceID: "*"},
		{PolicyID: "p", Name: "n", ServiceID: ""},
	} {
		if err := f.apply(t, f.validator, bad, 1); err == nil {
			t.Fatalf("invalid payload %+v must be rejected", bad)
		}
	}

	if err := f.apply(t, f.validator, PolicySetPayload{
		PolicyID: " p-attest ", Name: "Require attestation", ServiceID: "svc-a",
		RequirePassedAttestation: true, BlockOnCriticalCVD: true, MaxOpenFindings: 3,
	}, 4); err != nil {
		t.Fatalf("validator policy_set: %v", err)
	}
	got := f.state.Policies["p-attest"]
	if got.PolicyID != "p-attest" || got.ServiceID != "svc-a" || !got.Enabled || !got.RequirePassedAttestation ||
		!got.BlockOnCriticalCVD || got.MaxOpenFindings != 3 || got.UpdatedBy != f.validator.Address || got.UpdatedHeight != 4 {
		t.Fatalf("unexpected stored policy %+v", got)
	}

	// Upsert with enabled=false.
	if err := f.apply(t, f.validator, PolicySetPayload{PolicyID: "p-attest", Name: "Renamed", ServiceID: "*", Enabled: boolPtr(false)}, 5); err != nil {
		t.Fatal(err)
	}
	got = f.state.Policies["p-attest"]
	if len(f.state.Policies) != 1 || got.Name != "Renamed" || got.ServiceID != "*" || got.Enabled || got.UpdatedHeight != 5 {
		t.Fatalf("upsert failed %+v", got)
	}
}

func TestPolicyEvaluationWildcardAndServiceSpecific(t *testing.T) {
	f := newPolicyFixture(t)
	must := func(p PolicySetPayload, h uint64) {
		t.Helper()
		if err := f.apply(t, f.validator, p, h); err != nil {
			t.Fatal(err)
		}
	}
	must(PolicySetPayload{PolicyID: "b-wild-critical", Name: "No critical", ServiceID: "*", BlockOnCriticalCVD: true}, 1)
	must(PolicySetPayload{PolicyID: "a-svc-attest", Name: "Attest svc-a", ServiceID: "svc-a", RequirePassedAttestation: true}, 1)
	must(PolicySetPayload{PolicyID: "c-svc-b-high", Name: "No high svc-b", ServiceID: "svc-b", BlockOnHighCVD: true, MaxOpenFindings: 1}, 1)
	must(PolicySetPayload{PolicyID: "d-disabled", Name: "Disabled", ServiceID: "*", RequirePassedAttestation: true, Enabled: boolPtr(false)}, 1)
	must(PolicySetPayload{PolicyID: "e-other", Name: "Other service", ServiceID: "svc-z", RequirePassedAttestation: true}, 1)

	// Empty evaluation: slices are never nil.
	empty := (&ChainState{}).EvaluateServicePolicy("svc-a")
	raw, _ := json.Marshal(empty)
	if !empty.Compliant || string(raw) != `{"service_id":"svc-a","compliant":true,"checked_policies":[],"violations":[]}` {
		t.Fatalf("empty evaluation must be compliant with [] slices: %s", raw)
	}

	ev := f.state.EvaluateServicePolicy("svc-a")
	if strings.Join(ev.CheckedPolicies, ",") != "a-svc-attest,b-wild-critical" {
		t.Fatalf("svc-a checked policies %v", ev.CheckedPolicies)
	}
	if ev.Compliant || strings.Join(violationCodes(ev), ",") != "a-svc-attest:"+PolicyViolationMissingPassedAttestation {
		t.Fatalf("svc-a expected missing attestation, got %+v", ev)
	}

	// Finalized passing attestation satisfies the requirement; pending does not.
	f.state.Attestations["att-1"] = &Attestation{ID: "att-1", ServiceID: "svc-a", Verdict: VerdictPass, Status: AttestationStatusPending}
	if f.state.EvaluateServicePolicy("svc-a").Compliant {
		t.Fatal("pending attestation must not satisfy require_passed_attestation")
	}
	f.state.Attestations["att-1"].Status = AttestationStatusFinalized
	if ev := f.state.EvaluateServicePolicy("svc-a"); !ev.Compliant || len(ev.Violations) != 0 {
		t.Fatalf("svc-a should be compliant after finalized pass: %+v", ev)
	}
	f.state.Attestations["att-2"] = &Attestation{ID: "att-2", ServiceID: "svc-b", Verdict: VerdictFail, Status: AttestationStatusFinalized}

	// Findings: open critical on svc-a, open high + open medium on svc-b, patched critical ignored.
	f.state.SecurityFindings["f-crit"] = SecurityFinding{FindingID: "f-crit", ServiceID: "svc-a", Severity: SeverityCritical, Status: FindingStatusTriaged}
	f.state.SecurityFindings["f-patched"] = SecurityFinding{FindingID: "f-patched", ServiceID: "svc-a", Severity: SeverityCritical, Status: FindingStatusPatched}
	f.state.SecurityFindings["f-high"] = SecurityFinding{FindingID: "f-high", ServiceID: "svc-b", Severity: SeverityHigh, Status: FindingStatusReported}
	f.state.SecurityFindings["f-med"] = SecurityFinding{FindingID: "f-med", ServiceID: "svc-b", Severity: SeverityMedium, Status: FindingStatusDisputed}
	f.state.SecurityFindings["f-verified"] = SecurityFinding{FindingID: "f-verified", ServiceID: "svc-b", Severity: SeverityHigh, Status: FindingStatusVerified}

	ev = f.state.EvaluateServicePolicy("svc-a")
	if ev.Compliant || strings.Join(violationCodes(ev), ",") != "b-wild-critical:"+PolicyViolationOpenCriticalCVD {
		t.Fatalf("svc-a critical violation expected, got %v", violationCodes(ev))
	}
	if strings.Join(ev.Violations[0].FindingIDs, ",") != "f-crit" {
		t.Fatalf("critical finding ids %v", ev.Violations[0].FindingIDs)
	}

	ev = f.state.EvaluateServicePolicy("svc-b")
	if strings.Join(ev.CheckedPolicies, ",") != "b-wild-critical,c-svc-b-high" {
		t.Fatalf("svc-b checked policies %v", ev.CheckedPolicies)
	}
	if ev.Compliant || strings.Join(violationCodes(ev), ",") != "c-svc-b-high:"+PolicyViolationOpenHighCVD+",c-svc-b-high:"+PolicyViolationMaxOpenFindingsExceeded {
		t.Fatalf("svc-b violations %v", violationCodes(ev))
	}
	if strings.Join(ev.Violations[1].FindingIDs, ",") != "f-high,f-med" {
		t.Fatalf("open finding ids %v", ev.Violations[1].FindingIDs)
	}

	// Unknown service: only wildcard policies apply.
	ev = f.state.EvaluateServicePolicy("svc-unknown")
	if !ev.Compliant || strings.Join(ev.CheckedPolicies, ",") != "b-wild-critical" {
		t.Fatalf("unknown service evaluation %+v", ev)
	}

	// Determinism across clones.
	a, _ := json.Marshal(f.state.EvaluateServicePolicy("svc-b"))
	b, _ := json.Marshal(f.state.Clone().EvaluateServicePolicy("svc-b"))
	if string(a) != string(b) {
		t.Fatal("evaluation differs after clone")
	}
}

func TestPolicyStateRootBackwardCompatibility(t *testing.T) {
	f := newPolicyFixture(t)
	root, err := f.state.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	f.state.Policies = nil
	nilRoot, err := f.state.StateRoot()
	if err != nil || nilRoot != root {
		t.Fatal("empty policies changed the state root")
	}
	raw, _ := json.Marshal(f.state)
	if strings.Contains(string(raw), "policies") {
		t.Fatalf("empty policies must be omitted: %s", raw)
	}
	var loaded ChainState
	if err := json.Unmarshal([]byte(`{"chain_id":"0ai-policy-test","base_denom":"u0aig"}`), &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Policies == nil {
		t.Fatal("legacy state.json must load with initialized policies map")
	}
	if err := f.apply(t, f.validator, PolicySetPayload{PolicyID: "p1", Name: "P1", ServiceID: "*"}, 1); err != nil {
		t.Fatal(err)
	}
	withRoot, err := f.state.StateRoot()
	if err != nil || withRoot == root {
		t.Fatal("non-empty policies must be committed to the state root")
	}
	clone := f.state.Clone()
	clone.Policies["p1"] = AssurancePolicy{PolicyID: "p1", Name: "changed"}
	if f.state.Policies["p1"].Name != "P1" {
		t.Fatal("clone shares policies map")
	}
}

func policyHTTPGet(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestPolicyRPCEndpoints(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", "0ai-policy-rpc", 10_000_000_000)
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

	if code, body := policyHTTPGet(t, srv.URL+"/policies"); code != 200 || !strings.Contains(body, `"policies": []`) {
		t.Fatalf("empty policies must be []: %d %s", code, body)
	}
	if code, body := policyHTTPGet(t, srv.URL+"/policies/evaluate"); code != 400 {
		t.Fatalf("missing service_id must be 400: %d %s", code, body)
	}
	if code, body := policyHTTPGet(t, srv.URL+"/policies/evaluate?service_id=svc-a"); code != 200 || !strings.Contains(body, `"violations": []`) || !strings.Contains(body, `"compliant": true`) {
		t.Fatalf("empty evaluation: %d %s", code, body)
	}

	for i, p := range []PolicySetPayload{
		{PolicyID: "p-b", Name: "B", ServiceID: "svc-a", RequirePassedAttestation: true},
		{PolicyID: "p-a", Name: "A", ServiceID: "*", BlockOnCriticalCVD: true},
	} {
		tx, err := NewSignedTx(gen.ChainID, TxTypePolicySet, uint64(i), 1, p, val)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := node.SubmitTx(tx); err != nil {
			t.Fatalf("submit: %v", err)
		}
	}
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Policies []AssurancePolicy `json:"policies"`
	}
	code, body := policyHTTPGet(t, srv.URL+"/policies")
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Policies) != 2 || list.Policies[0].PolicyID != "p-a" || list.Policies[1].PolicyID != "p-b" {
		t.Fatalf("policies list: %d %s", code, body)
	}
	var ev PolicyEvaluation
	code, body = policyHTTPGet(t, srv.URL+"/policies/evaluate?service_id=svc-a")
	if code != 200 || json.Unmarshal([]byte(body), &ev) != nil {
		t.Fatalf("evaluate: %d %s", code, body)
	}
	if ev.Compliant || strings.Join(ev.CheckedPolicies, ",") != "p-a,p-b" || len(ev.Violations) != 1 || ev.Violations[0].Code != PolicyViolationMissingPassedAttestation {
		t.Fatalf("unexpected evaluation %+v", ev)
	}
	report, err := VerifyChain(home)
	if err != nil || !report.Valid {
		t.Fatalf("chain with policy_set must verify: %v %+v", err, report)
	}
}
