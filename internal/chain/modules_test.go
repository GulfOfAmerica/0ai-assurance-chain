package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInspectModulesAndInvariants(t *testing.T) {
	f := newPolicyFixture(t)

	mods := InspectModules(f.state)
	if len(mods) != 9 {
		t.Fatalf("expected 9 formal modules, got %d", len(mods))
	}
	expectedNames := []string{"bank", "staking", "governance", "registry", "attestation", "security", "multisig", "policy", "slashing"}
	for i, name := range expectedNames {
		if mods[i].Name != name {
			t.Fatalf("module[%d] = %q, want %q", i, mods[i].Name, name)
		}
		if len(mods[i].TxTypes) == 0 {
			t.Fatalf("module %q has no tx types", name)
		}
	}

	report := CheckInvariants(f.state)
	if !report.Healthy {
		t.Fatalf("expected healthy invariants on fresh state, got %+v", report)
	}
	if len(report.Checks) != 6 {
		t.Fatalf("expected 6 invariant checks, got %d", len(report.Checks))
	}

	// Break bank invariant
	badBank := f.state.Clone()
	badBank.Accounts["not-an-address"] = &Account{Address: "not-an-address", Balance: 10}
	if r := CheckInvariants(badBank); r.Healthy {
		t.Fatal("expected bank invariant failure for invalid address")
	}

	// Break staking invariant (dangling validator)
	badStake := f.state.Clone()
	badStake.Delegations = map[string]Delegation{
		"d1": {Delegator: f.validator.Address, Validator: "val-missing", Amount: 100},
	}
	if r := CheckInvariants(badStake); r.Healthy {
		t.Fatal("expected staking invariant failure for missing validator")
	}

	// Break multisig invariant (bad threshold)
	badMS := f.state.Clone()
	badMS.MultisigAccounts = map[string]MultisigAccount{
		"ms-1": {MultisigID: "ms-1", Address: DeriveMultisigAddress("ms-1"), Owners: []string{f.validator.Address}, Threshold: 3},
	}
	if r := CheckInvariants(badMS); r.Healthy {
		t.Fatal("expected multisig invariant failure for threshold > owners")
	}

	// Break governance invariant
	badGov := f.state.Clone()
	badGov.Proposals[1] = &Proposal{ID: 1, Title: "", Status: "bogus"}
	if r := CheckInvariants(badGov); r.Healthy {
		t.Fatal("expected governance invariant failure")
	}

	// Break security invariant
	badSec := f.state.Clone()
	badSec.SecurityFindings = map[string]SecurityFinding{
		"f1": {FindingID: "f1", Severity: "ultra", ReportDigest: ""},
	}
	if r := CheckInvariants(badSec); r.Healthy {
		t.Fatal("expected security invariant failure")
	}

	// Break policy invariant
	badPol := f.state.Clone()
	badPol.Policies = map[string]AssurancePolicy{
		"p1": {PolicyID: "", Name: "", ServiceID: ""},
	}
	if r := CheckInvariants(badPol); r.Healthy {
		t.Fatal("expected policy invariant failure")
	}
}

func TestModuleHTTPEndpoints(t *testing.T) {
	node := checkpointTestNode(t, 1)
	handler := node.HTTPHandler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/modules", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /modules status = %d", rec.Code)
	}
	var modResp struct {
		Modules []ModuleDescriptor `json:"modules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &modResp); err != nil {
		t.Fatal(err)
	}
	if len(modResp.Modules) != 9 {
		t.Fatalf("expected 9 modules from RPC, got %d", len(modResp.Modules))
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/modules/invariants", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /modules/invariants status = %d", rec2.Code)
	}
	var inv InvariantReport
	if err := json.Unmarshal(rec2.Body.Bytes(), &inv); err != nil {
		t.Fatal(err)
	}
	if !inv.Healthy || inv.CheckedAtHeight != 1 {
		t.Fatalf("unexpected invariant report: %+v", inv)
	}
}
