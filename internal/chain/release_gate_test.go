package chain

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// gateFixture drives a single-validator node through service, release, scope, and finding setup.
type gateFixture struct {
	t       *testing.T
	node    *Node
	home    string
	chainID string
	owner   KeyPair
	auditor KeyPair
	nonces  map[string]uint64
}

func newGateFixture(t *testing.T, chainID string) *gateFixture {
	t.Helper()
	node, home, owner := newSecurityTestNode(t, chainID)
	auditor, err := GenerateKeyPair("auditor")
	if err != nil {
		t.Fatal(err)
	}
	f := &gateFixture{t: t, node: node, home: home, chainID: chainID, owner: owner, auditor: auditor, nonces: map[string]uint64{}}
	f.commit(owner, TxTypeTransfer, TransferPayload{To: auditor.Address, Amount: 1_000_000_000})
	return f
}

func (f *gateFixture) commit(kp KeyPair, txType string, payload any) {
	f.t.Helper()
	tx := mustTx(f.t, f.chainID, txType, f.nonces[kp.Address], 0, payload, kp)
	submitAndCommit(f.t, f.node, tx)
	f.nonces[kp.Address]++
}

func (f *gateFixture) trySubmit(kp KeyPair, txType string, payload any) error {
	f.t.Helper()
	tx := mustTx(f.t, f.chainID, txType, f.nonces[kp.Address], 0, payload, kp)
	_, err := f.node.SubmitTx(tx)
	return err
}

// attestedRelease registers a pending release with a finalized passing attestation.
func (f *gateFixture) attestedRelease(serviceID, version, digest, attID string) {
	f.t.Helper()
	f.commit(f.owner, TxTypeProposeRelease, ProposeReleasePayload{ServiceID: serviceID, Version: version, ArtifactDigest: digest})
	f.commit(f.auditor, TxTypeAttestationSubmit, AttestationSubmitPayload{
		AttestationID: attID, ServiceID: serviceID, ReleaseVersion: version, ArtifactDigest: digest,
		Verdict: VerdictPass, Bond: 25_000_000,
	})
	for i := uint64(0); i < DefaultAppealWindowBlocks; i++ {
		if _, err := f.node.ProduceBlock(true); err != nil {
			f.t.Fatal(err)
		}
	}
	f.commit(f.auditor, TxTypeFinalizeAttestation, FinalizeAttestationPayload{AttestationID: attID})
	if st := f.node.StateSnapshot().Attestations[attID]; st == nil || st.Status != AttestationStatusFinalized {
		f.t.Fatalf("attestation %s not finalized: %+v", attID, st)
	}
}

func (f *gateFixture) finding(id, scopeID, severity string) {
	f.t.Helper()
	f.commit(f.auditor, TxTypeSubmitFinding, SubmitFindingPayload{
		FindingID: id, ScopeID: scopeID, Severity: severity, Title: "hash-only receipt " + id, ReportDigest: testDigestB,
	})
}

func (f *gateFixture) posture() SecurityPosture {
	f.t.Helper()
	srv := httptest.NewServer(f.node.HTTPHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/security/posture")
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("GET /security/posture status=%d body=%s", resp.StatusCode, body)
	}
	var p SecurityPosture
	if err := json.Unmarshal(body, &p); err != nil {
		f.t.Fatalf("decode posture: %v (%s)", err, body)
	}
	return p
}

func gateFor(t *testing.T, p SecurityPosture, serviceID string) ServiceReleaseGate {
	t.Helper()
	for _, g := range p.ServiceGates {
		if g.ServiceID == serviceID {
			return g
		}
	}
	t.Fatalf("no gate for service %s in %+v", serviceID, p.ServiceGates)
	return ServiceReleaseGate{}
}

func TestReleaseGateBlocksOnUnresolvedCriticalFindings(t *testing.T) {
	f := newGateFixture(t, "0ai-m7-gate")
	f.commit(f.owner, TxTypeRegisterService, RegisterServicePayload{ServiceID: "svc-gate", Name: "Gate Service"})
	f.commit(f.owner, TxTypeRegisterService, RegisterServicePayload{ServiceID: "svc-other", Name: "Other Service"})
	f.commit(f.owner, TxTypeRegisterScope, RegisterScopePayload{
		ScopeID: "scope-gate", ServiceID: "svc-gate", Title: "Gate scope",
		AuthorizedTargets: []string{"repo:example/gate"}, RulesDigest: testDigestA, MaxBountyU0AIG: 1_000,
	})
	f.commit(f.owner, TxTypeRegisterScope, RegisterScopePayload{
		ScopeID: "scope-other", ServiceID: "svc-other", Title: "Other scope",
		AuthorizedTargets: []string{"repo:example/other"}, RulesDigest: testDigestA,
	})
	f.attestedRelease("svc-gate", "v2.0.0", testDigestC, "att-gate-200")

	// Non-critical open findings and a critical finding on another service must not block.
	f.finding("cvd-high", "scope-gate", SeverityHigh)
	f.finding("cvd-medium", "scope-gate", SeverityMedium)
	f.finding("cvd-low", "scope-gate", SeverityLow)
	f.finding("cvd-info", "scope-gate", SeverityInfo)
	f.finding("cvd-other-crit", "scope-other", SeverityCritical)

	p := f.posture()
	if g := gateFor(t, p, "svc-gate"); g.Status != ReleaseGateClear || len(g.BlockingFindings) != 0 {
		t.Fatalf("svc-gate should be clear with only non-critical findings: %+v", g)
	}
	if g := gateFor(t, p, "svc-other"); g.Status != ReleaseGateBlocked || strings.Join(g.BlockingFindings, ",") != "cvd-other-crit" {
		t.Fatalf("svc-other should be blocked by cvd-other-crit: %+v", g)
	}
	if p.ActiveScopes != 2 || p.TotalFindings != 5 || p.OpenCritical != 1 || p.OpenHigh != 1 {
		t.Fatalf("unexpected posture: %+v", p)
	}
	if len(p.ServiceGates) != 2 || p.ServiceGates[0].ServiceID != "svc-gate" || p.ServiceGates[1].ServiceID != "svc-other" {
		t.Fatalf("service gates must be sorted by service_id: %+v", p.ServiceGates)
	}

	// Two critical findings, submitted out of order, must be listed sorted.
	f.finding("cvd-crit-b", "scope-gate", SeverityCritical)
	f.finding("cvd-crit-a", "scope-gate", SeverityCritical)
	f.commit(f.owner, TxTypeUpdateFindingStatus, UpdateFindingStatusPayload{FindingID: "cvd-crit-b", Status: FindingStatusTriaged})

	err := f.trySubmit(f.owner, TxTypeActivateRelease, ActivateReleasePayload{ServiceID: "svc-gate", Version: "v2.0.0"})
	if err == nil {
		t.Fatal("activate_release accepted despite unresolved critical findings")
	}
	want := "cannot activate release for service svc-gate: unresolved critical security finding(s): cvd-crit-a, cvd-crit-b"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("gate error = %q, want substring %q", err.Error(), want)
	}
	if rel := f.node.StateSnapshot().Releases[ReleaseKey("svc-gate", "v2.0.0")]; rel.Status == ReleaseStatusActive {
		t.Fatal("release became active while gate was blocked")
	}

	// Disputed critical findings still block.
	f.commit(f.owner, TxTypeUpdateFindingStatus, UpdateFindingStatusPayload{FindingID: "cvd-crit-a", Status: FindingStatusDisputed})
	if err := f.trySubmit(f.owner, TxTypeActivateRelease, ActivateReleasePayload{ServiceID: "svc-gate", Version: "v2.0.0"}); err == nil || !strings.Contains(err.Error(), "cvd-crit-a, cvd-crit-b") {
		t.Fatalf("disputed critical finding must block, got %v", err)
	}
	if g := gateFor(t, f.posture(), "svc-gate"); g.Status != ReleaseGateBlocked {
		t.Fatalf("expected blocked gate, got %+v", g)
	}

	// Patch one, verify the other (with a bounty): gate clears and activation succeeds.
	f.commit(f.owner, TxTypeUpdateFindingStatus, UpdateFindingStatusPayload{FindingID: "cvd-crit-a", Status: FindingStatusPatched, PatchReleaseVersion: "v2.0.0"})
	if err := f.trySubmit(f.owner, TxTypeActivateRelease, ActivateReleasePayload{ServiceID: "svc-gate", Version: "v2.0.0"}); err == nil || !strings.Contains(err.Error(), "unresolved critical security finding(s): cvd-crit-b") {
		t.Fatalf("remaining triaged critical finding must block, got %v", err)
	}
	f.commit(f.owner, TxTypeUpdateFindingStatus, UpdateFindingStatusPayload{FindingID: "cvd-crit-b", Status: FindingStatusVerified, BountyU0AIG: 250})

	p = f.posture()
	if g := gateFor(t, p, "svc-gate"); g.Status != ReleaseGateClear || len(g.BlockingFindings) != 0 || g.BlockingFindings == nil {
		t.Fatalf("svc-gate should be clear with empty (non-null) blocking list: %+v", g)
	}
	if p.OpenCritical != 1 || p.OpenHigh != 1 || p.TotalBountiesPaidU0AIG != 250 || p.TotalFindings != 7 {
		t.Fatalf("unexpected posture after remediation: %+v", p)
	}

	f.commit(f.owner, TxTypeActivateRelease, ActivateReleasePayload{ServiceID: "svc-gate", Version: "v2.0.0"})
	if rel := f.node.StateSnapshot().Releases[ReleaseKey("svc-gate", "v2.0.0")]; rel.Status != ReleaseStatusActive || rel.AttestationID != "att-gate-200" {
		t.Fatalf("release should activate once critical findings are resolved: %+v", rel)
	}

	report, err := VerifyChain(f.home)
	if err != nil || !report.Valid {
		t.Fatalf("VerifyChain: %v %+v", err, report)
	}
	before, _ := f.node.StateSnapshot().StateRoot()
	reopened, err := OpenNode(f.home)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := reopened.StateSnapshot().StateRoot()
	if before != after {
		t.Fatalf("state root changed on replay: %s vs %s", before, after)
	}
}

func TestReleaseGateDoesNotAlterStateRootOfExistingState(t *testing.T) {
	node, home, _ := newSecurityTestNode(t, "0ai-m7-compat")
	root, err := node.StateSnapshot().StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	again, err := reopened.StateSnapshot().StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if root != again {
		t.Fatalf("state root changed across reopen: %s vs %s", root, again)
	}
	p := reopened.StateSnapshot().ComputeSecurityPosture()
	if p.ServiceGates == nil || len(p.ServiceGates) != 0 || p.TotalFindings != 0 {
		t.Fatalf("empty posture should have empty non-null gates: %+v", p)
	}
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `"service_gates":[]`) {
		t.Fatalf("service_gates must serialize as []: %s", raw)
	}

	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/security/posture", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /security/posture status=%d, want 405", resp.StatusCode)
	}
}
