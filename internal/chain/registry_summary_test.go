package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuildRegistrySummaryAndEndpoint(t *testing.T) {
	f := newPolicyFixture(t)

	f.state.Services["svc-alpha"] = &ServiceRecord{
		ServiceID: "svc-alpha", Name: "Alpha Core", Status: ServiceStatusActive, RepoURL: "https://example.com/alpha",
	}
	f.state.Services["svc-beta"] = &ServiceRecord{
		ServiceID: "svc-beta", Name: "Beta Gateway", Status: ServiceStatusActive,
	}
	f.state.Releases[ReleaseKey("svc-alpha", "1.0.0")] = &ReleaseRecord{
		Key: ReleaseKey("svc-alpha", "1.0.0"), ServiceID: "svc-alpha", Version: "1.0.0", ProposedHeight: 1, Status: ReleaseStatusActive,
	}
	f.state.Releases[ReleaseKey("svc-alpha", "1.1.0")] = &ReleaseRecord{
		Key: ReleaseKey("svc-alpha", "1.1.0"), ServiceID: "svc-alpha", Version: "1.1.0", ProposedHeight: 3, Status: ReleaseStatusPendingAssurance,
	}
	f.state.Attestations["att-1"] = &Attestation{
		ID: "att-1", ServiceID: "svc-alpha", ReleaseVersion: "1.0.0", ArtifactDigest: SHA256Hex([]byte("a")),
		Auditor: f.validator.Address, Verdict: VerdictPass, Status: AttestationStatusFinalized,
	}
	f.state.Attestations["att-2"] = &Attestation{
		ID: "att-2", ServiceID: "svc-beta", ReleaseVersion: "0.1.0", ArtifactDigest: SHA256Hex([]byte("b")),
		Auditor: f.validator.Address, Verdict: VerdictFail, Status: AttestationStatusAppealed,
	}
	f.state.SecurityFindings = map[string]SecurityFinding{
		"cvd-1": {FindingID: "cvd-1", ServiceID: "svc-beta", Severity: "critical", Status: "reported", ReportDigest: SHA256Hex([]byte("r"))},
	}
	f.state.Policies = map[string]AssurancePolicy{
		"global": {
			PolicyID: "global", Name: "Global Gate", ServiceID: "*",
			RequirePassedAttestation: true, BlockOnCriticalCVD: true, Enabled: true,
		},
	}

	summaries := BuildRegistrySummary(f.state)
	if len(summaries) != 2 {
		t.Fatalf("expected 2 service summaries, got %d", len(summaries))
	}
	alpha := summaries[0]
	if alpha.ServiceID != "svc-alpha" || alpha.ReleasesCount != 2 || alpha.LatestRelease != "1.1.0" || !alpha.Compliant || alpha.Attestations.Passed != 1 {
		t.Fatalf("unexpected alpha summary: %+v", alpha)
	}
	beta := summaries[1]
	if beta.ServiceID != "svc-beta" || beta.OpenFindings != 1 || beta.Compliant || beta.Attestations.Appealed != 1 || len(beta.PolicyViolations) == 0 {
		t.Fatalf("unexpected beta summary: %+v", beta)
	}

	// Verify HTTP endpoint on a real node
	node := checkpointTestNode(t, 1)
	rec := httptest.NewRecorder()
	node.HTTPHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/registry/summary", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /registry/summary status = %d", rec.Code)
	}
	var resp struct {
		Services []ServiceSummary `json:"services"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
}
