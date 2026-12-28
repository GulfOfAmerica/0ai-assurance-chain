package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExternalAuditBundleBuildVerifyAndRPC(t *testing.T) {
	node := checkpointTestNode(t, 2)

	bundle, err := BuildExternalAuditBundle(node)
	if err != nil {
		t.Fatalf("BuildExternalAuditBundle: %v", err)
	}
	if bundle.SchemaVersion != ExternalAuditSchemaVersion || bundle.Height != 2 || len(bundle.Modules) != 9 {
		t.Fatalf("unexpected bundle metadata: schema=%s height=%d modules=%d", bundle.SchemaVersion, bundle.Height, len(bundle.Modules))
	}
	if err := VerifyExternalAuditBundle(bundle); err != nil {
		t.Fatalf("VerifyExternalAuditBundle failed on valid bundle: %v", err)
	}

	// Tampered field without updating bundle_hash fails
	tampered := bundle
	tampered.Height = 999
	if err := VerifyExternalAuditBundle(tampered); err == nil {
		t.Fatal("expected error for tampered bundle height")
	}

	// Unhealthy invariants fails even if re-hashed
	unhealthy := bundle
	unhealthy.Invariants.Healthy = false
	unhealthy.BundleHash, _ = unhealthy.ComputeBundleHash()
	if err := VerifyExternalAuditBundle(unhealthy); err == nil {
		t.Fatal("expected error for unhealthy invariants in bundle")
	}

	// Tampered checkpoint signature fails even if re-hashed
	badCP := bundle
	badCP.Checkpoint.NodeSignature = "00" + badCP.Checkpoint.NodeSignature[2:]
	badCP.BundleHash, _ = badCP.ComputeBundleHash()
	if err := VerifyExternalAuditBundle(badCP); err == nil {
		t.Fatal("expected error for tampered checkpoint signature")
	}

	// HTTP endpoint GET /audit/bundle
	rec := httptest.NewRecorder()
	node.HTTPHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/audit/bundle", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /audit/bundle status = %d", rec.Code)
	}
	var rpcBundle ExternalAuditBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcBundle); err != nil {
		t.Fatal(err)
	}
	if err := VerifyExternalAuditBundle(rpcBundle); err != nil {
		t.Fatalf("VerifyExternalAuditBundle on RPC response failed: %v", err)
	}
}
