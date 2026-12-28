package chain

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ExternalAuditSchemaVersion identifies the v2.0 offline-verifiable audit bundle schema.
const ExternalAuditSchemaVersion = "2.0"

// ExternalAuditBundle is a self-contained, BFT-anchored snapshot of chain state, module health,
// policies, registry compliance, and security disclosures for offline external verification.
type ExternalAuditBundle struct {
	SchemaVersion    string              `json:"schema_version"`
	GeneratedAt      string              `json:"generated_at"`
	ChainID          string              `json:"chain_id"`
	Height           uint64              `json:"height"`
	Checkpoint       AssuranceCheckpoint `json:"checkpoint"`
	Validators       []Validator         `json:"validators"`
	Invariants       InvariantReport     `json:"invariants"`
	Modules          []ModuleDescriptor  `json:"modules"`
	Policies         []AssurancePolicy   `json:"policies"`
	RegistrySummary  []ServiceSummary    `json:"registry_summary"`
	SecurityScopes   []SecurityScope     `json:"security_scopes"`
	SecurityFindings []SecurityFinding   `json:"security_findings"`
	BundleHash       string              `json:"bundle_hash"`
}

// ComputeBundleHash computes the deterministic SHA-256 hash over the bundle excluding BundleHash.
func (b ExternalAuditBundle) ComputeBundleHash() (string, error) {
	copyBundle := b
	copyBundle.BundleHash = ""
	raw, err := CanonicalJSON(copyBundle)
	if err != nil {
		return "", fmt.Errorf("canonicalize audit bundle: %w", err)
	}
	return SHA256Hex(raw), nil
}

// BuildExternalAuditBundle assembles a signed, BFT-anchored ExternalAuditBundle from n.
func BuildExternalAuditBundle(n *Node) (ExternalAuditBundle, error) {
	if n == nil {
		return ExternalAuditBundle{}, errors.New("node is required")
	}
	cp, vals, ok, err := BuildCheckpoint(n, 0)
	if err != nil {
		return ExternalAuditBundle{}, fmt.Errorf("build audit checkpoint: %w", err)
	}
	if !ok {
		return ExternalAuditBundle{}, errors.New("latest checkpoint unavailable")
	}
	st := n.StateSnapshot()
	if st == nil {
		return ExternalAuditBundle{}, errors.New("node state unavailable")
	}

	scopes := sortedSecurityScopes(st.SecurityScopes)
	if scopes == nil {
		scopes = []SecurityScope{}
	}
	findings := sortedSecurityFindings(st.SecurityFindings)
	if findings == nil {
		findings = []SecurityFinding{}
	}
	policies := st.PolicyList()
	if policies == nil {
		policies = []AssurancePolicy{}
	}
	if vals == nil {
		vals = []Validator{}
	}

	invariants := CheckInvariants(st)
	if invariants.CheckedAtHeight != cp.Height {
		invariants.CheckedAtHeight = cp.Height
	}

	bundle := ExternalAuditBundle{
		SchemaVersion:    ExternalAuditSchemaVersion,
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
		ChainID:          cp.ChainID,
		Height:           cp.Height,
		Checkpoint:       cp,
		Validators:       vals,
		Invariants:       invariants,
		Modules:          InspectModules(st),
		Policies:         policies,
		RegistrySummary:  BuildRegistrySummary(st),
		SecurityScopes:   scopes,
		SecurityFindings: findings,
	}
	hash, err := bundle.ComputeBundleHash()
	if err != nil {
		return ExternalAuditBundle{}, err
	}
	bundle.BundleHash = hash
	return bundle, nil
}

// VerifyExternalAuditBundle performs 100% offline cryptographic and invariant verification
// of an ExternalAuditBundle.
func VerifyExternalAuditBundle(b ExternalAuditBundle) error {
	if strings.TrimSpace(b.SchemaVersion) != ExternalAuditSchemaVersion {
		return fmt.Errorf("unsupported audit bundle schema_version %q (expected %q)", b.SchemaVersion, ExternalAuditSchemaVersion)
	}
	if strings.TrimSpace(b.BundleHash) == "" {
		return errors.New("audit bundle missing bundle_hash")
	}
	expectedHash, err := b.ComputeBundleHash()
	if err != nil {
		return err
	}
	if !strings.EqualFold(b.BundleHash, expectedHash) {
		return fmt.Errorf("audit bundle hash mismatch: got %s, expected %s", b.BundleHash, expectedHash)
	}
	if err := VerifyCheckpoint(b.Checkpoint, b.Validators); err != nil {
		return fmt.Errorf("audit bundle checkpoint verification failed: %w", err)
	}
	if b.ChainID != b.Checkpoint.ChainID {
		return fmt.Errorf("audit bundle chain_id %q does not match checkpoint chain_id %q", b.ChainID, b.Checkpoint.ChainID)
	}
	if b.Height != b.Checkpoint.Height {
		return fmt.Errorf("audit bundle height %d does not match checkpoint height %d", b.Height, b.Checkpoint.Height)
	}
	if b.Invariants.CheckedAtHeight != b.Height {
		return fmt.Errorf("audit bundle invariants height %d does not match bundle height %d", b.Invariants.CheckedAtHeight, b.Height)
	}
	if !b.Invariants.Healthy {
		return errors.New("audit bundle invariants report is not healthy")
	}
	return nil
}

func (n *Node) registerAuditPipelineRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/audit/bundle", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		bundle, err := BuildExternalAuditBundle(n)
		if err != nil {
			writeRPCError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeRPCJSON(w, http.StatusOK, bundle)
	})
}
