package chain

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	// ExternalAuditSchemaVersion identifies the v2.0 offline-verifiable audit bundle schema.
	ExternalAuditSchemaVersion = "2.0"

	// ExternalAuditSignatureDomain is the domain-separation prefix for Ed25519 auditor signatures.
	ExternalAuditSignatureDomain = "0ai-audit-bundle-v2:"
)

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
	AuditorAddress   string              `json:"auditor_address,omitempty"`
	AuditorPubKey    string              `json:"auditor_pub_key,omitempty"`
	AuditorSignature string              `json:"auditor_signature,omitempty"`
}

// ComputeBundleHash computes the deterministic SHA-256 hash over the bundle excluding BundleHash
// and optional auditor signature fields so signing never mutates bundle_hash.
func (b ExternalAuditBundle) ComputeBundleHash() (string, error) {
	copyBundle := b
	copyBundle.BundleHash = ""
	copyBundle.AuditorAddress = ""
	copyBundle.AuditorPubKey = ""
	copyBundle.AuditorSignature = ""
	raw, err := CanonicalJSON(copyBundle)
	if err != nil {
		return "", fmt.Errorf("canonicalize audit bundle: %w", err)
	}
	return SHA256Hex(raw), nil
}

// SignExternalAuditBundle attaches a domain-separated Ed25519 auditor signature over bundle.BundleHash.
// Signing never alters bundle.BundleHash.
func SignExternalAuditBundle(bundle *ExternalAuditBundle, kp *KeyPair) error {
	if bundle == nil {
		return errors.New("audit bundle is required")
	}
	if kp == nil || len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return errors.New("valid auditor key pair is required")
	}
	if strings.TrimSpace(bundle.BundleHash) == "" {
		return errors.New("audit bundle missing bundle_hash")
	}
	expectedHash, err := bundle.ComputeBundleHash()
	if err != nil {
		return err
	}
	if !strings.EqualFold(bundle.BundleHash, expectedHash) {
		return fmt.Errorf("cannot sign audit bundle with mismatched bundle_hash: got %s, expected %s", bundle.BundleHash, expectedHash)
	}
	sig, err := SignBytes(kp.PrivateKey, []byte(ExternalAuditSignatureDomain+bundle.BundleHash))
	if err != nil {
		return fmt.Errorf("sign audit bundle: %w", err)
	}
	bundle.AuditorAddress = kp.Address
	bundle.AuditorPubKey = kp.PubKeyHex()
	bundle.AuditorSignature = sig
	return nil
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
// of an ExternalAuditBundle, including its Ed25519 auditor signature when present.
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

	hasAddr := strings.TrimSpace(b.AuditorAddress) != ""
	hasPub := strings.TrimSpace(b.AuditorPubKey) != ""
	hasSig := strings.TrimSpace(b.AuditorSignature) != ""
	if hasAddr || hasPub || hasSig {
		if !hasAddr || !hasPub || !hasSig {
			return errors.New("audit bundle has incomplete auditor signature fields")
		}
		if err := ValidateAddress(b.AuditorAddress); err != nil {
			return fmt.Errorf("invalid auditor_address: %w", err)
		}
		pub, err := ParsePubKeyHex(b.AuditorPubKey)
		if err != nil {
			return fmt.Errorf("invalid auditor_pub_key: %w", err)
		}
		if derived := AddressFromPubKey(pub); derived != b.AuditorAddress {
			return fmt.Errorf("auditor_address %s does not match auditor_pub_key address %s", b.AuditorAddress, derived)
		}
		if err := VerifyBytes(b.AuditorPubKey, []byte(ExternalAuditSignatureDomain+b.BundleHash), b.AuditorSignature); err != nil {
			return fmt.Errorf("invalid auditor_signature: %w", err)
		}
	}
	return nil
}

// VerifyExternalAuditBundleWithAuditor verifies the audit bundle and, when expectedAuditorAddr is
// non-empty, requires a valid Ed25519 auditor signature from that exact address.
func VerifyExternalAuditBundleWithAuditor(b ExternalAuditBundle, expectedAuditorAddr string) error {
	if err := VerifyExternalAuditBundle(b); err != nil {
		return err
	}
	expected := strings.TrimSpace(expectedAuditorAddr)
	if expected != "" {
		if strings.TrimSpace(b.AuditorSignature) == "" {
			return fmt.Errorf("audit bundle is not signed by expected auditor %s", expected)
		}
		if !strings.EqualFold(strings.TrimSpace(b.AuditorAddress), expected) {
			return fmt.Errorf("audit bundle signed by %s, expected auditor %s", b.AuditorAddress, expected)
		}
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
