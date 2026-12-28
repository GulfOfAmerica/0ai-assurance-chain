package chain

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Milestone 13: on-chain deterministic assurance policy & compliance engine.

const (
	TxTypePolicySet = "policy_set"

	PolicyServiceWildcard = "*"

	PolicyViolationMissingPassedAttestation = "missing_passed_attestation"
	PolicyViolationOpenCriticalCVD          = "open_critical_cvd"
	PolicyViolationOpenHighCVD              = "open_high_cvd"
	PolicyViolationMaxOpenFindingsExceeded  = "max_open_findings_exceeded"

	maxPolicyIDLen   = 128
	maxPolicyNameLen = 256
)

// AssurancePolicy is a validator-managed compliance rule evaluated against live chain state.
type AssurancePolicy struct {
	PolicyID                 string `json:"policy_id"`
	Name                     string `json:"name"`
	ServiceID                string `json:"service_id"`
	RequirePassedAttestation bool   `json:"require_passed_attestation"`
	BlockOnCriticalCVD       bool   `json:"block_on_critical_cvd"`
	BlockOnHighCVD           bool   `json:"block_on_high_cvd"`
	MaxOpenFindings          uint64 `json:"max_open_findings"`
	Enabled                  bool   `json:"enabled"`
	UpdatedBy                string `json:"updated_by"`
	UpdatedHeight            uint64 `json:"updated_height"`
}

// PolicySetPayload creates or updates an assurance policy. An omitted "enabled" defaults to true.
type PolicySetPayload struct {
	PolicyID                 string `json:"policy_id"`
	Name                     string `json:"name"`
	ServiceID                string `json:"service_id"`
	RequirePassedAttestation bool   `json:"require_passed_attestation,omitempty"`
	BlockOnCriticalCVD       bool   `json:"block_on_critical_cvd,omitempty"`
	BlockOnHighCVD           bool   `json:"block_on_high_cvd,omitempty"`
	MaxOpenFindings          uint64 `json:"max_open_findings,omitempty"`
	Enabled                  *bool  `json:"enabled,omitempty"`
}

// PolicyViolation is one failed policy rule for a service.
type PolicyViolation struct {
	PolicyID   string   `json:"policy_id"`
	Code       string   `json:"code"`
	Message    string   `json:"message"`
	FindingIDs []string `json:"finding_ids"`
}

// PolicyEvaluation is the deterministic compliance result for a service.
type PolicyEvaluation struct {
	ServiceID       string            `json:"service_id"`
	Compliant       bool              `json:"compliant"`
	CheckedPolicies []string          `json:"checked_policies"`
	Violations      []PolicyViolation `json:"violations"`
}

func (s *ChainState) ensurePolicyMap() {
	if s.Policies == nil {
		s.Policies = make(map[string]AssurancePolicy)
	}
}

// sortedPolicies returns policies sorted by policy_id, or nil when empty (so omitempty drops it).
func sortedPolicies(m map[string]AssurancePolicy) []AssurancePolicy {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]AssurancePolicy, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

// PolicyList returns all policies sorted by policy_id (never nil).
func (s *ChainState) PolicyList() []AssurancePolicy {
	out := sortedPolicies(s.Policies)
	if out == nil {
		return []AssurancePolicy{}
	}
	return out
}

func (s *ChainState) isActiveUnjailedValidatorAddress(addr string) bool {
	for _, v := range s.Validators {
		if v != nil && v.Active && !v.Jailed && v.Address == addr {
			return true
		}
	}
	return false
}

func validatePolicyText(field, value string, max int) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(v) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	return v, nil
}

func (s *ChainState) applyPolicySet(tx Transaction, sender *Account, blockHeight uint64) error {
	var p PolicySetPayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode policy_set payload: %w", err)
	}
	if !s.isActiveUnjailedValidatorAddress(tx.From) {
		return fmt.Errorf("policy_set requires an active, non-jailed validator; %s is not authorized", tx.From)
	}
	policyID, err := validatePolicyText("policy_id", p.PolicyID, maxPolicyIDLen)
	if err != nil {
		return err
	}
	name, err := validatePolicyText("name", p.Name, maxPolicyNameLen)
	if err != nil {
		return err
	}
	serviceID, err := validatePolicyText("service_id", p.ServiceID, maxPolicyIDLen)
	if err != nil {
		return err
	}
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	s.ensurePolicyMap()
	s.Policies[policyID] = AssurancePolicy{
		PolicyID:                 policyID,
		Name:                     name,
		ServiceID:                serviceID,
		RequirePassedAttestation: p.RequirePassedAttestation,
		BlockOnCriticalCVD:       p.BlockOnCriticalCVD,
		BlockOnHighCVD:           p.BlockOnHighCVD,
		MaxOpenFindings:          p.MaxOpenFindings,
		Enabled:                  enabled,
		UpdatedBy:                tx.From,
		UpdatedHeight:            blockHeight,
	}
	sender.Balance -= tx.Fee
	return nil
}

// policyFindingIsOpen reports whether a finding is unresolved. The CVD registry's terminal
// states are patched and verified (plus the reserved closed/rejected labels).
func policyFindingIsOpen(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case FindingStatusPatched, FindingStatusVerified, "closed", "rejected":
		return false
	default:
		return true
	}
}

func (s *ChainState) hasFinalizedPassedAttestation(serviceID string) bool {
	for _, att := range s.Attestations {
		if att != nil && att.ServiceID == serviceID && att.Status == AttestationStatusFinalized && att.Verdict == VerdictPass {
			return true
		}
	}
	return false
}

// EvaluateServicePolicy deterministically evaluates all enabled policies applicable to serviceID.
func (s *ChainState) EvaluateServicePolicy(serviceID string) PolicyEvaluation {
	serviceID = strings.TrimSpace(serviceID)
	eval := PolicyEvaluation{
		ServiceID:       serviceID,
		Compliant:       true,
		CheckedPolicies: []string{},
		Violations:      []PolicyViolation{},
	}
	openIDs := make([]string, 0)
	criticalIDs := make([]string, 0)
	highIDs := make([]string, 0)
	for id, f := range s.SecurityFindings {
		if f.ServiceID != serviceID || !policyFindingIsOpen(f.Status) {
			continue
		}
		fid := f.FindingID
		if fid == "" {
			fid = id
		}
		openIDs = append(openIDs, fid)
		switch f.Severity {
		case SeverityCritical:
			criticalIDs = append(criticalIDs, fid)
		case SeverityHigh:
			highIDs = append(highIDs, fid)
		}
	}
	sort.Strings(openIDs)
	sort.Strings(criticalIDs)
	sort.Strings(highIDs)
	hasPassed := s.hasFinalizedPassedAttestation(serviceID)

	for _, p := range sortedPolicies(s.Policies) {
		if !p.Enabled || (p.ServiceID != PolicyServiceWildcard && p.ServiceID != serviceID) {
			continue
		}
		eval.CheckedPolicies = append(eval.CheckedPolicies, p.PolicyID)
		if p.RequirePassedAttestation && !hasPassed {
			eval.Violations = append(eval.Violations, PolicyViolation{
				PolicyID: p.PolicyID, Code: PolicyViolationMissingPassedAttestation,
				Message:    fmt.Sprintf("service %s has no finalized passing attestation", serviceID),
				FindingIDs: []string{},
			})
		}
		if p.BlockOnCriticalCVD && len(criticalIDs) > 0 {
			eval.Violations = append(eval.Violations, PolicyViolation{
				PolicyID: p.PolicyID, Code: PolicyViolationOpenCriticalCVD,
				Message:    fmt.Sprintf("service %s has %d open critical finding(s)", serviceID, len(criticalIDs)),
				FindingIDs: append([]string{}, criticalIDs...),
			})
		}
		if p.BlockOnHighCVD && len(highIDs) > 0 {
			eval.Violations = append(eval.Violations, PolicyViolation{
				PolicyID: p.PolicyID, Code: PolicyViolationOpenHighCVD,
				Message:    fmt.Sprintf("service %s has %d open high finding(s)", serviceID, len(highIDs)),
				FindingIDs: append([]string{}, highIDs...),
			})
		}
		if p.MaxOpenFindings > 0 && uint64(len(openIDs)) > p.MaxOpenFindings {
			eval.Violations = append(eval.Violations, PolicyViolation{
				PolicyID: p.PolicyID, Code: PolicyViolationMaxOpenFindingsExceeded,
				Message:    fmt.Sprintf("service %s has %d open finding(s), exceeding max_open_findings %d", serviceID, len(openIDs), p.MaxOpenFindings),
				FindingIDs: append([]string{}, openIDs...),
			})
		}
	}
	eval.Compliant = len(eval.Violations) == 0
	return eval
}

func (n *Node) registerPolicyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/policies", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, map[string]any{"policies": n.StateSnapshot().PolicyList()})
	})
	mux.HandleFunc("/policies/evaluate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		serviceID := strings.TrimSpace(r.URL.Query().Get("service_id"))
		if serviceID == "" {
			writeRPCError(w, http.StatusBadRequest, "service_id is required")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.StateSnapshot().EvaluateServicePolicy(serviceID))
	})
}
