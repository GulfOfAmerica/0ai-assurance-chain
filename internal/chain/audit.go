package chain

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode"
)

// Milestone 6 authorized security-testing scope and hash-only coordinated vulnerability disclosure (CVD) registry.
const (
	TxTypeRegisterScope       = "register_scope"
	TxTypeSubmitFinding       = "submit_finding"
	TxTypeUpdateFindingStatus = "update_finding_status"

	ScopeStatusActive = "active"

	FindingStatusReported = "reported"
	FindingStatusTriaged  = "triaged"
	FindingStatusPatched  = "patched"
	FindingStatusVerified = "verified"
	FindingStatusDisputed = "disputed"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"

	maxSecurityIDLen      = 128
	maxSecurityTitleLen   = 256
	maxSecuritySummaryLen = 2048
	maxSecurityListItems  = 64
	maxSecurityTargetLen  = 256
	maxSecurityLabelLen   = 64
)

// SecurityScope is an authorized security-testing / bug-bounty scope registered by a service owner.
// Targets are descriptive scope entries only; the chain never stores exploit material.
type SecurityScope struct {
	ScopeID           string   `json:"scope_id"`
	ServiceID         string   `json:"service_id"`
	Owner             string   `json:"owner"`
	Title             string   `json:"title"`
	AuthorizedTargets []string `json:"authorized_targets"`
	OutOfScope        []string `json:"out_of_scope,omitempty"`
	RulesDigest       string   `json:"rules_digest"`
	MaxBountyU0AIG    uint64   `json:"max_bounty_u0aig"`
	Status            string   `json:"status"`
	CreatedHeight     uint64   `json:"created_height"`
}

// SecurityFinding is a hash-only coordinated vulnerability disclosure / audit receipt.
// ReportDigest commits to an off-chain report; raw vulnerability details and exploit code are never stored on-chain.
type SecurityFinding struct {
	FindingID           string `json:"finding_id"`
	ScopeID             string `json:"scope_id"`
	ServiceID           string `json:"service_id"`
	Researcher          string `json:"researcher"`
	Severity            string `json:"severity"`
	Title               string `json:"title"`
	CWE                 string `json:"cwe,omitempty"`
	CVE                 string `json:"cve,omitempty"`
	ReportDigest        string `json:"report_digest"`
	Summary             string `json:"summary,omitempty"`
	Status              string `json:"status"`
	PatchReleaseVersion string `json:"patch_release_version,omitempty"`
	BountyPaidU0AIG     uint64 `json:"bounty_paid_u0aig,omitempty"`
	ReportedHeight      uint64 `json:"reported_height"`
	UpdatedHeight       uint64 `json:"updated_height,omitempty"`
}

// RegisterScopePayload registers an authorized security-testing scope for an existing service.
type RegisterScopePayload struct {
	ScopeID           string   `json:"scope_id"`
	ServiceID         string   `json:"service_id"`
	Title             string   `json:"title"`
	AuthorizedTargets []string `json:"authorized_targets"`
	OutOfScope        []string `json:"out_of_scope,omitempty"`
	RulesDigest       string   `json:"rules_digest"`
	MaxBountyU0AIG    uint64   `json:"max_bounty_u0aig"`
}

// SubmitFindingPayload submits a hash-only CVD / audit receipt against an active scope.
type SubmitFindingPayload struct {
	FindingID    string `json:"finding_id"`
	ScopeID      string `json:"scope_id"`
	Severity     string `json:"severity"`
	Title        string `json:"title"`
	CWE          string `json:"cwe,omitempty"`
	CVE          string `json:"cve,omitempty"`
	ReportDigest string `json:"report_digest"`
	Summary      string `json:"summary,omitempty"`
}

// UpdateFindingStatusPayload transitions a finding and optionally records a patch release and bounty payout.
type UpdateFindingStatusPayload struct {
	FindingID           string `json:"finding_id"`
	Status              string `json:"status"`
	PatchReleaseVersion string `json:"patch_release_version,omitempty"`
	BountyU0AIG         uint64 `json:"bounty_u0aig,omitempty"`
}

func cloneSecurityScope(v SecurityScope) SecurityScope {
	v.AuthorizedTargets = append([]string(nil), v.AuthorizedTargets...)
	v.OutOfScope = append([]string(nil), v.OutOfScope...)
	return v
}

func sortedSecurityScopes(m map[string]SecurityScope) []SecurityScope {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]SecurityScope, 0, len(keys))
	for _, k := range keys {
		out = append(out, cloneSecurityScope(m[k]))
	}
	return out
}

func sortedSecurityFindings(m map[string]SecurityFinding) []SecurityFinding {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]SecurityFinding, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func validateSecurityID(field, value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(v) > maxSecurityIDLen {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxSecurityIDLen)
	}
	for _, r := range v {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return "", fmt.Errorf("%s contains invalid character %q", field, r)
	}
	return v, nil
}

func validateBoundedText(field, value string, max int, required bool) (string, error) {
	v := strings.TrimSpace(value)
	if required && v == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(v) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	for _, r := range v {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%s contains control characters", field)
		}
	}
	return v, nil
}

// normalizeDigest accepts a SHA-256 digest as 64 lowercase/uppercase hex chars or "sha256:<hex>".
// Anything else (including raw report or exploit text) is rejected so disclosures stay hash-only.
func normalizeDigest(field, value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	v = strings.TrimPrefix(strings.ToLower(v), "sha256:")
	if len(v) != 64 {
		return "", fmt.Errorf("%s must be a SHA-256 hex digest (hash only)", field)
	}
	if _, err := hex.DecodeString(v); err != nil {
		return "", fmt.Errorf("%s must be a SHA-256 hex digest (hash only)", field)
	}
	return v, nil
}

func normalizeStringList(field string, items []string, required bool) ([]string, error) {
	if len(items) > maxSecurityListItems {
		return nil, fmt.Errorf("%s exceeds %d entries", field, maxSecurityListItems)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		v, err := validateBoundedText(field, item, maxSecurityTargetLen, true)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if required && len(out) == 0 {
		return nil, fmt.Errorf("%s must contain at least one entry", field)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func validSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

func allowedFindingTransition(from, to string) bool {
	if from == to {
		return false
	}
	switch to {
	case FindingStatusTriaged, FindingStatusPatched, FindingStatusVerified, FindingStatusDisputed:
	default:
		return false
	}
	switch from {
	case FindingStatusReported:
		return to == FindingStatusTriaged || to == FindingStatusDisputed
	case FindingStatusTriaged:
		return to == FindingStatusPatched || to == FindingStatusVerified || to == FindingStatusDisputed
	case FindingStatusPatched:
		return to == FindingStatusVerified || to == FindingStatusDisputed
	case FindingStatusDisputed:
		return to == FindingStatusTriaged || to == FindingStatusPatched || to == FindingStatusVerified
	case FindingStatusVerified:
		return false
	default:
		return false
	}
}

func (s *ChainState) applyRegisterScope(tx Transaction, sender *Account, blockHeight uint64) error {
	var p RegisterScopePayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode register_scope payload: %w", err)
	}
	scopeID, err := validateSecurityID("scope_id", p.ScopeID)
	if err != nil {
		return err
	}
	serviceID, err := validateSecurityID("service_id", p.ServiceID)
	if err != nil {
		return err
	}
	title, err := validateBoundedText("title", p.Title, maxSecurityTitleLen, true)
	if err != nil {
		return err
	}
	targets, err := normalizeStringList("authorized_targets", p.AuthorizedTargets, true)
	if err != nil {
		return err
	}
	outOfScope, err := normalizeStringList("out_of_scope", p.OutOfScope, false)
	if err != nil {
		return err
	}
	rulesDigest, err := normalizeDigest("rules_digest", p.RulesDigest)
	if err != nil {
		return err
	}
	svc, ok := s.Services[serviceID]
	if !ok || svc == nil {
		return fmt.Errorf("service %q is not registered", serviceID)
	}
	if svc.Status != ServiceStatusActive {
		return fmt.Errorf("service %q is %s and cannot accept a security scope", serviceID, svc.Status)
	}
	if svc.Owner != tx.From {
		return fmt.Errorf("only service owner %s may register a security scope for %q", svc.Owner, serviceID)
	}
	s.ensureSecurityMaps()
	if _, exists := s.SecurityScopes[scopeID]; exists {
		return fmt.Errorf("security scope %q already exists", scopeID)
	}
	sender.Balance -= tx.Fee
	s.SecurityScopes[scopeID] = SecurityScope{
		ScopeID:           scopeID,
		ServiceID:         serviceID,
		Owner:             tx.From,
		Title:             title,
		AuthorizedTargets: targets,
		OutOfScope:        outOfScope,
		RulesDigest:       rulesDigest,
		MaxBountyU0AIG:    p.MaxBountyU0AIG,
		Status:            ScopeStatusActive,
		CreatedHeight:     blockHeight,
	}
	return nil
}

func (s *ChainState) applySubmitFinding(tx Transaction, sender *Account, blockHeight uint64) error {
	var p SubmitFindingPayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode submit_finding payload: %w", err)
	}
	findingID, err := validateSecurityID("finding_id", p.FindingID)
	if err != nil {
		return err
	}
	scopeID, err := validateSecurityID("scope_id", p.ScopeID)
	if err != nil {
		return err
	}
	severity := strings.ToLower(strings.TrimSpace(p.Severity))
	if !validSeverity(severity) {
		return fmt.Errorf("invalid finding severity %q", p.Severity)
	}
	title, err := validateBoundedText("title", p.Title, maxSecurityTitleLen, true)
	if err != nil {
		return err
	}
	cwe, err := validateBoundedText("cwe", p.CWE, maxSecurityLabelLen, false)
	if err != nil {
		return err
	}
	cve, err := validateBoundedText("cve", p.CVE, maxSecurityLabelLen, false)
	if err != nil {
		return err
	}
	reportDigest, err := normalizeDigest("report_digest", p.ReportDigest)
	if err != nil {
		return err
	}
	summary, err := validateBoundedText("summary", p.Summary, maxSecuritySummaryLen, false)
	if err != nil {
		return err
	}
	s.ensureSecurityMaps()
	scope, ok := s.SecurityScopes[scopeID]
	if !ok {
		return fmt.Errorf("security scope %q not found", scopeID)
	}
	if scope.Status != ScopeStatusActive {
		return fmt.Errorf("security scope %q is not active (status: %s)", scopeID, scope.Status)
	}
	if _, exists := s.SecurityFindings[findingID]; exists {
		return fmt.Errorf("security finding %q already exists", findingID)
	}
	sender.Balance -= tx.Fee
	s.SecurityFindings[findingID] = SecurityFinding{
		FindingID:      findingID,
		ScopeID:        scopeID,
		ServiceID:      scope.ServiceID,
		Researcher:     tx.From,
		Severity:       severity,
		Title:          title,
		CWE:            cwe,
		CVE:            cve,
		ReportDigest:   reportDigest,
		Summary:        summary,
		Status:         FindingStatusReported,
		ReportedHeight: blockHeight,
	}
	return nil
}

func (s *ChainState) applyUpdateFindingStatus(tx Transaction, sender *Account, blockHeight uint64) error {
	var p UpdateFindingStatusPayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode update_finding_status payload: %w", err)
	}
	findingID, err := validateSecurityID("finding_id", p.FindingID)
	if err != nil {
		return err
	}
	status := strings.ToLower(strings.TrimSpace(p.Status))
	patchVersion, err := validateBoundedText("patch_release_version", p.PatchReleaseVersion, maxSecurityIDLen, false)
	if err != nil {
		return err
	}
	s.ensureSecurityMaps()
	finding, ok := s.SecurityFindings[findingID]
	if !ok {
		return fmt.Errorf("security finding %q not found", findingID)
	}
	scope, ok := s.SecurityScopes[finding.ScopeID]
	if !ok {
		return fmt.Errorf("security scope %q not found", finding.ScopeID)
	}
	if scope.Owner != tx.From {
		return fmt.Errorf("only scope owner %s may update finding %q", scope.Owner, findingID)
	}
	if !allowedFindingTransition(finding.Status, status) {
		return fmt.Errorf("invalid finding status transition %s -> %s", finding.Status, status)
	}

	// Fee is charged by the caller after this handler returns only into the treasury,
	// but handlers deduct the fee from the sender. Deduct it before the bounty so the
	// bounty balance check sees the post-fee balance.
	if sender.Balance < tx.Fee {
		return fmt.Errorf("insufficient balance for fee: have %d, need %d", sender.Balance, tx.Fee)
	}
	sender.Balance -= tx.Fee

	if p.BountyU0AIG > 0 {
		newPaid, err := safeAddUint64(finding.BountyPaidU0AIG, p.BountyU0AIG)
		if err != nil {
			return errors.New("bounty payout overflow")
		}
		if scope.MaxBountyU0AIG > 0 && newPaid > scope.MaxBountyU0AIG {
			return fmt.Errorf("bounty payout %d exceeds scope max_bounty_u0aig %d (already paid %d)", p.BountyU0AIG, scope.MaxBountyU0AIG, finding.BountyPaidU0AIG)
		}
		if sender.Balance < p.BountyU0AIG {
			return fmt.Errorf("insufficient balance for bounty payout: have %d, need %d", sender.Balance, p.BountyU0AIG)
		}
		researcher := s.getOrCreateAccount(finding.Researcher)
		if researcher != sender {
			newBal, err := safeAddUint64(researcher.Balance, p.BountyU0AIG)
			if err != nil {
				return errors.New("bounty recipient balance overflow")
			}
			sender.Balance -= p.BountyU0AIG
			researcher.Balance = newBal
		}
		finding.BountyPaidU0AIG = newPaid
	}

	finding.Status = status
	if patchVersion != "" {
		finding.PatchReleaseVersion = patchVersion
	}
	finding.UpdatedHeight = blockHeight
	s.SecurityFindings[findingID] = finding
	return nil
}

func (n *Node) registerSecurityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/security/posture", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		snap := n.StateSnapshot()
		writeRPCJSON(w, http.StatusOK, snap.ComputeSecurityPosture())
	})

	mux.HandleFunc("/security/scopes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		serviceID := strings.TrimSpace(r.URL.Query().Get("service_id"))
		status := strings.TrimSpace(r.URL.Query().Get("status"))
		snap := n.StateSnapshot()
		out := make([]SecurityScope, 0, len(snap.SecurityScopes))
		for _, scope := range snap.SecurityScopes {
			if serviceID != "" && scope.ServiceID != serviceID {
				continue
			}
			if status != "" && scope.Status != status {
				continue
			}
			out = append(out, cloneSecurityScope(scope))
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ScopeID < out[j].ScopeID })
		writeRPCJSON(w, http.StatusOK, map[string]any{"scopes": out})
	})

	mux.HandleFunc("/security/findings", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
		severity := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity")))
		status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
		snap := n.StateSnapshot()
		out := make([]SecurityFinding, 0, len(snap.SecurityFindings))
		for _, finding := range snap.SecurityFindings {
			if scopeID != "" && finding.ScopeID != scopeID {
				continue
			}
			if severity != "" && finding.Severity != severity {
				continue
			}
			if status != "" && finding.Status != status {
				continue
			}
			out = append(out, finding)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].FindingID < out[j].FindingID })
		writeRPCJSON(w, http.StatusOK, map[string]any{"findings": out})
	})
}

// Milestone 7: on-chain release gating on unresolved critical CVD findings.

// Release gate statuses exposed by GET /security/posture.
const (
	ReleaseGateClear   = "clear"
	ReleaseGateBlocked = "blocked"
)

// findingIsOpen reports whether a finding is still unresolved (reported, triaged, or disputed).
func findingIsOpen(status string) bool {
	switch status {
	case FindingStatusReported, FindingStatusTriaged, FindingStatusDisputed:
		return true
	default:
		return false
	}
}

// blockingCriticalFindings returns the sorted IDs of unresolved critical findings for serviceID.
func (s *ChainState) blockingCriticalFindings(serviceID string) []string {
	ids := make([]string, 0)
	for id, f := range s.SecurityFindings {
		if f.ServiceID == serviceID && f.Severity == SeverityCritical && findingIsOpen(f.Status) {
			fid := f.FindingID
			if fid == "" {
				fid = id
			}
			ids = append(ids, fid)
		}
	}
	sort.Strings(ids)
	return ids
}

// ServiceReleaseGate is the per-service release-gate view derived from the CVD registry.
type ServiceReleaseGate struct {
	ServiceID        string   `json:"service_id"`
	Status           string   `json:"status"`
	BlockingFindings []string `json:"blocking_findings"`
}

// SecurityPosture is the read-only aggregate security posture of the chain.
type SecurityPosture struct {
	ActiveScopes           int                  `json:"active_scopes"`
	TotalFindings          int                  `json:"total_findings"`
	OpenCritical           int                  `json:"open_critical"`
	OpenHigh               int                  `json:"open_high"`
	TotalBountiesPaidU0AIG uint64               `json:"total_bounties_paid_u0aig"`
	ServiceGates           []ServiceReleaseGate `json:"service_gates"`
}

// ComputeSecurityPosture derives the security posture and per-service release gates from state.
func (s *ChainState) ComputeSecurityPosture() SecurityPosture {
	p := SecurityPosture{ServiceGates: make([]ServiceReleaseGate, 0, len(s.Services))}
	for _, scope := range s.SecurityScopes {
		if scope.Status == ScopeStatusActive {
			p.ActiveScopes++
		}
	}
	p.TotalFindings = len(s.SecurityFindings)
	for _, f := range s.SecurityFindings {
		if findingIsOpen(f.Status) {
			switch f.Severity {
			case SeverityCritical:
				p.OpenCritical++
			case SeverityHigh:
				p.OpenHigh++
			}
		}
		if sum, err := safeAddUint64(p.TotalBountiesPaidU0AIG, f.BountyPaidU0AIG); err == nil {
			p.TotalBountiesPaidU0AIG = sum
		}
	}
	svcIDs := make([]string, 0, len(s.Services))
	for id := range s.Services {
		svcIDs = append(svcIDs, id)
	}
	sort.Strings(svcIDs)
	for _, id := range svcIDs {
		blocking := s.blockingCriticalFindings(id)
		status := ReleaseGateClear
		if len(blocking) > 0 {
			status = ReleaseGateBlocked
		}
		p.ServiceGates = append(p.ServiceGates, ServiceReleaseGate{
			ServiceID:        id,
			Status:           status,
			BlockingFindings: blocking,
		})
	}
	return p
}
