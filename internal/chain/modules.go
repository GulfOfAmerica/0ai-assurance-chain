package chain

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// ModuleDescriptor describes one formal module in the 0AI Assurance Network state machine.
type ModuleDescriptor struct {
	Name        string         `json:"name"`
	Version     string         `json:"version"`
	TxTypes     []string       `json:"tx_types"`
	StateCounts map[string]int `json:"state_counts"`
	Description string         `json:"description"`
}

// InvariantCheck is the outcome of a single deterministic cross-module state invariant check.
type InvariantCheck struct {
	Module  string `json:"module"`
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Details string `json:"details,omitempty"`
}

// InvariantReport summarizes the health of all state machine invariants at CheckedAtHeight.
type InvariantReport struct {
	Healthy         bool             `json:"healthy"`
	CheckedAtHeight uint64           `json:"checked_at_height"`
	Checks          []InvariantCheck `json:"checks"`
}

// InspectModules returns deterministic descriptors and live state counts for all 9 chain modules.
func InspectModules(s *ChainState) []ModuleDescriptor {
	if s == nil {
		return []ModuleDescriptor{}
	}
	jailedCount := 0
	for _, v := range s.Validators {
		if v != nil && v.Jailed {
			jailedCount++
		}
	}
	return []ModuleDescriptor{
		{
			Name:    "bank",
			Version: "2.0",
			TxTypes: []string{TxTypeTransfer},
			StateCounts: map[string]int{
				"accounts":        len(s.Accounts),
				"treasury_spends": len(s.TreasurySpends),
			},
			Description: "Native token balances, nonces, reputation, and treasury transfers",
		},
		{
			Name:    "staking",
			Version: "2.0",
			TxTypes: []string{TxTypeValidatorUpdate, TxTypeDelegate, TxTypeUndelegate, TxTypeClaimRewards},
			StateCounts: map[string]int{
				"validators":        len(s.Validators),
				"delegations":       len(s.Delegations),
				"unbonding_entries": len(s.UnbondingEntries),
				"staking_rewards":   len(s.StakingRewards),
			},
			Description: "Validator set management, staking delegations, unbonding queue, and fee rewards",
		},
		{
			Name:    "governance",
			Version: "2.0",
			TxTypes: []string{TxTypeGovPropose, TxTypeGovVote, TxTypeGovTally},
			StateCounts: map[string]int{
				"proposals":        len(s.Proposals),
				"active_signers":   len(s.ActiveSigners),
				"signer_rotations": len(s.SignerRotations),
			},
			Description: "Bicameral on-chain governance proposals, voting, tallying, and signer rotations",
		},
		{
			Name:    "registry",
			Version: "2.0",
			TxTypes: []string{TxTypeRegisterService, TxTypeProposeRelease, TxTypeActivateRelease, TxTypeRetireService},
			StateCounts: map[string]int{
				"services": len(s.Services),
				"releases": len(s.Releases),
			},
			Description: "Governed AI service registry and assurance-gated release lifecycle",
		},
		{
			Name:    "attestation",
			Version: "2.0",
			TxTypes: []string{TxTypeAttestationSubmit, TxTypeAppealAttestation, TxTypeFinalizeAttestation, TxTypeResolveAppeal},
			StateCounts: map[string]int{
				"attestations": len(s.Attestations),
			},
			Description: "Bonded auditor assurance attestations, appeal windows, and finalization",
		},
		{
			Name:    "security",
			Version: "2.0",
			TxTypes: []string{TxTypeRegisterScope, TxTypeSubmitFinding, TxTypeUpdateFindingStatus},
			StateCounts: map[string]int{
				"scopes":   len(s.SecurityScopes),
				"findings": len(s.SecurityFindings),
			},
			Description: "Authorized vulnerability research scopes and coordinated disclosure findings",
		},
		{
			Name:    "multisig",
			Version: "2.0",
			TxTypes: []string{TxTypeMultisigCreate, TxTypeMultisigPropose, TxTypeMultisigApprove},
			StateCounts: map[string]int{
				"accounts":  len(s.MultisigAccounts),
				"proposals": len(s.MultisigProposals),
			},
			Description: "On-chain M-of-N threshold multisig vaults and atomic spend execution",
		},
		{
			Name:    "policy",
			Version: "2.0",
			TxTypes: []string{TxTypePolicySet},
			StateCounts: map[string]int{
				"policies": len(s.Policies),
			},
			Description: "Deterministic on-chain assurance compliance policies and service evaluation",
		},
		{
			Name:    "slashing",
			Version: "2.0",
			TxTypes: []string{TxTypeSubmitEvidence, TxTypeUnjailValidator},
			StateCounts: map[string]int{
				"evidence":          len(s.SlashingEvidence),
				"jailed_validators": jailedCount,
			},
			Description: "Equivocation evidence verification, validator slashing, and unjailing",
		},
	}
}

func (s *ChainState) validatorExists(idOrAddr string) bool {
	if _, ok := s.Validators[idOrAddr]; ok {
		return true
	}
	for _, v := range s.Validators {
		if v != nil && (v.ID == idOrAddr || v.Address == idOrAddr) {
			return true
		}
	}
	return false
}

// CheckInvariants executes deterministic cross-module state integrity checks over s.
func CheckInvariants(s *ChainState) InvariantReport {
	if s == nil {
		return InvariantReport{
			Healthy: false,
			Checks: []InvariantCheck{{
				Module:  "core",
				Name:    "non_nil_state",
				Passed:  false,
				Details: "chain state is nil",
			}},
		}
	}

	checks := make([]InvariantCheck, 0, 6)

	// 1. bank invariant
	bankErrs := make([]string, 0)
	acctKeys := make([]string, 0, len(s.Accounts))
	for k := range s.Accounts {
		acctKeys = append(acctKeys, k)
	}
	sort.Strings(acctKeys)
	for _, addr := range acctKeys {
		acct := s.Accounts[addr]
		if err := ValidateAddress(addr); err != nil {
			bankErrs = append(bankErrs, fmt.Sprintf("invalid account key %q", addr))
			continue
		}
		if acct == nil {
			bankErrs = append(bankErrs, fmt.Sprintf("nil account record for %s", addr))
			continue
		}
		if acct.Address != addr {
			bankErrs = append(bankErrs, fmt.Sprintf("account %s mismatched stored address %q", addr, acct.Address))
		}
	}
	checks = append(checks, InvariantCheck{
		Module:  "bank",
		Name:    "valid_account_addresses",
		Passed:  len(bankErrs) == 0,
		Details: strings.Join(bankErrs, "; "),
	})

	// 2. staking invariant
	stakingErrs := make([]string, 0)
	delKeys := make([]string, 0, len(s.Delegations))
	for k := range s.Delegations {
		delKeys = append(delKeys, k)
	}
	sort.Strings(delKeys)
	for _, k := range delKeys {
		d := s.Delegations[k]
		if d.Amount == 0 {
			stakingErrs = append(stakingErrs, fmt.Sprintf("delegation %s has zero amount", k))
		}
		if err := ValidateAddress(d.Delegator); err != nil {
			stakingErrs = append(stakingErrs, fmt.Sprintf("delegation %s invalid delegator %q", k, d.Delegator))
		}
		if !s.validatorExists(d.Validator) {
			stakingErrs = append(stakingErrs, fmt.Sprintf("delegation %s references missing validator %q", k, d.Validator))
		}
	}
	for i, u := range s.UnbondingEntries {
		if u.Amount == 0 {
			stakingErrs = append(stakingErrs, fmt.Sprintf("unbonding[%d] has zero amount", i))
		}
		if u.CompletionHeight < u.CreationHeight {
			stakingErrs = append(stakingErrs, fmt.Sprintf("unbonding[%d] completion_height %d < creation_height %d", i, u.CompletionHeight, u.CreationHeight))
		}
	}
	seenValPubKeys := make(map[string]string, len(s.Validators))
	valIDs := make([]string, 0, len(s.Validators))
	for id := range s.Validators {
		valIDs = append(valIDs, id)
	}
	sort.Strings(valIDs)
	for _, id := range valIDs {
		v := s.Validators[id]
		if v == nil || !v.Active {
			continue
		}
		pk := strings.ToLower(strings.TrimSpace(v.PubKey))
		if len(pk) != 64 {
			stakingErrs = append(stakingErrs, fmt.Sprintf("active validator %s has invalid pub_key length %d", id, len(pk)))
			continue
		}
		if _, err := ParsePubKeyHex(pk); err != nil {
			stakingErrs = append(stakingErrs, fmt.Sprintf("active validator %s has invalid pub_key: %v", id, err))
			continue
		}
		if prevID, dup := seenValPubKeys[pk]; dup {
			stakingErrs = append(stakingErrs, fmt.Sprintf("active validators %s and %s share duplicate consensus pub_key %s", prevID, id, pk))
			continue
		}
		seenValPubKeys[pk] = id
	}
	checks = append(checks, InvariantCheck{
		Module:  "staking",
		Name:    "delegation_and_unbonding_integrity",
		Passed:  len(stakingErrs) == 0,
		Details: strings.Join(stakingErrs, "; "),
	})

	// 3. multisig invariant
	msErrs := make([]string, 0)
	msKeys := make([]string, 0, len(s.MultisigAccounts))
	for k := range s.MultisigAccounts {
		msKeys = append(msKeys, k)
	}
	sort.Strings(msKeys)
	for _, id := range msKeys {
		m := s.MultisigAccounts[id]
		if m.Threshold < 1 || m.Threshold > uint64(len(m.Owners)) {
			msErrs = append(msErrs, fmt.Sprintf("multisig %s invalid threshold %d for %d owners", id, m.Threshold, len(m.Owners)))
		}
		expected := DeriveMultisigAddress(m.MultisigID)
		if m.Address != expected {
			msErrs = append(msErrs, fmt.Sprintf("multisig %s address %s != derived %s", id, m.Address, expected))
		}
	}
	mpKeys := make([]string, 0, len(s.MultisigProposals))
	for k := range s.MultisigProposals {
		mpKeys = append(mpKeys, k)
	}
	sort.Strings(mpKeys)
	for _, id := range mpKeys {
		p := s.MultisigProposals[id]
		vault, ok := s.MultisigAccounts[p.MultisigID]
		if !ok {
			msErrs = append(msErrs, fmt.Sprintf("multisig proposal %s references unknown vault %q", id, p.MultisigID))
			continue
		}
		if p.Status == MultisigStatusPending && len(p.Approvals) > len(vault.Owners) {
			msErrs = append(msErrs, fmt.Sprintf("multisig proposal %s approvals %d exceed owners %d", id, len(p.Approvals), len(vault.Owners)))
		}
	}
	checks = append(checks, InvariantCheck{
		Module:  "multisig",
		Name:    "vault_thresholds_and_proposals",
		Passed:  len(msErrs) == 0,
		Details: strings.Join(msErrs, "; "),
	})

	// 4. governance invariant
	govErrs := make([]string, 0)
	propIDs := make([]uint64, 0, len(s.Proposals))
	for id := range s.Proposals {
		propIDs = append(propIDs, id)
	}
	sort.Slice(propIDs, func(i, j int) bool { return propIDs[i] < propIDs[j] })
	for _, id := range propIDs {
		p := s.Proposals[id]
		if p == nil {
			govErrs = append(govErrs, fmt.Sprintf("proposal %d is nil", id))
			continue
		}
		if strings.TrimSpace(p.Title) == "" {
			govErrs = append(govErrs, fmt.Sprintf("proposal %d has empty title", id))
		}
		switch p.Status {
		case ProposalStatusVoting, ProposalStatusPassed, ProposalStatusRejected, ProposalStatusVetoed:
		default:
			govErrs = append(govErrs, fmt.Sprintf("proposal %d has invalid status %q", id, p.Status))
		}
	}
	if s.ActiveUpgradePlan != nil {
		p := s.ActiveUpgradePlan
		if strings.TrimSpace(p.Name) == "" {
			govErrs = append(govErrs, "active_upgrade_plan has empty name")
		}
		if strings.TrimSpace(p.TargetVersion) == "" {
			govErrs = append(govErrs, "active_upgrade_plan has empty target_version")
		}
		if p.UpgradeHeight == 0 {
			govErrs = append(govErrs, "active_upgrade_plan has upgrade_height == 0")
		}
		if p.Status != UpgradeStatusScheduled {
			govErrs = append(govErrs, fmt.Sprintf("active_upgrade_plan has invalid status %q", p.Status))
		}
	}
	checks = append(checks, InvariantCheck{
		Module:  "governance",
		Name:    "proposal_status_and_metadata",
		Passed:  len(govErrs) == 0,
		Details: strings.Join(govErrs, "; "),
	})

	// 5. security invariant
	secErrs := make([]string, 0)
	fKeys := make([]string, 0, len(s.SecurityFindings))
	for k := range s.SecurityFindings {
		fKeys = append(fKeys, k)
	}
	sort.Strings(fKeys)
	for _, id := range fKeys {
		f := s.SecurityFindings[id]
		if !validSeverity(f.Severity) {
			secErrs = append(secErrs, fmt.Sprintf("finding %s has invalid severity %q", id, f.Severity))
		}
		if strings.TrimSpace(f.ReportDigest) == "" {
			secErrs = append(secErrs, fmt.Sprintf("finding %s has empty report_digest", id))
		}
	}
	checks = append(checks, InvariantCheck{
		Module:  "security",
		Name:    "finding_severity_and_digests",
		Passed:  len(secErrs) == 0,
		Details: strings.Join(secErrs, "; "),
	})

	// 6. policy invariant
	polErrs := make([]string, 0)
	polKeys := make([]string, 0, len(s.Policies))
	for k := range s.Policies {
		polKeys = append(polKeys, k)
	}
	sort.Strings(polKeys)
	for _, id := range polKeys {
		p := s.Policies[id]
		if strings.TrimSpace(p.PolicyID) == "" || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.ServiceID) == "" {
			polErrs = append(polErrs, fmt.Sprintf("policy %q has empty policy_id, name, or service_id", id))
		}
	}
	checks = append(checks, InvariantCheck{
		Module:  "policy",
		Name:    "policy_definitions_complete",
		Passed:  len(polErrs) == 0,
		Details: strings.Join(polErrs, "; "),
	})

	healthy := true
	for _, c := range checks {
		if !c.Passed {
			healthy = false
			break
		}
	}
	return InvariantReport{
		Healthy:         healthy,
		CheckedAtHeight: s.Height,
		Checks:          checks,
	}
}

func (n *Node) registerModuleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/modules", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		st := n.StateSnapshot()
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"modules": InspectModules(st),
		})
	})

	mux.HandleFunc("/modules/invariants", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		st := n.StateSnapshot()
		writeRPCJSON(w, http.StatusOK, CheckInvariants(st))
	})
}
