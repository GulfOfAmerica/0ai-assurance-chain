package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Milestone 8: cryptographic double-sign equivocation evidence, validator slashing, and jailing.

const (
	TxTypeSubmitEvidence  = "submit_evidence"
	TxTypeUnjailValidator = "unjail_validator"

	EvidenceKindDoublePrecommit = "double_precommit"
	EvidenceKindDoubleHeader    = "double_header"

	// SlashFractionBps is the share of a validator's self-bond slashed for proven equivocation (10%).
	SlashFractionBps = uint64(1000)
	// JailDurationBlocks is how many blocks a slashed validator stays jailed before it may unjail.
	JailDurationBlocks = uint64(5)

	maxEvidenceIDLen = 128
)

// EquivocationEvidence records a verified double-sign by a validator at one height.
type EquivocationEvidence struct {
	EvidenceID     string `json:"evidence_id"`
	Validator      string `json:"validator"`
	ValidatorID    string `json:"validator_id,omitempty"`
	Height         uint64 `json:"height"`
	Round          int    `json:"round,omitempty"`
	Kind           string `json:"kind"`
	BlockHashA     string `json:"block_hash_a"`
	SignatureA     string `json:"signature_a"`
	BlockHashB     string `json:"block_hash_b"`
	SignatureB     string `json:"signature_b"`
	SlashedAmount  uint64 `json:"slashed_amount"`
	SubmittedBy    string `json:"submitted_by"`
	RecordedHeight uint64 `json:"recorded_height"`
}

// SubmitEvidencePayload submits two conflicting Ed25519 signatures by one validator.
type SubmitEvidencePayload struct {
	EvidenceID string `json:"evidence_id"`
	Validator  string `json:"validator"`
	Height     uint64 `json:"height"`
	Kind       string `json:"kind"`
	Round      int    `json:"round,omitempty"`
	BlockHashA string `json:"block_hash_a"`
	SignatureA string `json:"signature_a"`
	BlockHashB string `json:"block_hash_b"`
	SignatureB string `json:"signature_b"`
}

// UnjailValidatorPayload is the empty payload of an unjail_validator transaction.
type UnjailValidatorPayload struct{}

// EvidenceSignBytes returns the canonical bytes a validator signs for the given evidence kind.
// double_precommit uses the BFT precommit sign bytes; double_header uses the block hash bytes
// (the same message a proposer signs in Block.Sign).
func EvidenceSignBytes(chainID, kind string, height uint64, round int, blockHash string) ([]byte, error) {
	if round < 0 {
		return nil, errors.New("evidence round must be >= 0")
	}
	switch kind {
	case EvidenceKindDoublePrecommit:
		return PrecommitSignBytes(chainID, height, uint32(round), blockHash), nil
	case EvidenceKindDoubleHeader:
		return []byte(blockHash), nil
	default:
		return nil, fmt.Errorf("unsupported evidence kind %q", kind)
	}
}

func evidenceDedupKey(validator string, height uint64, kind string) string {
	return fmt.Sprintf("%s|%d|%s", validator, height, kind)
}

func (s *ChainState) validatorByAddress(addr string) *Validator {
	ids := make([]string, 0, len(s.Validators))
	for id := range s.Validators {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		v := s.Validators[id]
		if v != nil && v.Address == addr {
			return v
		}
	}
	return nil
}

func (s *ChainState) ensureSlashingMap() {
	if s.SlashingEvidence == nil {
		s.SlashingEvidence = make(map[string]EquivocationEvidence)
	}
}

func sortedSlashingEvidence(m map[string]EquivocationEvidence) []EquivocationEvidence {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]EquivocationEvidence, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func (s *ChainState) applySubmitEvidence(tx Transaction, sender *Account, blockHeight uint64) error {
	var p SubmitEvidencePayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode submit_evidence payload: %w", err)
	}
	evidenceID := strings.TrimSpace(p.EvidenceID)
	if evidenceID == "" {
		return errors.New("evidence_id is required")
	}
	if len(evidenceID) > maxEvidenceIDLen {
		return fmt.Errorf("evidence_id exceeds %d characters", maxEvidenceIDLen)
	}
	if p.Height == 0 {
		return errors.New("evidence height must be > 0")
	}
	if p.Round < 0 {
		return errors.New("evidence round must be >= 0")
	}
	kind := strings.TrimSpace(p.Kind)
	if kind != EvidenceKindDoublePrecommit && kind != EvidenceKindDoubleHeader {
		return fmt.Errorf("unsupported evidence kind %q", p.Kind)
	}
	hashA := strings.TrimSpace(p.BlockHashA)
	hashB := strings.TrimSpace(p.BlockHashB)
	if hashA == "" || hashB == "" {
		return errors.New("block_hash_a and block_hash_b are required")
	}
	if strings.EqualFold(hashA, hashB) {
		return errors.New("equivocation evidence requires two different block hashes")
	}
	validatorAddr := strings.TrimSpace(p.Validator)
	if err := ValidateAddress(validatorAddr); err != nil {
		return fmt.Errorf("invalid evidence validator address: %w", err)
	}
	val := s.validatorByAddress(validatorAddr)
	if val == nil {
		return fmt.Errorf("validator %s does not exist", validatorAddr)
	}

	s.ensureSlashingMap()
	if _, exists := s.SlashingEvidence[evidenceID]; exists {
		return fmt.Errorf("evidence %s is already recorded", evidenceID)
	}
	dedup := evidenceDedupKey(validatorAddr, p.Height, kind)
	for _, ev := range s.SlashingEvidence {
		if evidenceDedupKey(ev.Validator, ev.Height, ev.Kind) == dedup {
			return fmt.Errorf("double-sign by %s at height %d (%s) is already recorded as %s", validatorAddr, p.Height, kind, ev.EvidenceID)
		}
	}

	msgA, err := EvidenceSignBytes(s.ChainID, kind, p.Height, p.Round, hashA)
	if err != nil {
		return err
	}
	msgB, err := EvidenceSignBytes(s.ChainID, kind, p.Height, p.Round, hashB)
	if err != nil {
		return err
	}
	if err := VerifyBytes(val.PubKey, msgA, strings.TrimSpace(p.SignatureA)); err != nil {
		return fmt.Errorf("evidence signature_a verification failed: %w", err)
	}
	if err := VerifyBytes(val.PubKey, msgB, strings.TrimSpace(p.SignatureB)); err != nil {
		return fmt.Errorf("evidence signature_b verification failed: %w", err)
	}

	if val.Active && val.VotingPower > 0 {
		remaining := 0
		for _, v := range ActiveValidators(s.Validators) {
			if v.Address != val.Address {
				remaining++
			}
		}
		if remaining == 0 {
			return errors.New("slashing rejected: jailing this validator would leave 0 active validators")
		}
	}

	slashed := val.SelfBond / (10000 / SlashFractionBps)
	if slashed > val.SelfBond {
		slashed = val.SelfBond
	}
	treasury := s.getOrCreateAccount(TreasuryAddress)
	newTreasury, err := safeAddUint64(treasury.Balance, slashed)
	if err != nil {
		return errors.New("treasury balance overflow while applying slash")
	}
	val.SelfBond -= slashed
	treasury.Balance = newTreasury

	val.SlashCount++
	val.Jailed = true
	val.Active = false
	until, err := safeAddUint64(s.Height, JailDurationBlocks)
	if err != nil {
		return err
	}
	val.JailedUntilHeight = until

	s.SlashingEvidence[evidenceID] = EquivocationEvidence{
		EvidenceID:     evidenceID,
		Validator:      validatorAddr,
		ValidatorID:    val.ID,
		Height:         p.Height,
		Round:          p.Round,
		Kind:           kind,
		BlockHashA:     hashA,
		SignatureA:     strings.TrimSpace(p.SignatureA),
		BlockHashB:     hashB,
		SignatureB:     strings.TrimSpace(p.SignatureB),
		SlashedAmount:  slashed,
		SubmittedBy:    sender.Address,
		RecordedHeight: blockHeight,
	}
	return nil
}

func (s *ChainState) applyUnjailValidator(tx Transaction) error {
	val := s.validatorByAddress(tx.From)
	if val == nil {
		return fmt.Errorf("sender %s is not a validator", tx.From)
	}
	if !val.Jailed {
		return fmt.Errorf("validator %s is not jailed", val.ID)
	}
	if s.Height < val.JailedUntilHeight {
		return fmt.Errorf("validator %s is jailed until height %d (current height %d)", val.ID, val.JailedUntilHeight, s.Height)
	}
	if val.SelfBond < s.MinSelfBond {
		return fmt.Errorf("validator %s self_bond %d is below minimum %d", val.ID, val.SelfBond, s.MinSelfBond)
	}
	val.Jailed = false
	val.JailedUntilHeight = 0
	val.Active = true
	return nil
}

// JailedValidator is a jailed validator summary returned by GET /slashing/evidence.
type JailedValidator struct {
	ID                string `json:"id"`
	Address           string `json:"address"`
	SelfBond          uint64 `json:"self_bond"`
	SlashCount        uint64 `json:"slash_count"`
	JailedUntilHeight uint64 `json:"jailed_until_height"`
}

// SlashingReport is the deterministic response of GET /slashing/evidence.
type SlashingReport struct {
	Evidence          []EquivocationEvidence `json:"evidence"`
	JailedValidators  []JailedValidator      `json:"jailed_validators"`
	TotalSlashedU0AIG uint64                 `json:"total_slashed_u0aig"`
}

// SlashingReport builds the read-only slashing view. Slices are never nil.
func (s *ChainState) SlashingReport() SlashingReport {
	report := SlashingReport{
		Evidence:         make([]EquivocationEvidence, 0, len(s.SlashingEvidence)),
		JailedValidators: make([]JailedValidator, 0),
	}
	report.Evidence = append(report.Evidence, sortedSlashingEvidence(s.SlashingEvidence)...)
	for _, ev := range s.SlashingEvidence {
		report.TotalSlashedU0AIG += ev.SlashedAmount
	}
	for _, v := range s.Validators {
		if v != nil && v.Jailed {
			report.JailedValidators = append(report.JailedValidators, JailedValidator{
				ID:                v.ID,
				Address:           v.Address,
				SelfBond:          v.SelfBond,
				SlashCount:        v.SlashCount,
				JailedUntilHeight: v.JailedUntilHeight,
			})
		}
	}
	sort.Slice(report.JailedValidators, func(i, j int) bool { return report.JailedValidators[i].ID < report.JailedValidators[j].ID })
	return report
}

func (n *Node) registerSlashingRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/slashing/evidence", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.StateSnapshot().SlashingReport())
	})
}
