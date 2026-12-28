package chain

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// v3.0.0: Cross-Chain BFT Light-Client Assurance Proofs & Multi-Chain Federation.

const (
	TxTypeFederationRegisterChain = "federation_register_chain"
	TxTypeFederationSubmitProof   = "federation_submit_proof"

	LightClientProofSchemaVersion = "3.0"

	FederationSubjectBlockHeader = "block_header"
	FederationSubjectAttestation = "attestation"
	FederationSubjectService     = "service"
	FederationSubjectPolicy      = "policy"
	FederationSubjectTx          = "tx"

	DefaultFederationMinQuorumBps = uint64(6667)
	maxFederationChainIDLen       = 128
	maxFederationDescLen          = 512
	maxFederationRPCURLLen        = 512
	maxFederationValidators       = 256
)

// FederatedValidator identifies a trusted validator on a 0AI chain for BFT light-client verification.
type FederatedValidator struct {
	ID          string `json:"id,omitempty"`
	Address     string `json:"address"`
	PubKey      string `json:"pub_key"`
	VotingPower uint64 `json:"voting_power"`
}

// LightClientAssuranceProof is a self-contained portable cryptographic proof of an on-chain
// assurance object (block header, attestation, service, policy, or transaction) anchored to a
// finalized BFT block header and >= 2/3+1 Ed25519 commit certificate.
type LightClientAssuranceProof struct {
	SchemaVersion     string               `json:"schema_version"`
	ProofID           string               `json:"proof_id"`
	ChainID           string               `json:"chain_id"`
	Height            uint64               `json:"height"`
	BlockHash         string               `json:"block_hash"`
	StateRoot         string               `json:"state_root"`
	TxRoot            string               `json:"tx_root"`
	Timestamp         string               `json:"timestamp"`
	Header            BlockHeader          `json:"header"`
	ValidatorSet      []FederatedValidator `json:"validator_set"`
	ValidatorSetHash  string               `json:"validator_set_hash"`
	TotalVotingPower  uint64               `json:"total_voting_power"`
	QuorumVotingPower uint64               `json:"quorum_voting_power"`
	Commit            *CommitCertificate   `json:"commit"`
	SubjectType       string               `json:"subject_type"`
	SubjectID         string               `json:"subject_id"`
	SubjectDigest     string               `json:"subject_digest"`
	SubjectData       json.RawMessage      `json:"subject_data,omitempty"`
	TxProof           *TxMerkleProof       `json:"tx_proof,omitempty"`
}

// FederatedChain stores a registered peer 0AI chain's trusted validator set and sync progress.
type FederatedChain struct {
	ChainID              string               `json:"chain_id"`
	Description          string               `json:"description,omitempty"`
	RPCURL               string               `json:"rpc_url,omitempty"`
	Validators           []FederatedValidator `json:"validators"`
	ValidatorSetHash     string               `json:"validator_set_hash"`
	TotalVotingPower     uint64               `json:"total_voting_power"`
	QuorumVotingPower    uint64               `json:"quorum_voting_power"`
	MinQuorumBps         uint64               `json:"min_quorum_bps,omitempty"`
	LatestVerifiedHeight uint64               `json:"latest_verified_height"`
	VerifiedProofCount   uint64               `json:"verified_proof_count"`
	RegisteredBy         string               `json:"registered_by"`
	RegisteredHeight     uint64               `json:"registered_height"`
	UpdatedHeight        uint64               `json:"updated_height"`
}

// FederatedProofRecord records a verified cross-chain BFT light-client assurance proof in state.
type FederatedProofRecord struct {
	ProofID          string `json:"proof_id"`
	SourceChainID    string `json:"source_chain_id"`
	SourceHeight     uint64 `json:"source_height"`
	SourceBlockHash  string `json:"source_block_hash"`
	SourceStateRoot  string `json:"source_state_root"`
	SourceTimestamp  string `json:"source_timestamp"`
	SubjectType      string `json:"subject_type"`
	SubjectID        string `json:"subject_id"`
	SubjectDigest    string `json:"subject_digest"`
	TxHash           string `json:"tx_hash,omitempty"`
	VotedPower       uint64 `json:"voted_power"`
	QuorumPower      uint64 `json:"quorum_power"`
	SubmittedBy      string `json:"submitted_by"`
	VerifiedAtHeight uint64 `json:"verified_at_height"`
	SubmitTxHash     string `json:"submit_tx_hash"`
}

// FederationRegisterChainPayload registers or updates a trusted peer 0AI chain.
type FederationRegisterChainPayload struct {
	ChainID      string               `json:"chain_id"`
	Description  string               `json:"description,omitempty"`
	RPCURL       string               `json:"rpc_url,omitempty"`
	Validators   []FederatedValidator `json:"validators"`
	MinQuorumBps uint64               `json:"min_quorum_bps,omitempty"`
}

// FederationSubmitProofPayload submits a portable BFT light-client assurance proof from a registered peer chain.
type FederationSubmitProofPayload struct {
	Proof LightClientAssuranceProof `json:"proof"`
}

// LightClientProofOptions selects which block and assurance object to export in a light-client proof.
type LightClientProofOptions struct {
	Height        uint64
	HasHeight     bool
	TxHash        string
	AttestationID string
	ServiceID     string
	PolicyID      string
}

func (s *ChainState) ensureFederationMaps() {
	if s.FederatedChains == nil {
		s.FederatedChains = make(map[string]*FederatedChain)
	}
	if s.FederatedProofs == nil {
		s.FederatedProofs = make(map[string]*FederatedProofRecord)
	}
}

func cloneFederatedChain(c *FederatedChain) *FederatedChain {
	if c == nil {
		return nil
	}
	cp := *c
	if len(c.Validators) > 0 {
		cp.Validators = append([]FederatedValidator(nil), c.Validators...)
	}
	return &cp
}

func cloneFederatedProofRecord(r *FederatedProofRecord) *FederatedProofRecord {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}

// sortedFederatedChains returns peer chains sorted by chain_id, or nil when empty (preserving omitempty state roots).
func sortedFederatedChains(m map[string]*FederatedChain) []FederatedChain {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v != nil {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	out := make([]FederatedChain, 0, len(keys))
	for _, k := range keys {
		out = append(out, *cloneFederatedChain(m[k]))
	}
	return out
}

// sortedFederatedProofs returns verified cross-chain proofs sorted by proof_id, or nil when empty.
func sortedFederatedProofs(m map[string]*FederatedProofRecord) []FederatedProofRecord {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v != nil {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	out := make([]FederatedProofRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, *m[k])
	}
	return out
}

// NormalizeFederatedValidators validates, canonicalizes, and sorts a validator set by address.
func NormalizeFederatedValidators(in []FederatedValidator) ([]FederatedValidator, uint64, error) {
	if len(in) == 0 {
		return nil, 0, errors.New("validator set must contain at least one validator")
	}
	if len(in) > maxFederationValidators {
		return nil, 0, fmt.Errorf("validator set exceeds maximum of %d validators", maxFederationValidators)
	}
	seenAddr := make(map[string]struct{}, len(in))
	seenPub := make(map[string]struct{}, len(in))
	out := make([]FederatedValidator, 0, len(in))
	var totalPower uint64

	for idx, v := range in {
		pubHex := strings.ToLower(strings.TrimSpace(v.PubKey))
		pubBytes, err := ParsePubKeyHex(pubHex)
		if err != nil {
			return nil, 0, fmt.Errorf("validator[%d] invalid pub_key: %w", idx, err)
		}
		derivedAddr := AddressFromPubKey(pubBytes)
		addr := strings.TrimSpace(v.Address)
		if addr == "" {
			addr = derivedAddr
		} else if addr != derivedAddr {
			return nil, 0, fmt.Errorf("validator[%d] address %s does not match pub_key address %s", idx, addr, derivedAddr)
		}
		if v.VotingPower == 0 {
			return nil, 0, fmt.Errorf("validator[%d] (%s) voting_power must be > 0", idx, addr)
		}
		if _, dup := seenAddr[addr]; dup {
			return nil, 0, fmt.Errorf("duplicate validator address %s", addr)
		}
		if _, dup := seenPub[pubHex]; dup {
			return nil, 0, fmt.Errorf("duplicate validator pub_key %s", pubHex)
		}
		seenAddr[addr] = struct{}{}
		seenPub[pubHex] = struct{}{}
		totalPower += v.VotingPower
		out = append(out, FederatedValidator{
			ID:          strings.TrimSpace(v.ID),
			Address:     addr,
			PubKey:      pubHex,
			VotingPower: v.VotingPower,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Address < out[j].Address
	})
	return out, totalPower, nil
}

// FederatedValidatorSetHash computes a deterministic SHA-256 commitment over a normalized validator set.
func FederatedValidatorSetHash(vals []FederatedValidator) string {
	normalized, _, err := NormalizeFederatedValidators(vals)
	if err != nil {
		return ZeroHash
	}
	raw, err := CanonicalJSON(normalized)
	if err != nil {
		return ZeroHash
	}
	return SHA256Hex(raw)
}

// FederatedValidatorsFromState converts active, non-jailed validators from ChainState into FederatedValidators.
func FederatedValidatorsFromState(vals map[string]*Validator) []FederatedValidator {
	out := make([]FederatedValidator, 0, len(vals))
	for _, v := range vals {
		if v == nil || !v.Active || v.Jailed || v.VotingPower == 0 {
			continue
		}
		out = append(out, FederatedValidator{
			ID:          v.ID,
			Address:     v.Address,
			PubKey:      strings.ToLower(strings.TrimSpace(v.PubKey)),
			VotingPower: v.VotingPower,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Address < out[j].Address
	})
	return out
}

func federatedValidatorsToMap(vals []FederatedValidator) map[string]*Validator {
	m := make(map[string]*Validator, len(vals))
	for i, v := range vals {
		id := v.ID
		if id == "" {
			id = fmt.Sprintf("fed-val-%d", i+1)
		}
		m[id] = &Validator{
			ID:          id,
			Address:     v.Address,
			PubKey:      strings.ToLower(strings.TrimSpace(v.PubKey)),
			VotingPower: v.VotingPower,
			Active:      true,
		}
	}
	return m
}

// ComputeProofID returns the deterministic SHA-256 identifier of a LightClientAssuranceProof.
func (p LightClientAssuranceProof) ComputeProofID() string {
	payload := struct {
		ChainID       string `json:"chain_id"`
		Height        uint64 `json:"height"`
		BlockHash     string `json:"block_hash"`
		StateRoot     string `json:"state_root"`
		SubjectType   string `json:"subject_type"`
		SubjectID     string `json:"subject_id"`
		SubjectDigest string `json:"subject_digest"`
	}{
		ChainID:       strings.TrimSpace(p.ChainID),
		Height:        p.Height,
		BlockHash:     strings.ToLower(strings.TrimSpace(p.BlockHash)),
		StateRoot:     strings.ToLower(strings.TrimSpace(p.StateRoot)),
		SubjectType:   strings.TrimSpace(p.SubjectType),
		SubjectID:     strings.TrimSpace(p.SubjectID),
		SubjectDigest: strings.ToLower(strings.TrimSpace(p.SubjectDigest)),
	}
	raw, err := CanonicalJSON(payload)
	if err != nil {
		return ZeroHash
	}
	return SHA256Hex(raw)
}

func canonicalRawJSONDigest(raw json.RawMessage) (string, error) {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("decode subject_data JSON: %w", err)
	}
	canon, err := CanonicalJSON(parsed)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canon), nil
}

func requiredFederationQuorum(totalPower, minQuorumBps uint64) uint64 {
	bftQuorum := QuorumVotingPower(totalPower)
	if minQuorumBps <= DefaultFederationMinQuorumBps {
		return bftQuorum
	}
	bpsQuorum := (totalPower*minQuorumBps + 9999) / 10000
	if bpsQuorum < bftQuorum {
		return bftQuorum
	}
	return bpsQuorum
}

// VerifyAssuranceProof verifies a portable BFT light-client assurance proof offline.
// When trusted is non-nil, the peer chain's trusted validator set and quorum policy are authoritative;
// when trusted is nil, the proof's embedded validator_set is validated for self-consistency and BFT quorum.
func VerifyAssuranceProof(proof LightClientAssuranceProof, trusted *FederatedChain) (uint64, uint64, error) {
	chainID := strings.TrimSpace(proof.ChainID)
	if chainID == "" {
		return 0, 0, errors.New("proof chain_id is required")
	}
	if trusted != nil && strings.TrimSpace(trusted.ChainID) != "" && chainID != strings.TrimSpace(trusted.ChainID) {
		return 0, 0, fmt.Errorf("proof chain_id %q does not match trusted chain_id %q", chainID, trusted.ChainID)
	}
	if proof.Header.ChainID != chainID {
		return 0, 0, fmt.Errorf("header chain_id %q does not match proof chain_id %q", proof.Header.ChainID, chainID)
	}
	if proof.Header.Height != proof.Height {
		return 0, 0, fmt.Errorf("header height %d does not match proof height %d", proof.Header.Height, proof.Height)
	}
	if !strings.EqualFold(proof.Header.StateRoot, proof.StateRoot) {
		return 0, 0, fmt.Errorf("header state_root %s does not match proof state_root %s", proof.Header.StateRoot, proof.StateRoot)
	}
	if !strings.EqualFold(proof.Header.TxRoot, proof.TxRoot) {
		return 0, 0, fmt.Errorf("header tx_root %s does not match proof tx_root %s", proof.Header.TxRoot, proof.TxRoot)
	}
	if proof.Header.Timestamp != proof.Timestamp {
		return 0, 0, fmt.Errorf("header timestamp %q does not match proof timestamp %q", proof.Header.Timestamp, proof.Timestamp)
	}

	computedBlockHash, err := ComputeHeaderHash(proof.Header)
	if err != nil {
		return 0, 0, fmt.Errorf("compute header hash: %w", err)
	}
	if !strings.EqualFold(computedBlockHash, proof.BlockHash) {
		return 0, 0, fmt.Errorf("header hash %s does not match proof block_hash %s", computedBlockHash, proof.BlockHash)
	}

	proofVals, proofTotalPower, err := NormalizeFederatedValidators(proof.ValidatorSet)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid proof validator_set: %w", err)
	}
	proofValHash := FederatedValidatorSetHash(proofVals)
	if !strings.EqualFold(proofValHash, proof.ValidatorSetHash) {
		return 0, 0, fmt.Errorf("validator_set_hash mismatch: computed %s, proof %s", proofValHash, proof.ValidatorSetHash)
	}
	if proof.TotalVotingPower != proofTotalPower {
		return 0, 0, fmt.Errorf("total_voting_power mismatch: computed %d, proof %d", proofTotalPower, proof.TotalVotingPower)
	}
	if proof.QuorumVotingPower != QuorumVotingPower(proofTotalPower) {
		return 0, 0, fmt.Errorf("quorum_voting_power mismatch: computed %d, proof %d", QuorumVotingPower(proofTotalPower), proof.QuorumVotingPower)
	}

	verifierVals := proofVals
	verifierTotalPower := proofTotalPower
	minQuorumBps := DefaultFederationMinQuorumBps
	if trusted != nil {
		if len(trusted.Validators) > 0 {
			tv, tPower, err := NormalizeFederatedValidators(trusted.Validators)
			if err != nil {
				return 0, 0, fmt.Errorf("invalid trusted validator set: %w", err)
			}
			verifierVals = tv
			verifierTotalPower = tPower
		}
		if trusted.MinQuorumBps > minQuorumBps {
			minQuorumBps = trusted.MinQuorumBps
		}
	}
	quorumPower := requiredFederationQuorum(verifierTotalPower, minQuorumBps)

	if proof.Commit == nil {
		return 0, quorumPower, errors.New("BFT commit certificate is required")
	}
	valMap := federatedValidatorsToMap(verifierVals)
	blk := Block{Header: proof.Header, Hash: computedBlockHash}
	if err := VerifyCommitCertificate(proof.Commit, blk, valMap); err != nil {
		return 0, quorumPower, fmt.Errorf("BFT commit verification failed: %w", err)
	}

	byAddr := make(map[string]uint64, len(verifierVals))
	for _, v := range verifierVals {
		byAddr[v.Address] = v.VotingPower
	}
	var votedPower uint64
	for _, vote := range proof.Commit.Votes {
		votedPower += byAddr[vote.Validator]
	}
	if votedPower < quorumPower {
		return votedPower, quorumPower, fmt.Errorf("insufficient federation quorum: voted_power=%d < required_quorum=%d (total=%d)",
			votedPower, quorumPower, verifierTotalPower)
	}

	subjectType := strings.TrimSpace(proof.SubjectType)
	if subjectType == "" {
		return votedPower, quorumPower, errors.New("subject_type is required")
	}
	if strings.TrimSpace(proof.SubjectID) == "" {
		return votedPower, quorumPower, errors.New("subject_id is required")
	}
	digestRaw, err := hex.DecodeString(strings.TrimSpace(proof.SubjectDigest))
	if err != nil || len(digestRaw) != 32 {
		return votedPower, quorumPower, errors.New("subject_digest must be a 32-byte hex SHA-256 digest")
	}
	if subjectType == FederationSubjectBlockHeader {
		if !strings.EqualFold(proof.SubjectDigest, proof.StateRoot) {
			return votedPower, quorumPower, fmt.Errorf("block_header subject_digest %s must equal state_root %s", proof.SubjectDigest, proof.StateRoot)
		}
	}
	if len(proof.SubjectData) > 0 {
		computedDigest, err := canonicalRawJSONDigest(proof.SubjectData)
		if err != nil {
			return votedPower, quorumPower, err
		}
		if !strings.EqualFold(computedDigest, proof.SubjectDigest) {
			return votedPower, quorumPower, fmt.Errorf("subject_data digest mismatch: computed %s, proof %s", computedDigest, proof.SubjectDigest)
		}
	}

	if proof.TxProof != nil {
		if err := VerifyMerkleProof(*proof.TxProof); err != nil {
			return votedPower, quorumPower, fmt.Errorf("tx merkle proof invalid: %w", err)
		}
		if !strings.EqualFold(proof.TxProof.TxMerkleRoot, proof.Header.TxRoot) {
			return votedPower, quorumPower, fmt.Errorf("tx_proof merkle root %s does not match header tx_root %s", proof.TxProof.TxMerkleRoot, proof.Header.TxRoot)
		}
		if !strings.EqualFold(proof.TxProof.BlockHash, computedBlockHash) {
			return votedPower, quorumPower, fmt.Errorf("tx_proof block_hash %s does not match header hash %s", proof.TxProof.BlockHash, computedBlockHash)
		}
		if proof.TxProof.BlockHeight != proof.Height {
			return votedPower, quorumPower, fmt.Errorf("tx_proof block_height %d does not match proof height %d", proof.TxProof.BlockHeight, proof.Height)
		}
	} else if subjectType == FederationSubjectTx {
		return votedPower, quorumPower, errors.New("tx_proof is required for subject_type=tx")
	}

	expectedID := proof.ComputeProofID()
	if strings.TrimSpace(proof.ProofID) != "" && !strings.EqualFold(proof.ProofID, expectedID) {
		return votedPower, quorumPower, fmt.Errorf("proof_id mismatch: computed %s, proof %s", expectedID, proof.ProofID)
	}
	return votedPower, quorumPower, nil
}

// BuildLightClientAssuranceProof builds a portable BFT light-client assurance proof from the node's committed blocks and state.
func (n *Node) BuildLightClientAssuranceProof(opts LightClientProofOptions) (LightClientAssuranceProof, bool, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	if len(n.blocks) == 0 {
		return LightClientAssuranceProof{}, false, errors.New("no blocks available")
	}

	var (
		targetHeight  uint64
		subjectType   = FederationSubjectBlockHeader
		subjectID     string
		subjectDigest string
		subjectData   json.RawMessage
		txHashToProve string
	)

	switch {
	case strings.TrimSpace(opts.TxHash) != "":
		want := strings.TrimSpace(opts.TxHash)
		loc, ok := n.txIndex[want]
		if !ok {
			for h, l := range n.txIndex {
				if strings.EqualFold(h, want) {
					loc, ok = l, true
					want = h
					break
				}
			}
		}
		if !ok || loc.Height < n.baseHeight {
			return LightClientAssuranceProof{}, false, nil
		}
		targetHeight = loc.Height
		if opts.HasHeight && opts.Height != loc.Height {
			return LightClientAssuranceProof{}, false, fmt.Errorf("transaction %s was committed at height %d, not %d", want, loc.Height, opts.Height)
		}
		subjectType = FederationSubjectTx
		subjectID = want
		subjectDigest = strings.ToLower(want)
		txHashToProve = want

	case strings.TrimSpace(opts.AttestationID) != "":
		attID := strings.TrimSpace(opts.AttestationID)
		att, ok := n.state.Attestations[attID]
		if !ok || att == nil {
			return LightClientAssuranceProof{}, false, nil
		}
		raw, err := CanonicalJSON(att)
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		subjectType = FederationSubjectAttestation
		subjectID = att.ID
		subjectData = raw
		digest, err := canonicalRawJSONDigest(raw)
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		subjectDigest = digest
		if opts.HasHeight {
			targetHeight = opts.Height
		} else if att.Height > 0 && att.Height >= n.baseHeight {
			targetHeight = att.Height
		} else {
			targetHeight = n.state.Height
		}
		if att.TxHash != "" && att.Height == targetHeight {
			txHashToProve = att.TxHash
		}

	case strings.TrimSpace(opts.ServiceID) != "":
		svcID := strings.TrimSpace(opts.ServiceID)
		svc, ok := n.state.Services[svcID]
		if !ok || svc == nil {
			return LightClientAssuranceProof{}, false, nil
		}
		raw, err := CanonicalJSON(svc)
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		subjectType = FederationSubjectService
		subjectID = svc.ServiceID
		subjectData = raw
		digest, err := canonicalRawJSONDigest(raw)
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		subjectDigest = digest
		if opts.HasHeight {
			targetHeight = opts.Height
		} else {
			targetHeight = n.state.Height
		}

	case strings.TrimSpace(opts.PolicyID) != "":
		polID := strings.TrimSpace(opts.PolicyID)
		pol, ok := n.state.Policies[polID]
		if !ok {
			return LightClientAssuranceProof{}, false, nil
		}
		raw, err := CanonicalJSON(pol)
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		subjectType = FederationSubjectPolicy
		subjectID = pol.PolicyID
		subjectData = raw
		digest, err := canonicalRawJSONDigest(raw)
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		subjectDigest = digest
		if opts.HasHeight {
			targetHeight = opts.Height
		} else {
			targetHeight = n.state.Height
		}

	default:
		if opts.HasHeight {
			targetHeight = opts.Height
		} else {
			targetHeight = n.state.Height
		}
	}

	if targetHeight < n.baseHeight || targetHeight-n.baseHeight >= uint64(len(n.blocks)) {
		return LightClientAssuranceProof{}, false, nil
	}
	block := n.blocks[targetHeight-n.baseHeight]
	if block.Commit == nil {
		return LightClientAssuranceProof{}, true, fmt.Errorf("block %d has no BFT commit certificate (commit at least one block >= 1)", targetHeight)
	}

	blockHash := block.Hash
	if blockHash == "" {
		h, err := block.ComputeHash()
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		blockHash = h
	}

	if subjectType == FederationSubjectBlockHeader {
		subjectID = fmt.Sprintf("%s:%d", block.Header.ChainID, block.Header.Height)
		subjectDigest = block.Header.StateRoot
	}

	fedVals := FederatedValidatorsFromState(n.state.Validators)
	if len(fedVals) == 0 {
		return LightClientAssuranceProof{}, true, errors.New("no active validators in state")
	}
	var totalPower uint64
	for _, v := range fedVals {
		totalPower += v.VotingPower
	}
	valSetHash := FederatedValidatorSetHash(fedVals)

	var txProof *TxMerkleProof
	if txHashToProve != "" {
		mp, err := BuildTxMerkleProof(block, txHashToProve)
		if err != nil {
			return LightClientAssuranceProof{}, true, err
		}
		txProof = &mp
	}

	proof := LightClientAssuranceProof{
		SchemaVersion:     LightClientProofSchemaVersion,
		ChainID:           block.Header.ChainID,
		Height:            block.Header.Height,
		BlockHash:         blockHash,
		StateRoot:         block.Header.StateRoot,
		TxRoot:            block.Header.TxRoot,
		Timestamp:         block.Header.Timestamp,
		Header:            block.Header,
		ValidatorSet:      fedVals,
		ValidatorSetHash:  valSetHash,
		TotalVotingPower:  totalPower,
		QuorumVotingPower: QuorumVotingPower(totalPower),
		Commit:            block.Commit,
		SubjectType:       subjectType,
		SubjectID:         subjectID,
		SubjectDigest:     subjectDigest,
		SubjectData:       subjectData,
		TxProof:           txProof,
	}
	proof.ProofID = proof.ComputeProofID()
	return proof, true, nil
}

func (s *ChainState) applyFederationRegisterChain(tx Transaction, sender *Account, blockHeight uint64) error {
	if !s.isActiveUnjailedValidatorAddress(tx.From) {
		return fmt.Errorf("federation_register_chain requires an active, non-jailed validator; %s is not authorized", tx.From)
	}
	var p FederationRegisterChainPayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode federation_register_chain payload: %w", err)
	}
	peerChainID := strings.TrimSpace(p.ChainID)
	if peerChainID == "" {
		return errors.New("chain_id is required")
	}
	if len(peerChainID) > maxFederationChainIDLen {
		return fmt.Errorf("chain_id exceeds %d bytes", maxFederationChainIDLen)
	}
	if peerChainID == s.ChainID {
		return fmt.Errorf("cannot register local chain %q as a federated peer", s.ChainID)
	}
	desc := strings.TrimSpace(p.Description)
	if len(desc) > maxFederationDescLen {
		return fmt.Errorf("description exceeds %d bytes", maxFederationDescLen)
	}
	rpcURL := strings.TrimSpace(p.RPCURL)
	if len(rpcURL) > maxFederationRPCURLLen {
		return fmt.Errorf("rpc_url exceeds %d bytes", maxFederationRPCURLLen)
	}
	if p.MinQuorumBps != 0 && (p.MinQuorumBps < DefaultFederationMinQuorumBps || p.MinQuorumBps > 10000) {
		return fmt.Errorf("min_quorum_bps must be between %d and 10000", DefaultFederationMinQuorumBps)
	}
	vals, totalPower, err := NormalizeFederatedValidators(p.Validators)
	if err != nil {
		return err
	}

	minQuorumBps := p.MinQuorumBps
	if minQuorumBps == 0 {
		minQuorumBps = DefaultFederationMinQuorumBps
	}

	s.ensureFederationMaps()
	regBy := tx.From
	regHeight := blockHeight
	var latestHeight, proofCount uint64
	if existing, ok := s.FederatedChains[peerChainID]; ok && existing != nil {
		regBy = existing.RegisteredBy
		regHeight = existing.RegisteredHeight
		latestHeight = existing.LatestVerifiedHeight
		proofCount = existing.VerifiedProofCount
	}

	sender.Balance -= tx.Fee
	s.FederatedChains[peerChainID] = &FederatedChain{
		ChainID:              peerChainID,
		Description:          desc,
		RPCURL:               rpcURL,
		Validators:           vals,
		ValidatorSetHash:     FederatedValidatorSetHash(vals),
		TotalVotingPower:     totalPower,
		QuorumVotingPower:    requiredFederationQuorum(totalPower, minQuorumBps),
		MinQuorumBps:         minQuorumBps,
		LatestVerifiedHeight: latestHeight,
		VerifiedProofCount:   proofCount,
		RegisteredBy:         regBy,
		RegisteredHeight:     regHeight,
		UpdatedHeight:        blockHeight,
	}
	return nil
}

func (s *ChainState) applyFederationSubmitProof(tx Transaction, sender *Account, blockHeight uint64) error {
	var p FederationSubmitProofPayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode federation_submit_proof payload: %w", err)
	}
	s.ensureFederationMaps()
	peerChainID := strings.TrimSpace(p.Proof.ChainID)
	peer, ok := s.FederatedChains[peerChainID]
	if !ok || peer == nil {
		return fmt.Errorf("federated peer chain %q is not registered", peerChainID)
	}

	votedPower, quorumPower, err := VerifyAssuranceProof(p.Proof, peer)
	if err != nil {
		return fmt.Errorf("invalid cross-chain assurance proof: %w", err)
	}

	proofID := p.Proof.ComputeProofID()
	if _, exists := s.FederatedProofs[proofID]; exists {
		return fmt.Errorf("duplicate cross-chain proof %s already verified", proofID)
	}
	if p.Proof.Height < peer.LatestVerifiedHeight {
		return fmt.Errorf("stale proof height %d < latest verified height %d for peer chain %q",
			p.Proof.Height, peer.LatestVerifiedHeight, peerChainID)
	}

	var provenTxHash string
	if p.Proof.TxProof != nil {
		provenTxHash = p.Proof.TxProof.TxHash
	}

	sender.Balance -= tx.Fee
	s.FederatedProofs[proofID] = &FederatedProofRecord{
		ProofID:          proofID,
		SourceChainID:    peerChainID,
		SourceHeight:     p.Proof.Height,
		SourceBlockHash:  strings.ToLower(p.Proof.BlockHash),
		SourceStateRoot:  strings.ToLower(p.Proof.StateRoot),
		SourceTimestamp:  p.Proof.Timestamp,
		SubjectType:      strings.TrimSpace(p.Proof.SubjectType),
		SubjectID:        strings.TrimSpace(p.Proof.SubjectID),
		SubjectDigest:    strings.ToLower(strings.TrimSpace(p.Proof.SubjectDigest)),
		TxHash:           provenTxHash,
		VotedPower:       votedPower,
		QuorumPower:      quorumPower,
		SubmittedBy:      tx.From,
		VerifiedAtHeight: blockHeight,
		SubmitTxHash:     tx.Hash,
	}
	if p.Proof.Height > peer.LatestVerifiedHeight {
		peer.LatestVerifiedHeight = p.Proof.Height
	}
	peer.VerifiedProofCount++
	return nil
}

// FederatedChainList returns registered peer chains sorted by chain_id (never nil).
func (s *ChainState) FederatedChainList() []FederatedChain {
	out := sortedFederatedChains(s.FederatedChains)
	if out == nil {
		return []FederatedChain{}
	}
	return out
}

// FederatedProofList returns verified cross-chain proofs, optionally filtered by source chain_id (never nil).
func (s *ChainState) FederatedProofList(chainIDFilter string) []FederatedProofRecord {
	filter := strings.TrimSpace(chainIDFilter)
	all := sortedFederatedProofs(s.FederatedProofs)
	out := make([]FederatedProofRecord, 0, len(all))
	for _, r := range all {
		if filter != "" && r.SourceChainID != filter {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceChainID != out[j].SourceChainID {
			return out[i].SourceChainID < out[j].SourceChainID
		}
		if out[i].SourceHeight != out[j].SourceHeight {
			return out[i].SourceHeight > out[j].SourceHeight
		}
		return out[i].ProofID < out[j].ProofID
	})
	return out
}

func (n *Node) registerFederationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/light-client/proof", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		q := r.URL.Query()
		opts := LightClientProofOptions{
			TxHash:        strings.TrimSpace(q.Get("tx_hash")),
			AttestationID: strings.TrimSpace(q.Get("attestation_id")),
			ServiceID:     strings.TrimSpace(q.Get("service_id")),
			PolicyID:      strings.TrimSpace(q.Get("policy_id")),
		}
		if opts.ServiceID == "" {
			opts.ServiceID = strings.TrimSpace(q.Get("model_id"))
		}
		if rawH := strings.TrimSpace(q.Get("height")); rawH != "" {
			h, err := strconv.ParseUint(rawH, 10, 64)
			if err != nil {
				writeRPCError(w, http.StatusBadRequest, "invalid height parameter")
				return
			}
			opts.Height = h
			opts.HasHeight = true
		}
		proof, found, err := n.BuildLightClientAssuranceProof(opts)
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !found {
			writeRPCError(w, http.StatusNotFound, "requested block or assurance subject not found")
			return
		}
		writeRPCJSON(w, http.StatusOK, proof)
	})

	mux.HandleFunc("/federation/chains", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		st := n.StateSnapshot()
		chains := st.FederatedChainList()
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"chain_id": st.ChainID,
			"count":    len(chains),
			"chains":   chains,
		})
	})

	mux.HandleFunc("/federation/proofs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		st := n.StateSnapshot()
		chainID := strings.TrimSpace(r.URL.Query().Get("chain_id"))
		proofs := st.FederatedProofList(chainID)
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"chain_id": st.ChainID,
			"filter":   chainID,
			"count":    len(proofs),
			"proofs":   proofs,
		})
	})
}
