package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultChainID        = "0ai-assurance-1"
	DefaultBaseDenom      = "u0aig"
	DefaultDisplayDenom   = "0AIG"
	DefaultProposalBond   = uint64(10_000_000)
	DefaultMinSelfBond    = uint64(500_000_000)
	DefaultMinAuditorBond = uint64(25_000_000)
	DefaultInitialBalance = uint64(10_000_000_000)
	TreasuryAddress       = "0ai10000000000000000000000000000000000000001"
	ZeroHash              = "0000000000000000000000000000000000000000000000000000000000000000"
)

// Supported transaction types on the 0AI Assurance Network appchain.
const (
	TxTypeTransfer          = "transfer"
	TxTypeValidatorUpdate   = "validator_update"
	TxTypeGovPropose        = "gov_propose"
	TxTypeGovVote           = "gov_vote"
	TxTypeGovTally          = "gov_tally"
	TxTypeAttestationSubmit = "attestation_submit"
)

// Governance proposal statuses and vote options.
const (
	ProposalStatusVoting   = "voting"
	ProposalStatusPassed   = "passed"
	ProposalStatusRejected = "rejected"
	ProposalStatusVetoed   = "vetoed"

	VoteOptionYes     = "yes"
	VoteOptionNo      = "no"
	VoteOptionAbstain = "abstain"
	VoteOptionVeto    = "veto"

	HouseTokenHouse    = "token_house"
	HouseSafetyCouncil = "safety_council"

	VerdictPass        = "pass"
	VerdictFail        = "fail"
	VerdictConditional = "conditional"
)

// GenesisAccount seeds an initial account balance at genesis.
type GenesisAccount struct {
	Address    string `json:"address"`
	Balance    uint64 `json:"balance"`
	Reputation uint64 `json:"reputation,omitempty"`
}

// GenesisConfig defines the immutable starting parameters and state of a 0AI chain.
type GenesisConfig struct {
	ChainID        string           `json:"chain_id"`
	GenesisTime    string           `json:"genesis_time"`
	BaseDenom      string           `json:"base_denom"`
	DisplayDenom   string           `json:"display_denom"`
	ProposalBond   uint64           `json:"proposal_bond"`
	MinSelfBond    uint64           `json:"min_self_bond"`
	MinAuditorBond uint64           `json:"min_auditor_bond"`
	Accounts       []GenesisAccount `json:"accounts"`
	Validators     []Validator      `json:"validators"`
}

// Account tracks balance, replay-protection nonce, and 0AIR reputation.
type Account struct {
	Address    string `json:"address"`
	Balance    uint64 `json:"balance"`
	Nonce      uint64 `json:"nonce"`
	Reputation uint64 `json:"reputation"`
}

// Validator represents an active or inactive validator in the appchain validator set.
type Validator struct {
	ID          string `json:"id"`
	Moniker     string `json:"moniker"`
	Address     string `json:"address"`
	PubKey      string `json:"pub_key"`
	VotingPower uint64 `json:"voting_power"`
	SelfBond    uint64 `json:"self_bond"`
	Active      bool   `json:"active"`

	// Milestone 8 slashing state. omitempty keeps pre-v1.4.0 validator JSON and state roots unchanged.
	Jailed            bool   `json:"jailed,omitempty"`
	JailedUntilHeight uint64 `json:"jailed_until_height,omitempty"`
	SlashCount        uint64 `json:"slash_count,omitempty"`
}

// VoteRecord stores a single voter's weighted governance vote.
type VoteRecord struct {
	Voter  string `json:"voter"`
	Option string `json:"option"`
	House  string `json:"house"`
	Weight uint64 `json:"weight"`
	Height uint64 `json:"height"`
}

// TallyResult stores the weighted totals of a tallied governance proposal.
type TallyResult struct {
	Yes     uint64 `json:"yes"`
	No      uint64 `json:"no"`
	Abstain uint64 `json:"abstain"`
	Veto    uint64 `json:"veto"`
	Total   uint64 `json:"total"`
}

// Proposal represents an on-chain governance proposal.
type Proposal struct {
	ID             uint64                `json:"id"`
	Proposer       string                `json:"proposer"`
	Title          string                `json:"title"`
	Description    string                `json:"description"`
	Category       string                `json:"category"`
	House          string                `json:"house"`
	Deposit        uint64                `json:"deposit"`
	Status         string                `json:"status"`
	CreatedHeight  uint64                `json:"created_height"`
	TalliedHeight  uint64                `json:"tallied_height,omitempty"`
	Action         *GovernanceAction     `json:"action,omitempty"`
	Executed       bool                  `json:"executed,omitempty"`
	ExecutedHeight uint64                `json:"executed_height,omitempty"`
	ExecutionNote  string                `json:"execution_note,omitempty"`
	Votes          map[string]VoteRecord `json:"votes"`
	Tally          TallyResult           `json:"tally"`
}

// Attestation records a 0AI assurance attestation receipt on-chain.
type Attestation struct {
	ID                   string `json:"id"`
	ServiceID            string `json:"service_id"`
	ReleaseVersion       string `json:"release_version"`
	ArtifactDigest       string `json:"artifact_digest"`
	Auditor              string `json:"auditor"`
	Verdict              string `json:"verdict"`
	Notes                string `json:"notes,omitempty"`
	Bond                 uint64 `json:"bond"`
	Status               string `json:"status"`
	AppealDeadlineHeight uint64 `json:"appeal_deadline_height"`
	Appellant            string `json:"appellant,omitempty"`
	AppealReason         string `json:"appeal_reason,omitempty"`
	AppealBond           uint64 `json:"appeal_bond,omitempty"`
	FinalizedHeight      uint64 `json:"finalized_height,omitempty"`
	ResolutionNotes      string `json:"resolution_notes,omitempty"`
	Height               uint64 `json:"height"`
	TxHash               string `json:"tx_hash"`
	RecordedAt           string `json:"recorded_at"`
}

// TransferPayload transfers base denom tokens between accounts.
type TransferPayload struct {
	To     string `json:"to"`
	Amount uint64 `json:"amount"`
	Memo   string `json:"memo,omitempty"`
}

// ValidatorUpdatePayload registers or updates a validator's metadata, bond, or voting power.
type ValidatorUpdatePayload struct {
	ValidatorID string `json:"validator_id"`
	Moniker     string `json:"moniker"`
	PubKey      string `json:"pub_key,omitempty"`
	VotingPower uint64 `json:"voting_power"`
	SelfBond    uint64 `json:"self_bond"`
	Active      bool   `json:"active"`
}

// GovProposePayload submits a new on-chain governance proposal.
type GovProposePayload struct {
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Category    string            `json:"category,omitempty"`
	House       string            `json:"house,omitempty"`
	Deposit     uint64            `json:"deposit"`
	Action      *GovernanceAction `json:"action,omitempty"`
}

// GovVotePayload casts a vote on an active governance proposal.
type GovVotePayload struct {
	ProposalID uint64 `json:"proposal_id"`
	Option     string `json:"option"`
	House      string `json:"house,omitempty"`
}

// GovTallyPayload tallies an active governance proposal.
type GovTallyPayload struct {
	ProposalID uint64 `json:"proposal_id"`
}

// AttestationSubmitPayload records a 0AI assurance attestation on-chain.
type AttestationSubmitPayload struct {
	AttestationID  string `json:"attestation_id"`
	ServiceID      string `json:"service_id"`
	ReleaseVersion string `json:"release_version"`
	ArtifactDigest string `json:"artifact_digest"`
	Verdict        string `json:"verdict"`
	Notes          string `json:"notes,omitempty"`
	Bond           uint64 `json:"bond"`
}

// Transaction is a signed state transition request on the 0AI Assurance Network.
type Transaction struct {
	ChainID     string          `json:"chain_id"`
	Type        string          `json:"type"`
	From        string          `json:"from"`
	PubKey      string          `json:"pub_key"`
	Nonce       uint64          `json:"nonce"`
	Fee         uint64          `json:"fee"`
	PriorityFee uint64          `json:"priority_fee,omitempty"`
	Timestamp   string          `json:"timestamp"`
	Payload     json.RawMessage `json:"payload"`
	Signature   string          `json:"signature"`
	Hash        string          `json:"hash"`
}

type txSignDoc struct {
	ChainID     string `json:"chain_id"`
	Type        string `json:"type"`
	From        string `json:"from"`
	PubKey      string `json:"pub_key"`
	Nonce       uint64 `json:"nonce"`
	Fee         uint64 `json:"fee"`
	PriorityFee uint64 `json:"priority_fee,omitempty"`
	Timestamp   string `json:"timestamp"`
	Payload     any    `json:"payload"`
}

// SignBytes returns the canonical JSON bytes signed by the transaction sender.
func (tx Transaction) SignBytes() ([]byte, error) {
	if len(tx.Payload) == 0 {
		return nil, errors.New("transaction payload is required")
	}
	var normalizedPayload any
	if err := json.Unmarshal(tx.Payload, &normalizedPayload); err != nil {
		return nil, fmt.Errorf("invalid transaction payload json: %w", err)
	}
	return CanonicalJSON(txSignDoc{
		ChainID:     tx.ChainID,
		Type:        tx.Type,
		From:        tx.From,
		PubKey:      tx.PubKey,
		Nonce:       tx.Nonce,
		Fee:         tx.Fee,
		PriorityFee: tx.PriorityFee,
		Timestamp:   tx.Timestamp,
		Payload:     normalizedPayload,
	})
}

// ComputeHash returns the canonical SHA-256 hash of the signed transaction.
func (tx Transaction) ComputeHash() (string, error) {
	signBytes, err := tx.SignBytes()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(tx.Signature) == "" {
		return "", errors.New("transaction signature is required to compute hash")
	}
	return SHA256Hex(append(signBytes, []byte(":"+tx.Signature)...)), nil
}

// Sign populates From, PubKey, Timestamp (if empty), Signature, and Hash using kp.
func (tx *Transaction) Sign(kp KeyPair) error {
	if strings.TrimSpace(tx.ChainID) == "" {
		return errors.New("transaction chain_id is required")
	}
	if strings.TrimSpace(tx.Type) == "" {
		return errors.New("transaction type is required")
	}
	if strings.TrimSpace(tx.Timestamp) == "" {
		tx.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	tx.From = kp.Address
	tx.PubKey = kp.PubKeyHex()
	signBytes, err := tx.SignBytes()
	if err != nil {
		return err
	}
	sig, err := SignBytes(kp.PrivateKey, signBytes)
	if err != nil {
		return err
	}
	tx.Signature = sig
	hash, err := tx.ComputeHash()
	if err != nil {
		return err
	}
	tx.Hash = hash
	return nil
}

// VerifySignature verifies the sender's address derivation, Ed25519 signature, and tx hash.
func (tx Transaction) VerifySignature() error {
	if err := ValidateAddress(tx.From); err != nil {
		return fmt.Errorf("invalid sender address: %w", err)
	}
	pub, err := ParsePubKeyHex(tx.PubKey)
	if err != nil {
		return fmt.Errorf("invalid sender public key: %w", err)
	}
	if AddressFromPubKey(pub) != tx.From {
		return errors.New("transaction from address does not match public key")
	}
	signBytes, err := tx.SignBytes()
	if err != nil {
		return err
	}
	if err := VerifyBytes(tx.PubKey, signBytes, tx.Signature); err != nil {
		return fmt.Errorf("transaction signature verification failed: %w", err)
	}
	expectedHash, err := tx.ComputeHash()
	if err != nil {
		return err
	}
	if tx.Hash != expectedHash {
		return fmt.Errorf("transaction hash mismatch: got %s, expected %s", tx.Hash, expectedHash)
	}
	return nil
}

// NewSignedTx marshals payload, constructs a Transaction, and signs it with kp.
func NewSignedTx(chainID, txType string, nonce, fee uint64, payload any, kp KeyPair) (Transaction, error) {
	rawPayload, err := CanonicalJSON(payload)
	if err != nil {
		return Transaction{}, fmt.Errorf("marshal payload: %w", err)
	}
	tx := Transaction{
		ChainID:   chainID,
		Type:      txType,
		Nonce:     nonce,
		Fee:       fee,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Payload:   rawPayload,
	}
	if err := tx.Sign(kp); err != nil {
		return Transaction{}, err
	}
	return tx, nil
}

// BlockHeader commits to height, chain ID, time, previous block, tx Merkle root, state root, and proposer.
type BlockHeader struct {
	Height         uint64 `json:"height"`
	ChainID        string `json:"chain_id"`
	Timestamp      string `json:"timestamp"`
	PrevHash       string `json:"prev_hash"`
	TxRoot         string `json:"tx_root"`
	StateRoot      string `json:"state_root"`
	Proposer       string `json:"proposer"`
	ProposerPubKey string `json:"proposer_pub_key"`
}

// Block is an immutable, proposer-signed block in the 0AI Assurance Network chain.
type Block struct {
	Header       BlockHeader        `json:"header"`
	Transactions []Transaction      `json:"transactions"`
	Signature    string             `json:"signature"`
	Hash         string             `json:"hash"`
	Commit       *CommitCertificate `json:"commit,omitempty"`
}

// ComputeHash returns the canonical SHA-256 hash of the block header.
func (b Block) ComputeHash() (string, error) {
	raw, err := CanonicalJSON(b.Header)
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

// ComputeTxRoot calculates the binary SHA-256 Merkle root over the block's transactions.
func (b Block) ComputeTxRoot() string {
	hashes := make([]string, len(b.Transactions))
	for i, tx := range b.Transactions {
		hashes[i] = tx.Hash
	}
	return ComputeMerkleRoot(hashes)
}

// Sign sets TxRoot, Proposer, ProposerPubKey, Hash, and Ed25519 Signature on the block.
func (b *Block) Sign(proposer KeyPair) error {
	return b.SignWithSigner(proposer.Address, NewLocalSigner(proposer))
}

// SignWithSigner signs the block using a pluggable ConsensusSigner (local key or external Unix socket daemon).
// proposerAddr is the validator's permanent on-chain address (which remains stable across consensus key rotations).
func (b *Block) SignWithSigner(proposerAddr string, signer ConsensusSigner) error {
	if signer == nil {
		return errors.New("block signer is required")
	}
	if strings.TrimSpace(proposerAddr) == "" {
		proposerAddr = signer.Address()
	}
	b.Header.TxRoot = b.ComputeTxRoot()
	b.Header.Proposer = proposerAddr
	b.Header.ProposerPubKey = signer.PubKeyHex()
	hash, err := b.ComputeHash()
	if err != nil {
		return err
	}
	sig, err := SignHexWithSigner(signer, []byte(hash))
	if err != nil {
		return err
	}
	b.Hash = hash
	b.Signature = sig
	return nil
}

// VerifyIntegrity checks the block's TxRoot, Hash, proposer address derivation, and Ed25519 signature.
func (b Block) VerifyIntegrity() error {
	if strings.TrimSpace(b.Header.ChainID) == "" {
		return errors.New("block chain_id is required")
	}
	if err := ValidateAddress(b.Header.Proposer); err != nil {
		return fmt.Errorf("invalid proposer address: %w", err)
	}
	if _, err := ParsePubKeyHex(b.Header.ProposerPubKey); err != nil {
		return fmt.Errorf("invalid proposer public key: %w", err)
	}
	expectedTxRoot := b.ComputeTxRoot()
	if b.Header.TxRoot != expectedTxRoot {
		return fmt.Errorf("block %d tx_root mismatch: got %s, expected %s", b.Header.Height, b.Header.TxRoot, expectedTxRoot)
	}
	expectedHash, err := b.ComputeHash()
	if err != nil {
		return err
	}
	if b.Hash != expectedHash {
		return fmt.Errorf("block %d hash mismatch: got %s, expected %s", b.Header.Height, b.Hash, expectedHash)
	}
	if err := VerifyBytes(b.Header.ProposerPubKey, []byte(b.Hash), b.Signature); err != nil {
		return fmt.Errorf("block %d signature verification failed: %w", b.Header.Height, err)
	}
	return nil
}

// ChainState holds the deterministic on-chain state at a given block height.
type ChainState struct {
	ChainID            string                    `json:"chain_id"`
	BaseDenom          string                    `json:"base_denom"`
	Height             uint64                    `json:"height"`
	LastBlockHash      string                    `json:"last_block_hash"`
	Paused             bool                      `json:"paused"`
	ProposalBond       uint64                    `json:"proposal_bond"`
	MinSelfBond        uint64                    `json:"min_self_bond"`
	MinAuditorBond     uint64                    `json:"min_auditor_bond"`
	AppealWindowBlocks uint64                    `json:"appeal_window_blocks"`
	FeeSplitBps        map[string]uint64         `json:"fee_split_bps"`
	NextProposalID     uint64                    `json:"next_proposal_id"`
	SignerEpoch        uint64                    `json:"signer_epoch"`
	ActiveSigners      []string                  `json:"active_signers"`
	SignerPolicyDigest string                    `json:"signer_policy_digest,omitempty"`
	SignerRotations    []SignerRotationRecord    `json:"signer_rotations"`
	TreasurySpends     []TreasurySpendRecord     `json:"treasury_spends"`
	Accounts           map[string]*Account       `json:"accounts"`
	Validators         map[string]*Validator     `json:"validators"`
	Proposals          map[uint64]*Proposal      `json:"proposals"`
	Attestations       map[string]*Attestation   `json:"attestations"`
	Services           map[string]*ServiceRecord `json:"services"`
	Releases           map[string]*ReleaseRecord `json:"releases"`

	// Optional Milestone 6 security-assurance registries. omitempty keeps the
	// serialized form of a v1.1.1 state (which has neither map) unchanged, and
	// StateRoot commits to them only once at least one entry exists.
	SecurityScopes   map[string]SecurityScope   `json:"security_scopes,omitempty"`
	SecurityFindings map[string]SecurityFinding `json:"security_findings,omitempty"`

	// Optional Milestone 8 equivocation evidence, committed to the state root only once non-empty.
	SlashingEvidence map[string]EquivocationEvidence `json:"slashing_evidence,omitempty"`

	// Optional Milestone 10 multisig vaults, committed to the state root only once non-empty.
	MultisigAccounts  map[string]MultisigAccount  `json:"multisig_accounts,omitempty"`
	MultisigProposals map[string]MultisigProposal `json:"multisig_proposals,omitempty"`

	// Optional Milestone 11 staking delegation state, committed to the state root only once non-empty.
	Delegations      map[string]Delegation `json:"delegations,omitempty"`
	UnbondingEntries []UnbondingEntry      `json:"unbonding_entries,omitempty"`
	StakingRewards   map[string]uint64     `json:"staking_rewards,omitempty"`

	// Optional Milestone 13 assurance policies, committed to the state root only once non-empty.
	Policies map[string]AssurancePolicy `json:"policies,omitempty"`

	// Optional v2.4.0 cumulative burned priority fees, committed to the state root only once > 0.
	BurnedFees uint64 `json:"burned_fees,omitempty"`

	// Optional v2.5.0 governance-scheduled upgrade plan and history, committed to the state root only when non-nil/non-empty.
	ActiveUpgradePlan *UpgradePlan  `json:"active_upgrade_plan,omitempty"`
	UpgradeHistory    []UpgradePlan `json:"upgrade_history,omitempty"`

	// Optional v2.6.0 validator consensus key rotation audit log, committed to the state root only once non-empty.
	ValidatorKeyRotations []ValidatorKeyRotationRecord `json:"validator_key_rotations,omitempty"`

	// Optional v3.0.0 multi-chain federation registry and verified cross-chain proofs,
	// committed to the state root only once non-empty.
	FederatedChains map[string]*FederatedChain       `json:"federated_chains,omitempty"`
	FederatedProofs map[string]*FederatedProofRecord `json:"federated_proofs,omitempty"`
}

// StateRoot computes a deterministic SHA-256 commitment over the entire ChainState
// (excluding Height and LastBlockHash so it represents the post-execution application state).
func (s *ChainState) StateRoot() (string, error) {
	accountKeys := make([]string, 0, len(s.Accounts))
	for k := range s.Accounts {
		accountKeys = append(accountKeys, k)
	}
	sort.Strings(accountKeys)
	accounts := make([]Account, 0, len(accountKeys))
	for _, k := range accountKeys {
		accounts = append(accounts, *s.Accounts[k])
	}

	valKeys := make([]string, 0, len(s.Validators))
	for k := range s.Validators {
		valKeys = append(valKeys, k)
	}
	sort.Strings(valKeys)
	validators := make([]Validator, 0, len(valKeys))
	for _, k := range valKeys {
		validators = append(validators, *s.Validators[k])
	}

	propKeys := make([]uint64, 0, len(s.Proposals))
	for k := range s.Proposals {
		propKeys = append(propKeys, k)
	}
	sort.Slice(propKeys, func(i, j int) bool { return propKeys[i] < propKeys[j] })
	proposals := make([]Proposal, 0, len(propKeys))
	for _, k := range propKeys {
		proposals = append(proposals, *s.Proposals[k])
	}

	attKeys := make([]string, 0, len(s.Attestations))
	for k := range s.Attestations {
		attKeys = append(attKeys, k)
	}
	sort.Strings(attKeys)
	attestations := make([]Attestation, 0, len(attKeys))
	for _, k := range attKeys {
		attestations = append(attestations, *s.Attestations[k])
	}

	svcKeys := make([]string, 0, len(s.Services))
	for k := range s.Services {
		svcKeys = append(svcKeys, k)
	}
	sort.Strings(svcKeys)
	services := make([]ServiceRecord, 0, len(svcKeys))
	for _, k := range svcKeys {
		services = append(services, *s.Services[k])
	}

	relKeys := make([]string, 0, len(s.Releases))
	for k := range s.Releases {
		relKeys = append(relKeys, k)
	}
	sort.Strings(relKeys)
	releases := make([]ReleaseRecord, 0, len(relKeys))
	for _, k := range relKeys {
		releases = append(releases, *s.Releases[k])
	}

	securityScopes := sortedSecurityScopes(s.SecurityScopes)
	securityFindings := sortedSecurityFindings(s.SecurityFindings)

	canonical := struct {
		ChainID               string                       `json:"chain_id"`
		BaseDenom             string                       `json:"base_denom"`
		Paused                bool                         `json:"paused"`
		ProposalBond          uint64                       `json:"proposal_bond"`
		MinSelfBond           uint64                       `json:"min_self_bond"`
		MinAuditorBond        uint64                       `json:"min_auditor_bond"`
		AppealWindowBlocks    uint64                       `json:"appeal_window_blocks"`
		FeeSplitBps           map[string]uint64            `json:"fee_split_bps"`
		NextProposalID        uint64                       `json:"next_proposal_id"`
		SignerEpoch           uint64                       `json:"signer_epoch"`
		ActiveSigners         []string                     `json:"active_signers"`
		SignerPolicyDigest    string                       `json:"signer_policy_digest,omitempty"`
		SignerRotations       []SignerRotationRecord       `json:"signer_rotations"`
		TreasurySpends        []TreasurySpendRecord        `json:"treasury_spends"`
		Accounts              []Account                    `json:"accounts"`
		Validators            []Validator                  `json:"validators"`
		Proposals             []Proposal                   `json:"proposals"`
		Attestations          []Attestation                `json:"attestations"`
		Services              []ServiceRecord              `json:"services"`
		Releases              []ReleaseRecord              `json:"releases"`
		SecurityScopes        []SecurityScope              `json:"security_scopes,omitempty"`
		SecurityFindings      []SecurityFinding            `json:"security_findings,omitempty"`
		SlashingEvidence      []EquivocationEvidence       `json:"slashing_evidence,omitempty"`
		MultisigAccounts      []MultisigAccount            `json:"multisig_accounts,omitempty"`
		MultisigProposals     []MultisigProposal           `json:"multisig_proposals,omitempty"`
		Delegations           []Delegation                 `json:"delegations,omitempty"`
		UnbondingEntries      []UnbondingEntry             `json:"unbonding_entries,omitempty"`
		StakingRewards        []StakingReward              `json:"staking_rewards,omitempty"`
		Policies              []AssurancePolicy            `json:"policies,omitempty"`
		BurnedFees            uint64                       `json:"burned_fees,omitempty"`
		ActiveUpgradePlan     *UpgradePlan                 `json:"active_upgrade_plan,omitempty"`
		UpgradeHistory        []UpgradePlan                `json:"upgrade_history,omitempty"`
		ValidatorKeyRotations []ValidatorKeyRotationRecord `json:"validator_key_rotations,omitempty"`
		FederatedChains       []FederatedChain             `json:"federated_chains,omitempty"`
		FederatedProofs       []FederatedProofRecord       `json:"federated_proofs,omitempty"`
	}{
		ChainID:               s.ChainID,
		BaseDenom:             s.BaseDenom,
		Paused:                s.Paused,
		ProposalBond:          s.ProposalBond,
		MinSelfBond:           s.MinSelfBond,
		MinAuditorBond:        s.MinAuditorBond,
		AppealWindowBlocks:    s.AppealWindowBlocks,
		FeeSplitBps:           s.FeeSplitBps,
		NextProposalID:        s.NextProposalID,
		SignerEpoch:           s.SignerEpoch,
		ActiveSigners:         s.ActiveSigners,
		SignerPolicyDigest:    s.SignerPolicyDigest,
		SignerRotations:       s.SignerRotations,
		TreasurySpends:        s.TreasurySpends,
		Accounts:              accounts,
		Validators:            validators,
		Proposals:             proposals,
		Attestations:          attestations,
		Services:              services,
		Releases:              releases,
		SecurityScopes:        securityScopes,
		SecurityFindings:      securityFindings,
		SlashingEvidence:      sortedSlashingEvidence(s.SlashingEvidence),
		MultisigAccounts:      sortedMultisigAccounts(s.MultisigAccounts),
		MultisigProposals:     sortedMultisigProposals(s.MultisigProposals),
		Delegations:           sortedDelegations(s.Delegations),
		UnbondingEntries:      sortedUnbondingEntries(s.UnbondingEntries),
		StakingRewards:        sortedStakingRewards(s.StakingRewards),
		Policies:              sortedPolicies(s.Policies),
		BurnedFees:            s.BurnedFees,
		ActiveUpgradePlan:     s.ActiveUpgradePlan,
		UpgradeHistory:        s.UpgradeHistory,
		ValidatorKeyRotations: s.ValidatorKeyRotations,
		FederatedChains:       sortedFederatedChains(s.FederatedChains),
		FederatedProofs:       sortedFederatedProofs(s.FederatedProofs),
	}
	raw, err := CanonicalJSON(canonical)
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

// ParseCoinAmount parses a denom-suffixed amount like "10000000u0aig" or plain integer "10000000".
func ParseCoinAmount(raw, denom string) (uint64, error) {
	trimmed := strings.TrimSpace(raw)
	if denom != "" && strings.HasSuffix(trimmed, denom) {
		trimmed = strings.TrimSuffix(trimmed, denom)
	}
	val, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse coin amount %q: %w", raw, err)
	}
	return val, nil
}
