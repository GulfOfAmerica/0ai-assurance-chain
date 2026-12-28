package chain

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Milestone 10: portable BFT-signed checkpoint anchoring.

// AssuranceCheckpoint is a portable, node-signed commitment to one block header,
// optionally carrying the block's 2/3+ BFT commit certificate.
type AssuranceCheckpoint struct {
	ChainID          string             `json:"chain_id"`
	Height           uint64             `json:"height"`
	BlockHash        string             `json:"block_hash"`
	StateRoot        string             `json:"state_root"`
	TxRoot           string             `json:"tx_root"`
	Timestamp        string             `json:"timestamp"`
	SignerEpoch      uint64             `json:"signer_epoch"`
	ValidatorSetHash string             `json:"validator_set_hash"`
	Commit           *CommitCertificate `json:"commit,omitempty"`
	NodeSigner       string             `json:"node_signer"`
	NodePubKey       string             `json:"node_pub_key"`
	NodeSignature    string             `json:"node_signature"`
	CheckpointHash   string             `json:"checkpoint_hash"`
}

type checkpointHashDoc struct {
	ChainID          string             `json:"chain_id"`
	Height           uint64             `json:"height"`
	BlockHash        string             `json:"block_hash"`
	StateRoot        string             `json:"state_root"`
	TxRoot           string             `json:"tx_root"`
	Timestamp        string             `json:"timestamp"`
	SignerEpoch      uint64             `json:"signer_epoch"`
	ValidatorSetHash string             `json:"validator_set_hash"`
	Commit           *CommitCertificate `json:"commit,omitempty"`
	NodeSigner       string             `json:"node_signer"`
	NodePubKey       string             `json:"node_pub_key"`
}

// ComputeCheckpointHash returns the canonical SHA-256 hash of the checkpoint contents
// (excluding node_signature and checkpoint_hash themselves).
func (cp AssuranceCheckpoint) ComputeCheckpointHash() (string, error) {
	raw, err := CanonicalJSON(checkpointHashDoc{
		ChainID:          cp.ChainID,
		Height:           cp.Height,
		BlockHash:        cp.BlockHash,
		StateRoot:        cp.StateRoot,
		TxRoot:           cp.TxRoot,
		Timestamp:        cp.Timestamp,
		SignerEpoch:      cp.SignerEpoch,
		ValidatorSetHash: cp.ValidatorSetHash,
		Commit:           cp.Commit,
		NodeSigner:       cp.NodeSigner,
		NodePubKey:       cp.NodePubKey,
	})
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

// CheckpointSignBytes returns the bytes the node signs for a checkpoint hash.
func CheckpointSignBytes(checkpointHash string) []byte {
	return []byte("checkpoint|" + checkpointHash)
}

// ValidatorSetHash returns the deterministic SHA-256 of the sorted active validators'
// "address:pub_key:voting_power" lines.
func ValidatorSetHash(validators []Validator) string {
	m := make(map[string]*Validator, len(validators))
	for i := range validators {
		v := validators[i]
		key := v.ID
		if _, exists := m[key]; exists {
			key = v.ID + "|" + v.Address
		}
		cp := v
		m[key] = &cp
	}
	active := ActiveValidators(m)
	lines := make([]string, 0, len(active))
	for _, v := range active {
		lines = append(lines, fmt.Sprintf("%s:%s:%d", v.Address, strings.ToLower(v.PubKey), v.VotingPower))
	}
	sort.Strings(lines)
	return SHA256Hex([]byte(strings.Join(lines, "\n")))
}

func validatorMap(validators []Validator) map[string]*Validator {
	m := make(map[string]*Validator, len(validators))
	for i := range validators {
		v := validators[i]
		key := v.ID
		if key == "" {
			key = v.Address
		}
		if _, exists := m[key]; exists {
			key = key + "|" + v.Address
		}
		cp := v
		m[key] = &cp
	}
	return m
}

// checkpointContext is the block plus the state as of that block and the validator set
// that sealed its commit (the validator set after the previous block).
type checkpointContext struct {
	block      Block
	state      *ChainState
	commitVals map[string]*Validator
	baseHeight uint64
}

// checkpointContextAt reconstructs the chain state at height by replaying the node's stored blocks.
// height 0 selects the latest block.
func (n *Node) checkpointContextAt(height uint64) (checkpointContext, bool, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if len(n.blocks) == 0 {
		return checkpointContext{}, false, errors.New("node has no blocks")
	}
	tip := n.blocks[len(n.blocks)-1].Header.Height
	if height == 0 {
		height = tip
	}
	if height < n.baseHeight || height > tip {
		return checkpointContext{}, false, nil
	}
	target := n.blocks[height-n.baseHeight]

	var state *ChainState
	var startIdx int
	if n.baseHeight == 0 {
		genesis, err := n.store.LoadGenesis()
		if err != nil {
			return checkpointContext{}, true, err
		}
		state, err = NewStateFromGenesis(genesis)
		if err != nil {
			return checkpointContext{}, true, err
		}
		startIdx = 0
	} else {
		if _, err := os.Stat(n.store.SnapshotAnchorPath()); err != nil {
			return checkpointContext{}, true, fmt.Errorf("snapshot anchor unavailable for base height %d", n.baseHeight)
		}
		anchor, err := LoadSnapshotFile(n.store.SnapshotAnchorPath())
		if err != nil {
			return checkpointContext{}, true, err
		}
		state = anchor.State.Clone()
		startIdx = 1
	}

	commitVals := cloneValidatorMap(state.Validators)
	for i := startIdx; i < len(n.blocks); i++ {
		b := n.blocks[i]
		if b.Header.Height > height {
			break
		}
		commitVals = cloneValidatorMap(state.Validators)
		if b.Header.Height > 0 {
			state.CompleteActiveUpgrade(state.Height)
		}
		for _, tx := range b.Transactions {
			if err := state.ApplyTransaction(tx, b.Header.Height, b.Header.Timestamp); err != nil {
				return checkpointContext{}, true, fmt.Errorf("replay block %d: %w", b.Header.Height, err)
			}
		}
		if b.Header.Height > 0 {
			if err := state.EndBlockStaking(b.Header.Height, b.Header.Proposer, b.Transactions); err != nil {
				return checkpointContext{}, true, fmt.Errorf("replay block %d end-block staking: %w", b.Header.Height, err)
			}
		}
		state.Height = b.Header.Height
		state.LastBlockHash = b.Hash
	}
	return checkpointContext{block: target, state: state, commitVals: commitVals, baseHeight: n.baseHeight}, true, nil
}

func cloneValidatorMap(in map[string]*Validator) map[string]*Validator {
	out := make(map[string]*Validator, len(in))
	for k, v := range in {
		if v == nil {
			continue
		}
		cp := *v
		out[k] = &cp
	}
	return out
}

func validatorsFromMap(m map[string]*Validator) []Validator {
	out := make([]Validator, 0, len(m))
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, *m[k])
	}
	return out
}

// BuildCheckpoint builds and node-signs a checkpoint for height (0 selects the latest block).
// The returned validators are the set committed to by validator_set_hash.
func BuildCheckpoint(n *Node, height uint64) (AssuranceCheckpoint, []Validator, bool, error) {
	ctx, found, err := n.checkpointContextAt(height)
	if err != nil || !found {
		return AssuranceCheckpoint{}, nil, found, err
	}
	n.mu.RLock()
	signer := n.signerLocked()
	n.mu.RUnlock()

	vals := validatorsFromMap(ctx.commitVals)
	cp := AssuranceCheckpoint{
		ChainID:          ctx.block.Header.ChainID,
		Height:           ctx.block.Header.Height,
		BlockHash:        ctx.block.Hash,
		StateRoot:        ctx.block.Header.StateRoot,
		TxRoot:           ctx.block.Header.TxRoot,
		Timestamp:        ctx.block.Header.Timestamp,
		SignerEpoch:      ctx.state.SignerEpoch,
		ValidatorSetHash: ValidatorSetHash(vals),
		Commit:           ctx.block.Commit,
		NodeSigner:       signer.Address(),
		NodePubKey:       signer.PubKeyHex(),
	}
	hash, err := cp.ComputeCheckpointHash()
	if err != nil {
		return AssuranceCheckpoint{}, nil, true, err
	}
	cp.CheckpointHash = hash
	sig, err := SignHexWithSigner(signer, CheckpointSignBytes(hash))
	if err != nil {
		return AssuranceCheckpoint{}, nil, true, err
	}
	cp.NodeSignature = sig
	return cp, vals, true, nil
}

// VerifyCheckpoint verifies checkpoint_hash, the node signature, validator_set_hash against
// validators, and, when a commit certificate is present, the 2/3+ BFT Ed25519 commit.
func VerifyCheckpoint(cp AssuranceCheckpoint, validators []Validator) error {
	if strings.TrimSpace(cp.ChainID) == "" {
		return errors.New("checkpoint chain_id is required")
	}
	expected, err := cp.ComputeCheckpointHash()
	if err != nil {
		return fmt.Errorf("compute checkpoint hash: %w", err)
	}
	if !strings.EqualFold(expected, cp.CheckpointHash) {
		return fmt.Errorf("checkpoint_hash mismatch: got %s, expected %s", cp.CheckpointHash, expected)
	}
	if err := ValidateAddress(cp.NodeSigner); err != nil {
		return fmt.Errorf("invalid checkpoint node_signer: %w", err)
	}
	pub, err := ParsePubKeyHex(cp.NodePubKey)
	if err != nil {
		return fmt.Errorf("invalid checkpoint node_pub_key: %w", err)
	}
	if AddressFromPubKey(pub) != cp.NodeSigner {
		return errors.New("checkpoint node_signer does not match node_pub_key")
	}
	if err := VerifyBytes(cp.NodePubKey, CheckpointSignBytes(cp.CheckpointHash), cp.NodeSignature); err != nil {
		return fmt.Errorf("checkpoint node signature verification failed: %w", err)
	}

	if got := ValidatorSetHash(validators); !strings.EqualFold(got, cp.ValidatorSetHash) {
		return fmt.Errorf("validator_set_hash mismatch: computed %s, checkpoint %s", got, cp.ValidatorSetHash)
	}
	if cp.Commit != nil {
		blk := Block{
			Header: BlockHeader{Height: cp.Height, ChainID: cp.ChainID},
			Hash:   cp.BlockHash,
		}
		if err := VerifyCommitCertificate(cp.Commit, blk, validatorMap(validators)); err != nil {
			return fmt.Errorf("checkpoint BFT commit certificate invalid: %w", err)
		}
	} else if cp.Height > 0 && len(ActiveValidators(validatorMap(validators))) > 1 {
		return fmt.Errorf("checkpoint at height %d is missing its BFT commit certificate", cp.Height)
	}
	return nil
}

// CheckpointResponse is the GET /checkpoint/latest response: the checkpoint plus the
// validator set it commits to, so a client can verify it offline.
type CheckpointResponse struct {
	AssuranceCheckpoint
	Validators []Validator `json:"validators"`
}

func (n *Node) registerCheckpointRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/checkpoint/latest", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var height uint64
		if raw := strings.TrimSpace(r.URL.Query().Get("height")); raw != "" {
			h, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				writeRPCError(w, http.StatusBadRequest, "invalid height query parameter")
				return
			}
			if h == 0 {
				// Explicit height 0 means the genesis block; encode it via a sentinel path.
				cp, vals, found, err := n.genesisCheckpoint()
				if err != nil {
					writeRPCError(w, http.StatusInternalServerError, err.Error())
					return
				}
				if !found {
					writeRPCError(w, http.StatusNotFound, "block 0 is not available on this node")
					return
				}
				writeRPCJSON(w, http.StatusOK, CheckpointResponse{AssuranceCheckpoint: cp, Validators: vals})
				return
			}
			height = h
		}
		cp, vals, found, err := BuildCheckpoint(n, height)
		if err != nil {
			writeRPCError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeRPCError(w, http.StatusNotFound, fmt.Sprintf("block %d is not available on this node", height))
			return
		}
		if vals == nil {
			vals = []Validator{}
		}
		writeRPCJSON(w, http.StatusOK, CheckpointResponse{AssuranceCheckpoint: cp, Validators: vals})
	})
}

// buildCheckpointExact builds a checkpoint for an exact stored height, including height 0.
func buildCheckpointExact(n *Node, height uint64) (AssuranceCheckpoint, []Validator, bool, error) {
	if height != 0 {
		return BuildCheckpoint(n, height)
	}
	n.mu.RLock()
	base := n.baseHeight
	n.mu.RUnlock()
	if base != 0 {
		return AssuranceCheckpoint{}, nil, false, nil
	}
	ctx, found, err := n.checkpointContextAt(0)
	if err != nil || !found {
		return AssuranceCheckpoint{}, nil, found, err
	}
	// checkpointContextAt(0) returns the tip; rebuild from block 0 directly.
	n.mu.RLock()
	genesisBlock := n.blocks[0]
	signer := n.signerLocked()
	genesis, gerr := n.store.LoadGenesis()
	n.mu.RUnlock()
	if gerr != nil {
		return AssuranceCheckpoint{}, nil, true, gerr
	}
	state, err := NewStateFromGenesis(genesis)
	if err != nil {
		return AssuranceCheckpoint{}, nil, true, err
	}
	_ = ctx
	vals := validatorsFromMap(state.Validators)
	cp := AssuranceCheckpoint{
		ChainID:          genesisBlock.Header.ChainID,
		Height:           genesisBlock.Header.Height,
		BlockHash:        genesisBlock.Hash,
		StateRoot:        genesisBlock.Header.StateRoot,
		TxRoot:           genesisBlock.Header.TxRoot,
		Timestamp:        genesisBlock.Header.Timestamp,
		SignerEpoch:      state.SignerEpoch,
		ValidatorSetHash: ValidatorSetHash(vals),
		Commit:           genesisBlock.Commit,
		NodeSigner:       signer.Address(),
		NodePubKey:       signer.PubKeyHex(),
	}
	hash, err := cp.ComputeCheckpointHash()
	if err != nil {
		return AssuranceCheckpoint{}, nil, true, err
	}
	cp.CheckpointHash = hash
	sig, err := SignHexWithSigner(signer, CheckpointSignBytes(hash))
	if err != nil {
		return AssuranceCheckpoint{}, nil, true, err
	}
	cp.NodeSignature = sig
	return cp, vals, true, nil
}

func (n *Node) genesisCheckpoint() (AssuranceCheckpoint, []Validator, bool, error) {
	return buildCheckpointExact(n, 0)
}
