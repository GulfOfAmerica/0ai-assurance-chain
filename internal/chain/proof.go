package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Milestone 9: cryptographic transaction Merkle inclusion proofs and BFT light-client verification.

// Merkle proof sibling positions.
const (
	MerkleSideLeft  = "left"
	MerkleSideRight = "right"
)

// maxMerkleProofSteps bounds proof depth (2^64 leaves) so malformed proofs cannot cause unbounded work.
const maxMerkleProofSteps = 64

// MerkleProofStep is one sibling hash on the path from a transaction leaf to the Merkle root.
// Side is "left" when the sibling is hashed before the running hash, "right" when after it.
type MerkleProofStep struct {
	Hash string `json:"hash"`
	Side string `json:"side"`
}

// TxMerkleProof proves that TxHash is included at TxIndex in the block's transaction Merkle tree.
type TxMerkleProof struct {
	TxHash       string            `json:"tx_hash"`
	TxIndex      int               `json:"tx_index"`
	TxCount      int               `json:"tx_count"`
	BlockHeight  uint64            `json:"block_height"`
	BlockHash    string            `json:"block_hash"`
	TxMerkleRoot string            `json:"tx_merkle_root"`
	Steps        []MerkleProofStep `json:"steps"`
}

// TxProofBundle packages a Merkle inclusion proof with the block header and BFT commit certificate
// so a light client can verify inclusion without downloading the block body.
type TxProofBundle struct {
	Proof             TxMerkleProof      `json:"proof"`
	Header            BlockHeader        `json:"header"`
	Commit            *CommitCertificate `json:"commit"`
	QuorumVotingPower uint64             `json:"quorum_voting_power"`
	Verified          bool               `json:"verified"`
}

// merkleLeaf converts a transaction hash into its Merkle leaf exactly as ComputeMerkleRoot does:
// a valid 32-byte hex string is decoded to raw bytes; anything else is hashed as a string.
func merkleLeaf(h string) [32]byte {
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != 32 {
		return sha256.Sum256([]byte(h))
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}

func hashMerklePair(left, right [32]byte) [32]byte {
	var combined [64]byte
	copy(combined[:32], left[:])
	copy(combined[32:], right[:])
	return sha256.Sum256(combined[:])
}

// BuildTxMerkleProof builds the Merkle inclusion proof for txHash inside block.
// The path mirrors ComputeMerkleRoot level by level, including odd-leaf duplication.
func BuildTxMerkleProof(block Block, txHash string) (TxMerkleProof, error) {
	want := strings.TrimSpace(txHash)
	if want == "" {
		return TxMerkleProof{}, errors.New("tx hash is required")
	}
	idx := -1
	for i, tx := range block.Transactions {
		if tx.Hash == want || strings.EqualFold(tx.Hash, want) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return TxMerkleProof{}, fmt.Errorf("transaction %s not found in block %d", want, block.Header.Height)
	}

	level := make([][32]byte, len(block.Transactions))
	for i, tx := range block.Transactions {
		level[i] = merkleLeaf(tx.Hash)
	}
	steps := make([]MerkleProofStep, 0)
	pos := idx
	for len(level) > 1 {
		var sibling [32]byte
		side := MerkleSideRight
		if pos%2 == 0 {
			sibling = level[pos]
			if pos+1 < len(level) {
				sibling = level[pos+1]
			}
		} else {
			sibling = level[pos-1]
			side = MerkleSideLeft
		}
		steps = append(steps, MerkleProofStep{Hash: hex.EncodeToString(sibling[:]), Side: side})

		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, hashMerklePair(left, right))
		}
		level = next
		pos /= 2
	}

	blockHash := block.Hash
	if blockHash == "" {
		h, err := block.ComputeHash()
		if err != nil {
			return TxMerkleProof{}, err
		}
		blockHash = h
	}
	return TxMerkleProof{
		TxHash:       block.Transactions[idx].Hash,
		TxIndex:      idx,
		TxCount:      len(block.Transactions),
		BlockHeight:  block.Header.Height,
		BlockHash:    blockHash,
		TxMerkleRoot: block.Header.TxRoot,
		Steps:        steps,
	}, nil
}

// VerifyMerkleProof recomputes the Merkle root from the transaction hash and sibling path
// and checks it equals proof.TxMerkleRoot. Sibling sides must agree with TxIndex.
func VerifyMerkleProof(proof TxMerkleProof) error {
	if proof.TxCount <= 0 {
		return fmt.Errorf("invalid tx_count %d", proof.TxCount)
	}
	if proof.TxIndex < 0 || proof.TxIndex >= proof.TxCount {
		return fmt.Errorf("tx_index %d out of range for tx_count %d", proof.TxIndex, proof.TxCount)
	}
	if len(proof.Steps) > maxMerkleProofSteps {
		return fmt.Errorf("merkle proof has too many steps: %d", len(proof.Steps))
	}
	rootRaw, err := hex.DecodeString(strings.TrimSpace(proof.TxMerkleRoot))
	if err != nil || len(rootRaw) != 32 {
		return errors.New("tx_merkle_root must be 32-byte hex")
	}

	cur := merkleLeaf(proof.TxHash)
	pos := proof.TxIndex
	width := proof.TxCount
	stepIdx := 0
	for width > 1 {
		if stepIdx >= len(proof.Steps) {
			return fmt.Errorf("merkle proof is missing step %d", stepIdx)
		}
		step := proof.Steps[stepIdx]
		stepIdx++
		sibRaw, err := hex.DecodeString(strings.TrimSpace(step.Hash))
		if err != nil || len(sibRaw) != 32 {
			return fmt.Errorf("merkle proof step %d hash must be 32-byte hex", stepIdx-1)
		}
		var sib [32]byte
		copy(sib[:], sibRaw)
		side := strings.ToLower(strings.TrimSpace(step.Side))
		if pos%2 == 0 {
			if side != MerkleSideRight {
				return fmt.Errorf("merkle proof step %d side %q inconsistent with index %d", stepIdx-1, step.Side, pos)
			}
			if pos+1 >= width && sib != cur {
				return fmt.Errorf("merkle proof step %d duplicated odd leaf does not match", stepIdx-1)
			}
			cur = hashMerklePair(cur, sib)
		} else {
			if side != MerkleSideLeft {
				return fmt.Errorf("merkle proof step %d side %q inconsistent with index %d", stepIdx-1, step.Side, pos)
			}
			cur = hashMerklePair(sib, cur)
		}
		pos /= 2
		width = (width + 1) / 2
	}
	if stepIdx != len(proof.Steps) {
		return fmt.Errorf("merkle proof has %d unexpected extra steps", len(proof.Steps)-stepIdx)
	}
	if got := hex.EncodeToString(cur[:]); !strings.EqualFold(got, strings.TrimSpace(proof.TxMerkleRoot)) {
		return fmt.Errorf("merkle root mismatch: computed %s, proof %s", got, proof.TxMerkleRoot)
	}
	return nil
}

// ComputeHeaderHash returns the canonical SHA-256 hash of a block header (same as Block.ComputeHash).
func ComputeHeaderHash(header BlockHeader) (string, error) {
	raw, err := CanonicalJSON(header)
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

// VerifyLightClientProof verifies a transaction proof bundle:
//  1. the Merkle inclusion path recomputes proof.TxMerkleRoot,
//  2. the header commits to that Merkle root and its recomputed hash equals proof.BlockHash,
//  3. when a commit certificate is present, its Ed25519 precommits verify against validators
//     and carry >= 2/3+1 voting power for that block hash and height.
func VerifyLightClientProof(bundle TxProofBundle, validators []Validator) error {
	if err := VerifyMerkleProof(bundle.Proof); err != nil {
		return fmt.Errorf("merkle proof invalid: %w", err)
	}
	if !strings.EqualFold(bundle.Header.TxRoot, bundle.Proof.TxMerkleRoot) {
		return fmt.Errorf("header tx_root %s does not match proof tx_merkle_root %s", bundle.Header.TxRoot, bundle.Proof.TxMerkleRoot)
	}
	if bundle.Header.Height != bundle.Proof.BlockHeight {
		return fmt.Errorf("header height %d does not match proof block_height %d", bundle.Header.Height, bundle.Proof.BlockHeight)
	}
	computed, err := ComputeHeaderHash(bundle.Header)
	if err != nil {
		return fmt.Errorf("compute header hash: %w", err)
	}
	if !strings.EqualFold(computed, bundle.Proof.BlockHash) {
		return fmt.Errorf("header hash %s does not match proof block_hash %s", computed, bundle.Proof.BlockHash)
	}
	if bundle.Commit != nil {
		byAddr := make(map[string]*Validator, len(validators))
		for i := range validators {
			v := validators[i]
			byAddr[v.Address] = &v
		}
		blk := Block{Header: bundle.Header, Hash: computed}
		if err := VerifyCommitCertificate(bundle.Commit, blk, byAddr); err != nil {
			return fmt.Errorf("BFT commit certificate invalid: %w", err)
		}
	}
	return nil
}

// TxProofBundle builds the light-client proof bundle for a committed transaction hash.
func (n *Node) TxProofBundle(txHash string) (TxProofBundle, bool, error) {
	want := strings.TrimSpace(txHash)
	n.mu.RLock()
	loc, ok := n.txIndex[want]
	if !ok {
		for h, l := range n.txIndex {
			if strings.EqualFold(h, want) {
				loc, ok = l, true
				break
			}
		}
	}
	if !ok || loc.Height < n.baseHeight {
		n.mu.RUnlock()
		return TxProofBundle{}, false, nil
	}
	block := n.blocks[loc.Height-n.baseHeight]
	vals := make([]Validator, 0, len(n.state.Validators))
	for _, v := range n.state.Validators {
		vals = append(vals, *v)
	}
	quorum := QuorumVotingPower(TotalVotingPower(n.state.Validators))
	n.mu.RUnlock()

	proof, err := BuildTxMerkleProof(block, block.Transactions[loc.Index].Hash)
	if err != nil {
		return TxProofBundle{}, true, err
	}
	bundle := TxProofBundle{
		Proof:             proof,
		Header:            block.Header,
		Commit:            block.Commit,
		QuorumVotingPower: quorum,
	}
	bundle.Verified = VerifyLightClientProof(bundle, vals) == nil
	return bundle, true, nil
}

// registerProofRoutes attaches the read-only GET /proof/tx endpoint.
func (n *Node) registerProofRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/proof/tx", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		hash := strings.TrimSpace(r.URL.Query().Get("hash"))
		if hash == "" {
			writeRPCError(w, http.StatusBadRequest, "missing hash query parameter")
			return
		}
		bundle, found, err := n.TxProofBundle(hash)
		if err != nil {
			writeRPCError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeRPCError(w, http.StatusNotFound, fmt.Sprintf("committed transaction %s not found", hash))
			return
		}
		writeRPCJSON(w, http.StatusOK, bundle)
	})
}
