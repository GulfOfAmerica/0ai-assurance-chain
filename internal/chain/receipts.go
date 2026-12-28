package chain

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const receiptsDirName = "receipts"

// TxEvent is a structured event emitted during transaction execution.
type TxEvent struct {
	Type       string            `json:"type"`
	Attributes map[string]string `json:"attributes"`
}

// TxReceipt is the persistent execution receipt and Merkle inclusion proof for a committed transaction.
type TxReceipt struct {
	TxHash       string        `json:"tx_hash"`
	BlockHeight  uint64        `json:"block_height"`
	BlockHash    string        `json:"block_hash"`
	TxIndex      int           `json:"tx_index"`
	Type         string        `json:"type"`
	From         string        `json:"from"`
	Nonce        uint64        `json:"nonce"`
	Status       string        `json:"status"`
	Fee          uint64        `json:"fee"`
	PriorityFee  uint64        `json:"priority_fee"`
	BurnedFee    uint64        `json:"burned_fee"`
	ValidatorTip uint64        `json:"validator_tip"`
	Timestamp    string        `json:"timestamp"`
	Events       []TxEvent     `json:"events"`
	MerkleProof  TxMerkleProof `json:"merkle_proof"`
}

// ReceiptsDir returns the on-disk directory where per-transaction receipts are persisted.
func (st *Store) ReceiptsDir() string {
	return filepath.Join(st.Home, receiptsDirName)
}

func validateReceiptHash(txHash string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(txHash))
	if len(clean) != 64 {
		return "", errors.New("invalid transaction hash")
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return "", errors.New("invalid transaction hash hex")
	}
	return clean, nil
}

// ReceiptPath returns the validated file path for txHash's receipt.
func (st *Store) ReceiptPath(txHash string) (string, error) {
	clean, err := validateReceiptHash(txHash)
	if err != nil {
		return "", err
	}
	return filepath.Join(st.ReceiptsDir(), clean+".json"), nil
}

// BuildTxEvents deterministically derives structured execution events for a committed transaction.
func BuildTxEvents(block Block, txIndex int, tx Transaction, burnedFee, validatorTip uint64) []TxEvent {
	events := []TxEvent{
		{
			Type: "tx_executed",
			Attributes: map[string]string{
				"block_height": strconv.FormatUint(block.Header.Height, 10),
				"from":         tx.From,
				"nonce":        strconv.FormatUint(tx.Nonce, 10),
				"proposer":     block.Header.Proposer,
				"tx_hash":      tx.Hash,
				"tx_index":     strconv.Itoa(txIndex),
				"type":         tx.Type,
			},
		},
	}

	if tx.Fee > 0 || tx.PriorityFee > 0 {
		events = append(events, TxEvent{
			Type: "fee_paid",
			Attributes: map[string]string{
				"burned_fee":    strconv.FormatUint(burnedFee, 10),
				"fee":           strconv.FormatUint(tx.Fee, 10),
				"payer":         tx.From,
				"priority_fee":  strconv.FormatUint(tx.PriorityFee, 10),
				"validator_tip": strconv.FormatUint(validatorTip, 10),
			},
		})
	}

	// Add domain-specific event attributes parsed from tx.Payload (best effort).
	switch tx.Type {
	case TxTypeFederationRegisterChain:
		var p FederationRegisterChainPayload
		if json.Unmarshal(tx.Payload, &p) == nil {
			events = append(events, TxEvent{
				Type: "federation_chain_registered",
				Attributes: map[string]string{
					"peer_chain_id":   strings.TrimSpace(p.ChainID),
					"validator_count": strconv.Itoa(len(p.Validators)),
					"registered_by":   tx.From,
				},
			})
		}
	case TxTypeFederationSubmitProof:
		var p FederationSubmitProofPayload
		if json.Unmarshal(tx.Payload, &p) == nil {
			events = append(events, TxEvent{
				Type: "federation_proof_verified",
				Attributes: map[string]string{
					"proof_id":        p.Proof.ComputeProofID(),
					"source_chain_id": strings.TrimSpace(p.Proof.ChainID),
					"source_height":   strconv.FormatUint(p.Proof.Height, 10),
					"subject_type":    strings.TrimSpace(p.Proof.SubjectType),
					"subject_id":      strings.TrimSpace(p.Proof.SubjectID),
					"submitted_by":    tx.From,
				},
			})
		}
	case TxTypeTransfer:
		var p TransferPayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			attrs := map[string]string{
				"amount": strconv.FormatUint(p.Amount, 10),
				"from":   tx.From,
				"to":     p.To,
			}
			if strings.TrimSpace(p.Memo) != "" {
				attrs["memo"] = strings.TrimSpace(p.Memo)
			}
			events = append(events, TxEvent{Type: "transfer", Attributes: attrs})
		}
	case TxTypeDelegate:
		var p DelegatePayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			events = append(events, TxEvent{
				Type: "delegate",
				Attributes: map[string]string{
					"amount":    strconv.FormatUint(p.Amount, 10),
					"delegator": tx.From,
					"validator": p.Validator,
				},
			})
		}
	case TxTypeUndelegate:
		var p UndelegatePayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			events = append(events, TxEvent{
				Type: "undelegate",
				Attributes: map[string]string{
					"amount":    strconv.FormatUint(p.Amount, 10),
					"delegator": tx.From,
					"validator": p.Validator,
				},
			})
		}
	case TxTypeAttestationSubmit:
		var p AttestationSubmitPayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			events = append(events, TxEvent{
				Type: "attestation_recorded",
				Attributes: map[string]string{
					"auditor":         tx.From,
					"release_version": p.ReleaseVersion,
					"service_id":      p.ServiceID,
					"verdict":         p.Verdict,
				},
			})
		}
	case TxTypeGovPropose:
		var p GovProposePayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			events = append(events, TxEvent{
				Type: "gov_proposal_submitted",
				Attributes: map[string]string{
					"category": p.Category,
					"deposit":  strconv.FormatUint(p.Deposit, 10),
					"proposer": tx.From,
					"title":    p.Title,
				},
			})
		}
	case TxTypeGovVote:
		var p GovVotePayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			events = append(events, TxEvent{
				Type: "gov_vote_cast",
				Attributes: map[string]string{
					"option":      p.Option,
					"proposal_id": strconv.FormatUint(p.ProposalID, 10),
					"voter":       tx.From,
				},
			})
		}
	case TxTypeRegisterService:
		var p RegisterServicePayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			events = append(events, TxEvent{
				Type: "service_registered",
				Attributes: map[string]string{
					"name":       p.Name,
					"owner":      tx.From,
					"service_id": p.ServiceID,
				},
			})
		}
	case TxTypeSubmitFinding:
		var p SubmitFindingPayload
		if err := json.Unmarshal(tx.Payload, &p); err == nil {
			events = append(events, TxEvent{
				Type: "security_finding_submitted",
				Attributes: map[string]string{
					"finding_id": p.FindingID,
					"reporter":   tx.From,
					"scope_id":   p.ScopeID,
					"severity":   p.Severity,
				},
			})
		}
	}

	return events
}

// BuildTxReceipt deterministically constructs the TxReceipt for block.Transactions[txIndex].
func BuildTxReceipt(block Block, txIndex int) (TxReceipt, error) {
	if txIndex < 0 || txIndex >= len(block.Transactions) {
		return TxReceipt{}, fmt.Errorf("tx index %d out of range for block %d (%d txs)", txIndex, block.Header.Height, len(block.Transactions))
	}
	tx := block.Transactions[txIndex]
	proof, err := BuildTxMerkleProof(block, tx.Hash)
	if err != nil {
		return TxReceipt{}, err
	}
	burned, tip := ComputePriorityFeeSplit(tx.PriorityFee)
	ts := block.Header.Timestamp
	if ts == "" {
		ts = tx.Timestamp
	}
	return TxReceipt{
		TxHash:       tx.Hash,
		BlockHeight:  block.Header.Height,
		BlockHash:    block.Hash,
		TxIndex:      txIndex,
		Type:         tx.Type,
		From:         tx.From,
		Nonce:        tx.Nonce,
		Status:       "ok",
		Fee:          tx.Fee,
		PriorityFee:  tx.PriorityFee,
		BurnedFee:    burned,
		ValidatorTip: tip,
		Timestamp:    ts,
		Events:       BuildTxEvents(block, txIndex, tx, burned, tip),
		MerkleProof:  proof,
	}, nil
}

// SaveTxReceipt atomically persists a single transaction receipt to receipts/<tx_hash>.json.
func (st *Store) SaveTxReceipt(receipt TxReceipt) error {
	path, err := st.ReceiptPath(receipt.TxHash)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(st.ReceiptsDir(), 0o755); err != nil {
		return fmt.Errorf("create receipts dir: %w", err)
	}
	return writeJSONAtomic(path, receipt, 0o644)
}

// SaveBlockReceipts persists receipts for every transaction in block.
func (st *Store) SaveBlockReceipts(block Block) error {
	if len(block.Transactions) == 0 {
		return nil
	}
	if err := os.MkdirAll(st.ReceiptsDir(), 0o755); err != nil {
		return fmt.Errorf("create receipts dir: %w", err)
	}
	for idx := range block.Transactions {
		receipt, err := BuildTxReceipt(block, idx)
		if err != nil {
			return err
		}
		if err := st.SaveTxReceipt(receipt); err != nil {
			return err
		}
	}
	return nil
}

// LoadTxReceipt loads a persisted transaction receipt from disk.
func (st *Store) LoadTxReceipt(txHash string) (TxReceipt, bool, error) {
	path, err := st.ReceiptPath(txHash)
	if err != nil {
		return TxReceipt{}, false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TxReceipt{}, false, nil
		}
		return TxReceipt{}, false, fmt.Errorf("read tx receipt: %w", err)
	}
	var receipt TxReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return TxReceipt{}, false, fmt.Errorf("decode tx receipt: %w", err)
	}
	return receipt, true, nil
}

// TxReceipt returns the receipt for txHash, reading from the persistent receipt index first
// and automatically falling back to committed block lookup (with best-effort backfill) for
// historical pre-v2.4.0 transactions.
func (n *Node) TxReceipt(txHash string) (TxReceipt, bool, error) {
	want := strings.TrimSpace(txHash)
	if want == "" {
		return TxReceipt{}, false, nil
	}

	n.mu.RLock()
	store := n.store
	n.mu.RUnlock()

	if store != nil {
		receipt, found, err := store.LoadTxReceipt(want)
		if err != nil {
			return TxReceipt{}, false, err
		}
		if found {
			return receipt, true, nil
		}
	}

	// Fallback: locate in committed blocks (supports historical pre-v2.4.0 blocks without receipt files).
	n.mu.RLock()
	var matchedBlock Block
	matchedIdx := -1
	if loc, ok := n.txIndex[want]; ok {
		for _, b := range n.blocks {
			if b.Header.Height == loc.Height && loc.Index >= 0 && loc.Index < len(b.Transactions) {
				matchedBlock = b
				matchedIdx = loc.Index
				break
			}
		}
	}
	if matchedIdx < 0 {
		for _, b := range n.blocks {
			for idx, tx := range b.Transactions {
				if strings.EqualFold(tx.Hash, want) {
					matchedBlock = b
					matchedIdx = idx
					break
				}
			}
			if matchedIdx >= 0 {
				break
			}
		}
	}
	n.mu.RUnlock()

	if matchedIdx < 0 {
		return TxReceipt{}, false, nil
	}
	receipt, err := BuildTxReceipt(matchedBlock, matchedIdx)
	if err != nil {
		return TxReceipt{}, false, err
	}
	if store != nil {
		_ = store.SaveTxReceipt(receipt)
	}
	return receipt, true, nil
}

func (n *Node) registerReceiptRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/txs/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/txs/")
		if !strings.HasSuffix(trimmed, "/receipt") {
			writeRPCError(w, http.StatusNotFound, "not found")
			return
		}
		hash := strings.TrimSpace(strings.TrimSuffix(trimmed, "/receipt"))
		if hash == "" || strings.Contains(hash, "/") {
			writeRPCError(w, http.StatusBadRequest, "invalid transaction hash")
			return
		}
		receipt, found, err := n.TxReceipt(hash)
		if err != nil {
			writeRPCError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeRPCError(w, http.StatusNotFound, "transaction receipt not found")
			return
		}
		writeRPCJSON(w, http.StatusOK, receipt)
	})
}
