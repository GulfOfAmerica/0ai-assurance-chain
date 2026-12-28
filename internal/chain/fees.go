package chain

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
)

const (
	// DefaultMinBaseFee is the baseline recommended fee in base denom (u0aig) under low utilization.
	DefaultMinBaseFee uint64 = 1000
	// DefaultTargetBlockTxs is the target number of transactions per block used for dynamic base-fee scaling.
	DefaultTargetBlockTxs = 10
	// DefaultFeeWindowBlocks is the number of recent non-genesis blocks inspected for fee-market utilization.
	DefaultFeeWindowBlocks = 10
	// DefaultFeeBurnBps is the share of priority fees burned (2000 bps = 20%).
	DefaultFeeBurnBps uint64 = 2000
	// DefaultProposerTipBps is the share of priority fees credited to the block proposer (8000 bps = 80%).
	DefaultProposerTipBps uint64 = 8000
)

// FeeMarketStatus is returned by GET /fees and summarizes dynamic fee recommendations and burn totals.
type FeeMarketStatus struct {
	ChainID              string  `json:"chain_id"`
	BaseDenom            string  `json:"base_denom"`
	Height               uint64  `json:"height"`
	MinBaseFee           uint64  `json:"min_base_fee"`
	CurrentBaseFee       uint64  `json:"current_base_fee"`
	SuggestedPriorityFee uint64  `json:"suggested_priority_fee"`
	MempoolSize          int     `json:"mempool_size"`
	RecentUtilization    float64 `json:"recent_utilization"`
	WindowBlocks         int     `json:"window_blocks"`
	BurnBps              uint64  `json:"burn_bps"`
	ProposerTipBps       uint64  `json:"proposer_tip_bps"`
	BurnedFees           uint64  `json:"burned_fees"`
}

// ComputePriorityFeeSplit deterministically splits a transaction's priority fee into
// burned fees (DefaultFeeBurnBps) and validator proposer tip (DefaultProposerTipBps).
func ComputePriorityFeeSplit(priorityFee uint64) (burned uint64, validatorTip uint64) {
	if priorityFee == 0 {
		return 0, 0
	}
	burned = mulDivUint64(priorityFee, DefaultFeeBurnBps, 10000)
	validatorTip = priorityFee - burned
	return burned, validatorTip
}

// blockPriorityTipTotal returns the sum of validator tips across all transactions in txs.
func blockPriorityTipTotal(txs []Transaction) (uint64, error) {
	var total uint64
	for _, tx := range txs {
		if tx.PriorityFee == 0 {
			continue
		}
		_, tip := ComputePriorityFeeSplit(tx.PriorityFee)
		next, err := safeAddUint64(total, tip)
		if err != nil {
			return 0, err
		}
		total = next
	}
	return total, nil
}

func txHigherPriority(a, b Transaction) bool {
	if a.PriorityFee != b.PriorityFee {
		return a.PriorityFee > b.PriorityFee
	}
	if a.Fee != b.Fee {
		return a.Fee > b.Fee
	}
	if a.Nonce != b.Nonce {
		return a.Nonce < b.Nonce
	}
	return a.Hash < b.Hash
}

// OrderMempoolForBlock deterministically orders candidate mempool transactions by
// PriorityFee descending, Fee descending, Nonce ascending per sender (never allowing
// a sender's nonce N+1 to execute ahead of nonce N), and Hash ascending as final tie-breaker.
func OrderMempoolForBlock(txs []Transaction) []Transaction {
	if len(txs) <= 1 {
		out := make([]Transaction, len(txs))
		copy(out, txs)
		return out
	}

	bySender := make(map[string][]Transaction)
	senders := make([]string, 0)
	for _, tx := range txs {
		if _, exists := bySender[tx.From]; !exists {
			senders = append(senders, tx.From)
		}
		bySender[tx.From] = append(bySender[tx.From], tx)
	}
	sort.Strings(senders)

	for _, sender := range senders {
		list := bySender[sender]
		sort.Slice(list, func(i, j int) bool {
			if list[i].Nonce != list[j].Nonce {
				return list[i].Nonce < list[j].Nonce
			}
			return txHigherPriority(list[i], list[j])
		})
		bySender[sender] = list
	}

	ordered := make([]Transaction, 0, len(txs))
	for len(ordered) < len(txs) {
		bestSender := ""
		var bestTx Transaction
		for _, sender := range senders {
			q := bySender[sender]
			if len(q) == 0 {
				continue
			}
			head := q[0]
			if bestSender == "" || txHigherPriority(head, bestTx) {
				bestSender = sender
				bestTx = head
			}
		}
		if bestSender == "" {
			break
		}
		ordered = append(ordered, bestTx)
		bySender[bestSender] = bySender[bestSender][1:]
	}
	return ordered
}

// ComputeFeeMarket computes deterministic dynamic fee recommendations from recent block utilization,
// pending mempool congestion, and cumulative burned fees.
func ComputeFeeMarket(blocks []Block, mempool []Transaction, state *ChainState) FeeMarketStatus {
	status := FeeMarketStatus{
		MinBaseFee:     DefaultMinBaseFee,
		CurrentBaseFee: DefaultMinBaseFee,
		MempoolSize:    len(mempool),
		BurnBps:        DefaultFeeBurnBps,
		ProposerTipBps: DefaultProposerTipBps,
	}
	if state != nil {
		status.ChainID = state.ChainID
		status.BaseDenom = state.BaseDenom
		status.Height = state.Height
		status.BurnedFees = state.BurnedFees
	}

	// Inspect up to DefaultFeeWindowBlocks most recent non-genesis blocks.
	windowCount := 0
	totalTxs := 0
	for i := len(blocks) - 1; i >= 0 && windowCount < DefaultFeeWindowBlocks; i-- {
		if blocks[i].Header.Height == 0 {
			continue
		}
		windowCount++
		totalTxs += len(blocks[i].Transactions)
	}
	status.WindowBlocks = windowCount

	utilization := 0.0
	if windowCount > 0 {
		avgTxs := float64(totalTxs) / float64(windowCount)
		utilization = avgTxs / float64(DefaultTargetBlockTxs)
	}
	status.RecentUtilization = math.Round(utilization*10000) / 10000

	mempoolLoad := float64(len(mempool)) / float64(DefaultTargetBlockTxs)
	effectiveLoad := math.Max(utilization, mempoolLoad)

	currentBase := DefaultMinBaseFee
	if effectiveLoad > 0.5 {
		delta := uint64(math.Round(float64(DefaultMinBaseFee) * (effectiveLoad - 0.5) * 2.0))
		maxBase := DefaultMinBaseFee * 20
		if currentBase+delta > maxBase {
			currentBase = maxBase
		} else {
			currentBase += delta
		}
	}
	status.CurrentBaseFee = currentBase

	// Suggest priority fee based on pending mempool priority fees or congestion level.
	pendingPrios := make([]uint64, 0, len(mempool))
	for _, tx := range mempool {
		if tx.PriorityFee > 0 {
			pendingPrios = append(pendingPrios, tx.PriorityFee)
		}
	}
	if len(pendingPrios) > 0 {
		sort.Slice(pendingPrios, func(i, j int) bool { return pendingPrios[i] < pendingPrios[j] })
		median := pendingPrios[len(pendingPrios)/2]
		bump := median / 10
		if bump < 100 {
			bump = 100
		}
		status.SuggestedPriorityFee = median + bump
	} else if effectiveLoad > 0.5 {
		status.SuggestedPriorityFee = uint64(math.Round(float64(currentBase) * 0.25))
	} else if len(mempool) > 0 {
		status.SuggestedPriorityFee = 100
	}

	return status
}

// NewSignedTxWithPriorityFee encodes payload, sets Fee and optional PriorityFee, and signs the transaction.
func NewSignedTxWithPriorityFee(chainID, txType string, nonce, fee, priorityFee uint64, payload any, kp KeyPair) (Transaction, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return Transaction{}, fmt.Errorf("encode tx payload: %w", err)
	}
	tx := Transaction{
		ChainID:     chainID,
		Type:        txType,
		Nonce:       nonce,
		Fee:         fee,
		PriorityFee: priorityFee,
		Payload:     rawPayload,
	}
	if err := tx.Sign(kp); err != nil {
		return Transaction{}, err
	}
	return tx, nil
}

// FeeMarket returns the node's current dynamic fee market status.
func (n *Node) FeeMarket() FeeMarketStatus {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return ComputeFeeMarket(n.blocks, n.mempool, n.state)
}

func (n *Node) registerFeeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/fees", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.FeeMarket())
	})
}
