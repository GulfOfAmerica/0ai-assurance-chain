package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strings"
)

// Milestone 11: on-chain staking delegation, unbonding queue, and block-fee reward distribution.

const (
	TxTypeDelegate     = "delegate"
	TxTypeUndelegate   = "undelegate"
	TxTypeClaimRewards = "claim_rewards"

	DefaultUnbondingPeriodBlocks  = uint64(5)
	DefaultValidatorCommissionBps = uint64(1000) // 10%
)

// Delegation is an active stake delegated by Delegator to Validator.
type Delegation struct {
	Delegator     string `json:"delegator"`
	Validator     string `json:"validator"`
	Amount        uint64 `json:"amount"`
	CreatedHeight uint64 `json:"created_height"`
	UpdatedHeight uint64 `json:"updated_height"`
}

// UnbondingEntry is stake leaving a delegation, paid back at CompletionHeight.
type UnbondingEntry struct {
	Delegator        string `json:"delegator"`
	Validator        string `json:"validator"`
	Amount           uint64 `json:"amount"`
	CreationHeight   uint64 `json:"creation_height"`
	CompletionHeight uint64 `json:"completion_height"`
}

// StakingReward is one address's claimable staking reward balance.
type StakingReward struct {
	Address string `json:"address"`
	Amount  uint64 `json:"amount"`
}

// DelegatePayload delegates amount to a validator (ID or operator address).
type DelegatePayload struct {
	Validator string `json:"validator"`
	Amount    uint64 `json:"amount"`
}

// UndelegatePayload starts unbonding amount from a delegation.
type UndelegatePayload struct {
	Validator string `json:"validator"`
	Amount    uint64 `json:"amount"`
}

// ClaimRewardsPayload is optional; claim_rewards accepts an empty payload or {}.
type ClaimRewardsPayload struct{}

func delegationKey(delegator, validator string) string {
	return delegator + "/" + validator
}

func (s *ChainState) ensureStakingMaps() {
	if s.Delegations == nil {
		s.Delegations = make(map[string]Delegation)
	}
	if s.StakingRewards == nil {
		s.StakingRewards = make(map[string]uint64)
	}
}

// resolveStakingValidator accepts a validator ID or operator address and returns the validator.
func (s *ChainState) resolveStakingValidator(ref string) *Validator {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	if v, ok := s.Validators[ref]; ok && v != nil {
		return v
	}
	return s.validatorByAddress(ref)
}

func sortedDelegations(m map[string]Delegation) []Delegation {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Delegation, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func sortedUnbondingEntries(entries []UnbondingEntry) []UnbondingEntry {
	if len(entries) == 0 {
		return nil
	}
	out := append([]UnbondingEntry(nil), entries...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CompletionHeight != out[j].CompletionHeight {
			return out[i].CompletionHeight < out[j].CompletionHeight
		}
		if out[i].Delegator != out[j].Delegator {
			return out[i].Delegator < out[j].Delegator
		}
		if out[i].Validator != out[j].Validator {
			return out[i].Validator < out[j].Validator
		}
		return out[i].CreationHeight < out[j].CreationHeight
	})
	return out
}

func sortedStakingRewards(m map[string]uint64) []StakingReward {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v == 0 {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	out := make([]StakingReward, 0, len(keys))
	for _, k := range keys {
		out = append(out, StakingReward{Address: k, Amount: m[k]})
	}
	return out
}

func (s *ChainState) creditStakingReward(addr string, amount uint64) error {
	if amount == 0 {
		return nil
	}
	s.ensureStakingMaps()
	next, err := safeAddUint64(s.StakingRewards[addr], amount)
	if err != nil {
		return err
	}
	s.StakingRewards[addr] = next
	return nil
}

func (s *ChainState) applyDelegate(tx Transaction, sender *Account, blockHeight uint64) error {
	var p DelegatePayload
	if len(tx.Payload) > 0 {
		if err := json.Unmarshal(tx.Payload, &p); err != nil {
			return fmt.Errorf("decode delegate payload: %w", err)
		}
	}
	if p.Amount == 0 {
		return errors.New("delegate amount must be > 0")
	}
	val := s.resolveStakingValidator(p.Validator)
	if val == nil {
		return fmt.Errorf("validator %q does not exist", strings.TrimSpace(p.Validator))
	}
	if !val.Active || val.Jailed {
		return fmt.Errorf("validator %s is not active", val.ID)
	}
	totalCost, err := safeAddUint64(tx.Fee, p.Amount)
	if err != nil || sender.Balance < totalCost {
		return fmt.Errorf("insufficient balance for delegation: have %d, need %d", sender.Balance, totalCost)
	}

	s.ensureStakingMaps()
	key := delegationKey(tx.From, val.ID)
	del, exists := s.Delegations[key]
	if exists {
		next, err := safeAddUint64(del.Amount, p.Amount)
		if err != nil {
			return err
		}
		del.Amount = next
		del.UpdatedHeight = blockHeight
	} else {
		del = Delegation{
			Delegator:     tx.From,
			Validator:     val.ID,
			Amount:        p.Amount,
			CreatedHeight: blockHeight,
			UpdatedHeight: blockHeight,
		}
	}
	sender.Balance -= p.Amount
	sender.Balance -= tx.Fee
	s.Delegations[key] = del
	return nil
}

func (s *ChainState) applyUndelegate(tx Transaction, sender *Account, blockHeight uint64) error {
	var p UndelegatePayload
	if len(tx.Payload) > 0 {
		if err := json.Unmarshal(tx.Payload, &p); err != nil {
			return fmt.Errorf("decode undelegate payload: %w", err)
		}
	}
	if p.Amount == 0 {
		return errors.New("undelegate amount must be > 0")
	}
	if sender.Balance < tx.Fee {
		return fmt.Errorf("insufficient balance for fee: have %d, need %d", sender.Balance, tx.Fee)
	}
	val := s.resolveStakingValidator(p.Validator)
	validatorID := strings.TrimSpace(p.Validator)
	if val != nil {
		validatorID = val.ID
	}
	s.ensureStakingMaps()
	key := delegationKey(tx.From, validatorID)
	del, ok := s.Delegations[key]
	if !ok || del.Amount < p.Amount {
		have := uint64(0)
		if ok {
			have = del.Amount
		}
		return fmt.Errorf("insufficient delegation to %s: have %d, need %d", validatorID, have, p.Amount)
	}
	del.Amount -= p.Amount
	del.UpdatedHeight = blockHeight
	if del.Amount == 0 {
		delete(s.Delegations, key)
	} else {
		s.Delegations[key] = del
	}
	completion, err := safeAddUint64(blockHeight, DefaultUnbondingPeriodBlocks)
	if err != nil {
		return err
	}
	sender.Balance -= tx.Fee
	s.UnbondingEntries = append(s.UnbondingEntries, UnbondingEntry{
		Delegator:        tx.From,
		Validator:        validatorID,
		Amount:           p.Amount,
		CreationHeight:   blockHeight,
		CompletionHeight: completion,
	})
	return nil
}

func (s *ChainState) applyClaimRewards(tx Transaction, sender *Account) error {
	if len(strings.TrimSpace(string(tx.Payload))) > 0 {
		var p ClaimRewardsPayload
		if err := json.Unmarshal(tx.Payload, &p); err != nil {
			return fmt.Errorf("decode claim_rewards payload: %w", err)
		}
	}
	reward := s.StakingRewards[tx.From]
	if reward == 0 {
		return fmt.Errorf("%s has no claimable staking rewards", tx.From)
	}
	newBal, err := safeAddUint64(sender.Balance, reward)
	if err != nil {
		return err
	}
	sender.Balance = newBal
	sender.Balance -= tx.Fee
	delete(s.StakingRewards, tx.From)
	return nil
}

func blockFeeTotal(txs []Transaction) (uint64, error) {
	var total uint64
	for _, tx := range txs {
		next, err := safeAddUint64(total, tx.Fee)
		if err != nil {
			return 0, err
		}
		total = next
	}
	return total, nil
}

func mulDivUint64(a, b, d uint64) uint64 {
	if d == 0 {
		return 0
	}
	var x, y, z big.Int
	x.SetUint64(a)
	y.SetUint64(b)
	z.SetUint64(d)
	x.Mul(&x, &y)
	x.Div(&x, &z)
	return x.Uint64()
}

// proposerDelegationIDs returns validator IDs operated by proposer.
func (s *ChainState) proposerDelegationIDs(proposer string) map[string]struct{} {
	ids := make(map[string]struct{})
	for id, v := range s.Validators {
		if v != nil && v.Address == proposer {
			ids[id] = struct{}{}
		}
	}
	return ids
}

// EndBlockStaking runs the deterministic end-of-block staking hook:
// mature unbonding entries, then route block fees to the proposer and its delegators
// only when the proposer has at least one active delegation.
func (s *ChainState) EndBlockStaking(blockHeight uint64, proposer string, txs []Transaction) error {
	if len(s.UnbondingEntries) > 0 {
		remaining := make([]UnbondingEntry, 0, len(s.UnbondingEntries))
		for _, entry := range s.UnbondingEntries {
			if entry.CompletionHeight <= blockHeight {
				acc := s.getOrCreateAccount(entry.Delegator)
				next, err := safeAddUint64(acc.Balance, entry.Amount)
				if err != nil {
					return err
				}
				acc.Balance = next
				continue
			}
			remaining = append(remaining, entry)
		}
		if len(remaining) == 0 {
			s.UnbondingEntries = nil
		} else {
			s.UnbondingEntries = remaining
		}
	}

	// Route priority-fee validator tips from treasury escrow to the block proposer.
	priorityTips, err := blockPriorityTipTotal(txs)
	if err != nil {
		return err
	}
	if priorityTips > 0 && strings.TrimSpace(proposer) != "" {
		treasury := s.getOrCreateAccount(TreasuryAddress)
		if treasury.Balance < priorityTips {
			return fmt.Errorf("treasury balance %d is below priority tips %d", treasury.Balance, priorityTips)
		}
		treasury.Balance -= priorityTips
		proposerAcc := s.getOrCreateAccount(proposer)
		newPropBal, err := safeAddUint64(proposerAcc.Balance, priorityTips)
		if err != nil {
			return err
		}
		proposerAcc.Balance = newPropBal
	}

	blockFees, err := blockFeeTotal(txs)
	if err != nil {
		return err
	}
	if blockFees == 0 || len(s.Delegations) == 0 || strings.TrimSpace(proposer) == "" {
		return nil
	}
	ids := s.proposerDelegationIDs(proposer)
	if len(ids) == 0 {
		return nil
	}
	active := make([]Delegation, 0)
	var totalDelegated uint64
	for _, del := range s.Delegations {
		if del.Amount == 0 {
			continue
		}
		if _, ok := ids[del.Validator]; !ok {
			continue
		}
		active = append(active, del)
		next, err := safeAddUint64(totalDelegated, del.Amount)
		if err != nil {
			return err
		}
		totalDelegated = next
	}
	if len(active) == 0 || totalDelegated == 0 {
		return nil
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].Delegator != active[j].Delegator {
			return active[i].Delegator < active[j].Delegator
		}
		return active[i].Validator < active[j].Validator
	})

	treasury := s.getOrCreateAccount(TreasuryAddress)
	if treasury.Balance < blockFees {
		return fmt.Errorf("treasury balance %d is below block fees %d", treasury.Balance, blockFees)
	}
	treasury.Balance -= blockFees

	commission := mulDivUint64(blockFees, DefaultValidatorCommissionBps, 10000)
	remainder := blockFees - commission
	if err := s.creditStakingReward(proposer, commission); err != nil {
		return err
	}
	var distributed uint64
	for _, del := range active {
		share := mulDivUint64(remainder, del.Amount, totalDelegated)
		if err := s.creditStakingReward(del.Delegator, share); err != nil {
			return err
		}
		distributed += share
	}
	dust := remainder - distributed
	if err := s.creditStakingReward(proposer, dust); err != nil {
		return err
	}
	return nil
}

// StakingDelegationList returns delegations filtered by delegator/validator, sorted by delegator then validator.
func (s *ChainState) StakingDelegationList(delegator, validator string) []Delegation {
	delegator = strings.TrimSpace(delegator)
	validator = strings.TrimSpace(validator)
	var validatorID string
	if validator != "" {
		if v := s.resolveStakingValidator(validator); v != nil {
			validatorID = v.ID
		} else {
			validatorID = validator
		}
	}
	out := make([]Delegation, 0)
	for _, d := range sortedDelegations(s.Delegations) {
		if delegator != "" && d.Delegator != delegator {
			continue
		}
		if validator != "" && d.Validator != validatorID && d.Validator != validator {
			continue
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Delegator != out[j].Delegator {
			return out[i].Delegator < out[j].Delegator
		}
		return out[i].Validator < out[j].Validator
	})
	return out
}

// StakingUnbondingList returns unbonding entries filtered by delegator, sorted by completion height then delegator.
func (s *ChainState) StakingUnbondingList(delegator string) []UnbondingEntry {
	delegator = strings.TrimSpace(delegator)
	out := make([]UnbondingEntry, 0)
	for _, e := range sortedUnbondingEntries(s.UnbondingEntries) {
		if delegator != "" && e.Delegator != delegator {
			continue
		}
		out = append(out, e)
	}
	return out
}

// StakingRewardList returns claimable rewards filtered by address, sorted by address, plus the returned total.
func (s *ChainState) StakingRewardList(address string) ([]StakingReward, uint64) {
	address = strings.TrimSpace(address)
	out := make([]StakingReward, 0)
	var total uint64
	for _, r := range sortedStakingRewards(s.StakingRewards) {
		if address != "" && r.Address != address {
			continue
		}
		out = append(out, r)
		total += r.Amount
	}
	return out, total
}

func (n *Node) registerStakingRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/staking/delegations", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		q := r.URL.Query()
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"delegations": n.StateSnapshot().StakingDelegationList(q.Get("delegator"), q.Get("validator")),
		})
	})
	mux.HandleFunc("/staking/unbonding", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"unbonding": n.StateSnapshot().StakingUnbondingList(r.URL.Query().Get("delegator")),
		})
	})
	mux.HandleFunc("/staking/rewards", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rewards, total := n.StateSnapshot().StakingRewardList(r.URL.Query().Get("address"))
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"rewards":       rewards,
			"total_accrued": total,
		})
	})
}
