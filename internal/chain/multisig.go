package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Milestone 10: on-chain M-of-N threshold multisig vaults.

const (
	TxTypeMultisigCreate  = "multisig_create"
	TxTypeMultisigPropose = "multisig_propose"
	TxTypeMultisigApprove = "multisig_approve"

	MultisigStatusPending  = "pending"
	MultisigStatusExecuted = "executed"

	maxMultisigIDLen  = 128
	maxMultisigMemo   = 512
	maxMultisigOwners = 64
)

// MultisigAccount is an on-chain M-of-N threshold vault controlled by its owners.
type MultisigAccount struct {
	MultisigID    string   `json:"multisig_id"`
	Title         string   `json:"title,omitempty"`
	Address       string   `json:"address"`
	Owners        []string `json:"owners"`
	Threshold     uint64   `json:"threshold"`
	Creator       string   `json:"creator"`
	CreatedHeight uint64   `json:"created_height"`
}

// MultisigProposal is a spend proposal from a multisig vault awaiting owner approvals.
type MultisigProposal struct {
	ProposalID     string   `json:"proposal_id"`
	MultisigID     string   `json:"multisig_id"`
	Proposer       string   `json:"proposer"`
	Recipient      string   `json:"recipient"`
	Amount         uint64   `json:"amount"`
	Memo           string   `json:"memo,omitempty"`
	Approvals      []string `json:"approvals"`
	Status         string   `json:"status"`
	CreatedHeight  uint64   `json:"created_height"`
	ExecutedHeight uint64   `json:"executed_height,omitempty"`
}

// MultisigCreatePayload creates a multisig vault, optionally funding it from the sender.
type MultisigCreatePayload struct {
	MultisigID          string   `json:"multisig_id"`
	Title               string   `json:"title,omitempty"`
	Owners              []string `json:"owners"`
	Threshold           uint64   `json:"threshold"`
	InitialDepositU0AIG uint64   `json:"initial_deposit_u0aig,omitempty"`
}

// MultisigProposePayload proposes a transfer out of a multisig vault.
type MultisigProposePayload struct {
	ProposalID string `json:"proposal_id"`
	MultisigID string `json:"multisig_id"`
	Recipient  string `json:"recipient"`
	Amount     uint64 `json:"amount"`
	Memo       string `json:"memo,omitempty"`
}

// MultisigApprovePayload approves a pending multisig spend proposal.
type MultisigApprovePayload struct {
	ProposalID string `json:"proposal_id"`
}

// MultisigAccountView is a MultisigAccount plus its live vault balance.
type MultisigAccountView struct {
	MultisigAccount
	Balance uint64 `json:"balance"`
}

// DeriveMultisigAddress deterministically derives the 0ai1 vault address for a multisig ID.
func DeriveMultisigAddress(multisigID string) string {
	sum := sha256.Sum256([]byte("0ai-multisig:" + multisigID))
	return AddressPrefix + hex.EncodeToString(sum[:20])
}

func (s *ChainState) ensureMultisigMaps() {
	if s.MultisigAccounts == nil {
		s.MultisigAccounts = make(map[string]MultisigAccount)
	}
	if s.MultisigProposals == nil {
		s.MultisigProposals = make(map[string]MultisigProposal)
	}
}

func cloneMultisigAccount(a MultisigAccount) MultisigAccount {
	a.Owners = append([]string(nil), a.Owners...)
	return a
}

func cloneMultisigProposal(p MultisigProposal) MultisigProposal {
	p.Approvals = append([]string(nil), p.Approvals...)
	return p
}

func sortedMultisigAccounts(m map[string]MultisigAccount) []MultisigAccount {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]MultisigAccount, 0, len(keys))
	for _, k := range keys {
		out = append(out, cloneMultisigAccount(m[k]))
	}
	return out
}

func sortedMultisigProposals(m map[string]MultisigProposal) []MultisigProposal {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]MultisigProposal, 0, len(keys))
	for _, k := range keys {
		out = append(out, cloneMultisigProposal(m[k]))
	}
	return out
}

func isMultisigOwner(ms MultisigAccount, addr string) bool {
	for _, o := range ms.Owners {
		if o == addr {
			return true
		}
	}
	return false
}

func validateMultisigID(kind, id string) error {
	if id == "" {
		return fmt.Errorf("%s is required", kind)
	}
	if len(id) > maxMultisigIDLen {
		return fmt.Errorf("%s exceeds %d characters", kind, maxMultisigIDLen)
	}
	return nil
}

// transferFromVault moves amount from the vault address to recipient, checking balance and overflow.
func (s *ChainState) transferFromVault(vault, recipient string, amount uint64) error {
	src, ok := s.Accounts[vault]
	if !ok || src.Balance < amount {
		have := uint64(0)
		if ok {
			have = src.Balance
		}
		return fmt.Errorf("insufficient multisig vault balance: have %d, need %d", have, amount)
	}
	dst := s.getOrCreateAccount(recipient)
	newBal, err := safeAddUint64(dst.Balance, amount)
	if err != nil {
		return err
	}
	src.Balance -= amount
	dst.Balance = newBal
	return nil
}

func (s *ChainState) applyMultisigCreate(tx Transaction, sender *Account, blockHeight uint64) error {
	var p MultisigCreatePayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode multisig_create payload: %w", err)
	}
	id := strings.TrimSpace(p.MultisigID)
	if err := validateMultisigID("multisig_id", id); err != nil {
		return err
	}
	if len(p.Owners) == 0 {
		return errors.New("multisig owners are required")
	}
	if len(p.Owners) > maxMultisigOwners {
		return fmt.Errorf("multisig owners exceed %d", maxMultisigOwners)
	}
	owners := make([]string, 0, len(p.Owners))
	seen := make(map[string]struct{}, len(p.Owners))
	for _, o := range p.Owners {
		owner := strings.TrimSpace(o)
		if err := ValidateAddress(owner); err != nil {
			return fmt.Errorf("invalid multisig owner: %w", err)
		}
		if _, dup := seen[owner]; dup {
			return fmt.Errorf("duplicate multisig owner %s", owner)
		}
		seen[owner] = struct{}{}
		owners = append(owners, owner)
	}
	sort.Strings(owners)
	if p.Threshold < 1 || p.Threshold > uint64(len(owners)) {
		return fmt.Errorf("multisig threshold %d must satisfy 1 <= threshold <= %d owners", p.Threshold, len(owners))
	}
	s.ensureMultisigMaps()
	if _, exists := s.MultisigAccounts[id]; exists {
		return fmt.Errorf("multisig %s already exists", id)
	}
	vault := DeriveMultisigAddress(id)

	totalCost, err := safeAddUint64(tx.Fee, p.InitialDepositU0AIG)
	if err != nil || sender.Balance < totalCost {
		return fmt.Errorf("insufficient balance for multisig deposit: have %d, need %d", sender.Balance, totalCost)
	}
	if p.InitialDepositU0AIG > 0 {
		dst := s.getOrCreateAccount(vault)
		newBal, err := safeAddUint64(dst.Balance, p.InitialDepositU0AIG)
		if err != nil {
			return err
		}
		// sender may be re-resolved if vault == sender (impossible in practice, but safe).
		sender = s.Accounts[tx.From]
		sender.Balance -= p.InitialDepositU0AIG
		dst.Balance = newBal
	}
	sender = s.Accounts[tx.From]
	sender.Balance -= tx.Fee

	s.MultisigAccounts[id] = MultisigAccount{
		MultisigID:    id,
		Title:         strings.TrimSpace(p.Title),
		Address:       vault,
		Owners:        owners,
		Threshold:     p.Threshold,
		Creator:       tx.From,
		CreatedHeight: blockHeight,
	}
	return nil
}

func (s *ChainState) applyMultisigPropose(tx Transaction, sender *Account, blockHeight uint64) error {
	var p MultisigProposePayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode multisig_propose payload: %w", err)
	}
	pid := strings.TrimSpace(p.ProposalID)
	if err := validateMultisigID("proposal_id", pid); err != nil {
		return err
	}
	mid := strings.TrimSpace(p.MultisigID)
	if err := validateMultisigID("multisig_id", mid); err != nil {
		return err
	}
	recipient := strings.TrimSpace(p.Recipient)
	if err := ValidateAddress(recipient); err != nil {
		return fmt.Errorf("invalid multisig recipient: %w", err)
	}
	if p.Amount == 0 {
		return errors.New("multisig proposal amount must be > 0")
	}
	if len(p.Memo) > maxMultisigMemo {
		return fmt.Errorf("multisig memo exceeds %d characters", maxMultisigMemo)
	}
	ms, ok := s.MultisigAccounts[mid]
	if !ok {
		return fmt.Errorf("multisig %s does not exist", mid)
	}
	if !isMultisigOwner(ms, tx.From) {
		return fmt.Errorf("%s is not an owner of multisig %s", tx.From, mid)
	}
	s.ensureMultisigMaps()
	if _, exists := s.MultisigProposals[pid]; exists {
		return fmt.Errorf("multisig proposal %s already exists", pid)
	}
	if sender.Balance < tx.Fee {
		return fmt.Errorf("insufficient balance for fee: have %d, need %d", sender.Balance, tx.Fee)
	}

	prop := MultisigProposal{
		ProposalID:    pid,
		MultisigID:    mid,
		Proposer:      tx.From,
		Recipient:     recipient,
		Amount:        p.Amount,
		Memo:          p.Memo,
		Approvals:     []string{tx.From},
		Status:        MultisigStatusPending,
		CreatedHeight: blockHeight,
	}
	if ms.Threshold == 1 {
		vault := s.Accounts[ms.Address]
		if vault != nil && vault.Balance >= p.Amount {
			if err := s.transferFromVault(ms.Address, recipient, p.Amount); err != nil {
				return err
			}
			prop.Status = MultisigStatusExecuted
			prop.ExecutedHeight = blockHeight
		}
	}
	sender.Balance -= tx.Fee
	s.MultisigProposals[pid] = prop
	return nil
}

func (s *ChainState) applyMultisigApprove(tx Transaction, sender *Account, blockHeight uint64) error {
	var p MultisigApprovePayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode multisig_approve payload: %w", err)
	}
	pid := strings.TrimSpace(p.ProposalID)
	if err := validateMultisigID("proposal_id", pid); err != nil {
		return err
	}
	prop, ok := s.MultisigProposals[pid]
	if !ok {
		return fmt.Errorf("multisig proposal %s does not exist", pid)
	}
	ms, ok := s.MultisigAccounts[prop.MultisigID]
	if !ok {
		return fmt.Errorf("multisig %s does not exist", prop.MultisigID)
	}
	if !isMultisigOwner(ms, tx.From) {
		return fmt.Errorf("%s is not an owner of multisig %s", tx.From, ms.MultisigID)
	}
	if prop.Status != MultisigStatusPending {
		return fmt.Errorf("multisig proposal %s is %s, not pending", pid, prop.Status)
	}
	for _, a := range prop.Approvals {
		if a == tx.From {
			return fmt.Errorf("%s has already approved multisig proposal %s", tx.From, pid)
		}
	}
	if sender.Balance < tx.Fee {
		return fmt.Errorf("insufficient balance for fee: have %d, need %d", sender.Balance, tx.Fee)
	}

	prop = cloneMultisigProposal(prop)
	prop.Approvals = append(prop.Approvals, tx.From)
	if uint64(len(prop.Approvals)) >= ms.Threshold {
		if err := s.transferFromVault(ms.Address, prop.Recipient, prop.Amount); err != nil {
			return err
		}
		prop.Status = MultisigStatusExecuted
		prop.ExecutedHeight = blockHeight
	}
	sender.Balance -= tx.Fee
	s.MultisigProposals[pid] = prop
	return nil
}

// MultisigAccountViews returns vaults with live balances, sorted by multisig_id (never nil).
func (s *ChainState) MultisigAccountViews() []MultisigAccountView {
	out := make([]MultisigAccountView, 0, len(s.MultisigAccounts))
	for _, ms := range sortedMultisigAccounts(s.MultisigAccounts) {
		view := MultisigAccountView{MultisigAccount: ms}
		if acc, ok := s.Accounts[ms.Address]; ok && acc != nil {
			view.Balance = acc.Balance
		}
		out = append(out, view)
	}
	return out
}

// MultisigProposalList returns proposals filtered by multisig_id/status, sorted by proposal_id (never nil).
func (s *ChainState) MultisigProposalList(multisigID, status string) []MultisigProposal {
	out := make([]MultisigProposal, 0, len(s.MultisigProposals))
	for _, p := range sortedMultisigProposals(s.MultisigProposals) {
		if multisigID != "" && p.MultisigID != multisigID {
			continue
		}
		if status != "" && !strings.EqualFold(p.Status, status) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (n *Node) registerMultisigRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/multisig/accounts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, map[string]any{"accounts": n.StateSnapshot().MultisigAccountViews()})
	})
	mux.HandleFunc("/multisig/proposals", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		mid := strings.TrimSpace(r.URL.Query().Get("multisig_id"))
		status := strings.TrimSpace(r.URL.Query().Get("status"))
		writeRPCJSON(w, http.StatusOK, map[string]any{"proposals": n.StateSnapshot().MultisigProposalList(mid, status)})
	})
}
