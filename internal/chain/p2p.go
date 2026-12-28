package chain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrHeightGap indicates a received block is ahead of localHeight+1 and requires catch-up sync.
var ErrHeightGap = errors.New("block height gap detected")

const (
	// MaxDiscoveredPeers caps the number of dynamically discovered P2P peers retained in the peer book.
	MaxDiscoveredPeers   = 64
	PeerSourceConfigured = "configured"
	PeerSourceDiscovered = "discovered"
)

// PeerInfo advertises a node's identity, chain/genesis commitment, current height, and peer-book metadata.
type PeerInfo struct {
	NodeID      string `json:"node_id"`
	Address     string `json:"address"`
	P2PURL      string `json:"p2p_url"`
	ChainID     string `json:"chain_id"`
	GenesisHash string `json:"genesis_hash"`
	Height      uint64 `json:"height"`
	Source      string `json:"source,omitempty"`
	Connected   bool   `json:"connected"`
	LastSeen    string `json:"last_seen,omitempty"`
}

// PeerBookSnapshot is returned by GET /p2p/peers and summarizes static vs dynamically discovered peers.
type PeerBookSnapshot struct {
	Self            string     `json:"self"`
	NodeRole        string     `json:"node_role,omitempty"`
	PEXEnabled      bool       `json:"pex_enabled"`
	ConnectedCount  int        `json:"connected_count"`
	ConfiguredPeers []string   `json:"configured_peers"`
	DiscoveredPeers []string   `json:"discovered_peers"`
	Peers           []PeerInfo `json:"peers"`
}

// HandshakeResponse returns the remote peer's info plus its known peers for seed discovery.
type HandshakeResponse struct {
	Peer  PeerInfo   `json:"peer"`
	Peers []PeerInfo `json:"peers"`
}

// ProposeRequest is sent by the weighted round-robin proposer to peers to collect BFT precommit votes.
type ProposeRequest struct {
	Round uint32 `json:"round"`
	Block Block  `json:"block"`
}

// BlocksSyncResponse is returned by GET /p2p/blocks for catch-up sync.
type BlocksSyncResponse struct {
	From   uint64  `json:"from"`
	Tip    uint64  `json:"tip"`
	Blocks []Block `json:"blocks"`
}

// ConsensusStatus exposes active validators, voting power, quorum threshold, and next proposer.
type ConsensusStatus struct {
	ChainID           string      `json:"chain_id"`
	Height            uint64      `json:"height"`
	Round             uint32      `json:"round"`
	TotalVotingPower  uint64      `json:"total_voting_power"`
	QuorumVotingPower uint64      `json:"quorum_voting_power"`
	NextProposer      string      `json:"next_proposer"`
	NextProposerID    string      `json:"next_proposer_id"`
	ActiveValidators  []Validator `json:"active_validators"`
}

// SetP2PURL sets the advertised P2P base URL for this node (e.g. http://127.0.0.1:26656).
func (n *Node) SetP2PURL(rawURL string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.p2pURL = normalizeURL(rawURL)
}

// LocalPeerInfo returns this node's current PeerInfo.
func (n *Node) LocalPeerInfo() PeerInfo {
	n.mu.RLock()
	defer n.mu.RUnlock()
	addr := n.localValidatorAddressLocked()
	return PeerInfo{
		NodeID:      addr,
		Address:     addr,
		P2PURL:      n.p2pURL,
		ChainID:     n.state.ChainID,
		GenesisHash: n.genesisHash,
		Height:      n.state.Height,
	}
}

// SetConfiguredPeers registers static/configured peer URLs (excluding self) in the thread-safe peer book.
func (n *Node) SetConfiguredPeers(peerURLs []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.configuredPeers == nil {
		n.configuredPeers = make(map[string]struct{})
	}
	for _, raw := range peerURLs {
		u := normalizeURL(raw)
		if u == "" || u == n.p2pURL {
			continue
		}
		n.configuredPeers[u] = struct{}{}
		if existing, ok := n.peers[u]; ok {
			existing.Source = PeerSourceConfigured
			n.peers[u] = existing
		}
	}
}

func (n *Node) discoveredPeerCountLocked() int {
	count := 0
	for u, p := range n.peers {
		if _, isCfg := n.configuredPeers[u]; isCfg {
			continue
		}
		if p.Source == "" || p.Source == PeerSourceDiscovered {
			count++
		}
	}
	return count
}

// Peers returns a sorted snapshot of all known peers.
func (n *Node) Peers() []PeerInfo {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]PeerInfo, 0, len(n.peers))
	for u, p := range n.peers {
		if _, isCfg := n.configuredPeers[u]; isCfg {
			p.Source = PeerSourceConfigured
		} else if p.Source == "" {
			p.Source = PeerSourceDiscovered
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].P2PURL < out[j].P2PURL })
	return out
}

// PublicPeers returns a sorted snapshot of known peers excluding any private peers.
func (n *Node) PublicPeers() []PeerInfo {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]PeerInfo, 0, len(n.peers))
	for u, p := range n.peers {
		if _, isPriv := n.privatePeers[u]; isPriv {
			continue
		}
		if _, isCfg := n.configuredPeers[u]; isCfg {
			p.Source = PeerSourceConfigured
		} else if p.Source == "" {
			p.Source = PeerSourceDiscovered
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].P2PURL < out[j].P2PURL })
	return out
}

// PeerBook returns a full structured snapshot of this node's public peer book for GET /p2p/peers and PEX.
// Any peer URL registered in private_peers is stripped so private validator endpoints remain hidden behind sentries.
func (n *Node) PeerBook() PeerBookSnapshot {
	n.mu.RLock()
	defer n.mu.RUnlock()
	configuredSet := make(map[string]struct{}, len(n.configuredPeers))
	configured := make([]string, 0, len(n.configuredPeers))
	for u := range n.configuredPeers {
		if u == "" || u == n.p2pURL {
			continue
		}
		if _, isPriv := n.privatePeers[u]; isPriv {
			continue
		}
		configuredSet[u] = struct{}{}
		configured = append(configured, u)
	}
	sort.Strings(configured)

	discovered := make([]string, 0, len(n.peers))
	peers := make([]PeerInfo, 0, len(n.peers))
	connectedCount := 0
	for u, p := range n.peers {
		if u == "" || u == n.p2pURL {
			continue
		}
		if _, isPriv := n.privatePeers[u]; isPriv {
			continue
		}
		if _, isCfg := configuredSet[u]; isCfg {
			p.Source = PeerSourceConfigured
		} else {
			p.Source = PeerSourceDiscovered
			discovered = append(discovered, u)
		}
		if p.Connected {
			connectedCount++
		}
		peers = append(peers, p)
	}
	sort.Strings(discovered)
	sort.Slice(peers, func(i, j int) bool { return peers[i].P2PURL < peers[j].P2PURL })

	return PeerBookSnapshot{
		Self:            n.p2pURL,
		NodeRole:        n.roleLocked(),
		PEXEnabled:      !n.disablePEX,
		ConnectedCount:  connectedCount,
		ConfiguredPeers: configured,
		DiscoveredPeers: discovered,
		Peers:           peers,
	}
}

// ConsensusSnapshot returns the current BFT consensus status.
func (n *Node) ConsensusSnapshot() ConsensusStatus {
	n.mu.RLock()
	defer n.mu.RUnlock()
	active := ActiveValidators(n.state.Validators)
	total := TotalVotingPower(n.state.Validators)
	quorum := QuorumVotingPower(total)
	nextHeight := n.state.Height + 1
	nextProp, _ := SelectProposer(n.state.Validators, nextHeight, n.round)
	return ConsensusStatus{
		ChainID:           n.state.ChainID,
		Height:            n.state.Height,
		Round:             n.round,
		TotalVotingPower:  total,
		QuorumVotingPower: quorum,
		NextProposer:      nextProp.Address,
		NextProposerID:    nextProp.ID,
		ActiveValidators:  active,
	}
}

// ConnectPeer performs a P2P handshake with peerURL, enforcing matching chain_id and genesis_hash,
// registers the peer, and recursively learns peers advertised by seeds (single hop).
func (n *Node) ConnectPeer(peerURL string) error {
	cleanURL := normalizeURL(peerURL)
	if cleanURL == "" {
		return errors.New("empty peer url")
	}
	local := n.LocalPeerInfo()
	if cleanURL == local.P2PURL {
		return nil
	}

	var resp HandshakeResponse
	if err := n.p2pPostJSON(cleanURL+"/p2p/handshake", local, &resp); err != nil {
		n.mu.Lock()
		if existing, ok := n.peers[cleanURL]; ok {
			existing.Connected = false
			n.peers[cleanURL] = existing
		}
		n.mu.Unlock()
		return fmt.Errorf("handshake with %s: %w", cleanURL, err)
	}
	if err := n.validateAndRegisterPeer(resp.Peer, cleanURL); err != nil {
		return err
	}

	// Register discovered peers from seed/peer response (best effort, bounded by MaxDiscoveredPeers).
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, discovered := range resp.Peers {
		dURL := normalizeURL(discovered.P2PURL)
		if dURL == "" || dURL == local.P2PURL || dURL == cleanURL {
			continue
		}
		if discovered.ChainID == local.ChainID && discovered.GenesisHash == local.GenesisHash {
			n.mu.Lock()
			if _, exists := n.peers[dURL]; !exists {
				_, isCfg := n.configuredPeers[dURL]
				if isCfg || n.discoveredPeerCountLocked() < MaxDiscoveredPeers {
					discovered.P2PURL = dURL
					if isCfg {
						discovered.Source = PeerSourceConfigured
					} else {
						discovered.Source = PeerSourceDiscovered
					}
					discovered.Connected = false
					discovered.LastSeen = now
					n.peers[dURL] = discovered
				}
			}
			n.mu.Unlock()
		}
	}
	return nil
}

// ExchangePeers performs one lightweight Peer Exchange (PEX) round against known peers:
// it queries GET /p2p/peers from each known peer, discovers new peer addresses (deduplicated,
// never including self, capped at MaxDiscoveredPeers), and connects to them automatically.
func (n *Node) ExchangePeers() int {
	n.mu.RLock()
	if n.disablePEX {
		n.mu.RUnlock()
		return 0
	}
	n.mu.RUnlock()
	local := n.LocalPeerInfo()

	n.mu.RLock()
	targets := make([]string, 0, len(n.peers)+len(n.configuredPeers))
	seenTarget := make(map[string]struct{}, len(n.peers)+len(n.configuredPeers))
	for u := range n.configuredPeers {
		if u != "" && u != local.P2PURL {
			seenTarget[u] = struct{}{}
			targets = append(targets, u)
		}
	}
	for u := range n.peers {
		if u == "" || u == local.P2PURL {
			continue
		}
		if _, dup := seenTarget[u]; !dup {
			seenTarget[u] = struct{}{}
			targets = append(targets, u)
		}
	}
	n.mu.RUnlock()

	candidates := make([]string, 0)
	seenCand := make(map[string]struct{})
	addCandidate := func(raw string) {
		u := normalizeURL(raw)
		if u == "" || u == local.P2PURL {
			return
		}
		if _, dup := seenCand[u]; dup {
			return
		}
		seenCand[u] = struct{}{}
		candidates = append(candidates, u)
	}

	// Include any already-known-but-unconnected peers first.
	n.mu.RLock()
	for u, p := range n.peers {
		if !p.Connected {
			addCandidate(u)
		}
	}
	n.mu.RUnlock()

	for _, target := range targets {
		var book PeerBookSnapshot
		if err := n.p2pGetJSON(target+"/p2p/peers", &book); err != nil {
			continue
		}
		for _, p := range book.Peers {
			if p.ChainID != "" && p.ChainID != local.ChainID {
				continue
			}
			if p.GenesisHash != "" && p.GenesisHash != local.GenesisHash {
				continue
			}
			addCandidate(p.P2PURL)
		}
		for _, u := range book.ConfiguredPeers {
			addCandidate(u)
		}
		for _, u := range book.DiscoveredPeers {
			addCandidate(u)
		}
	}

	connectedNew := 0
	for _, cand := range candidates {
		n.mu.RLock()
		existing, exists := n.peers[cand]
		_, isCfg := n.configuredPeers[cand]
		discCount := n.discoveredPeerCountLocked()
		n.mu.RUnlock()

		if exists && existing.Connected {
			continue
		}
		if !exists && !isCfg && discCount >= MaxDiscoveredPeers {
			continue
		}
		if err := n.ConnectPeer(cand); err == nil {
			connectedNew++
		}
	}
	return connectedNew
}

func (n *Node) validateAndRegisterPeer(remote PeerInfo, fallbackURL string) error {
	local := n.LocalPeerInfo()
	if remote.ChainID != local.ChainID {
		return fmt.Errorf("peer chain_id mismatch: got %q, expected %q", remote.ChainID, local.ChainID)
	}
	if remote.GenesisHash != local.GenesisHash {
		return fmt.Errorf("peer genesis_hash mismatch: got %q, expected %q", remote.GenesisHash, local.GenesisHash)
	}
	pURL := normalizeURL(remote.P2PURL)
	if pURL == "" {
		pURL = normalizeURL(fallbackURL)
	}
	if pURL == "" || pURL == local.P2PURL {
		return nil
	}
	remote.P2PURL = pURL
	remote.Connected = true
	remote.LastSeen = time.Now().UTC().Format(time.RFC3339Nano)

	n.mu.Lock()
	defer n.mu.Unlock()
	_, isCfg := n.configuredPeers[pURL]
	if isCfg {
		remote.Source = PeerSourceConfigured
	} else {
		remote.Source = PeerSourceDiscovered
		if _, exists := n.peers[pURL]; !exists && n.discoveredPeerCountLocked() >= MaxDiscoveredPeers {
			return nil
		}
	}
	n.peers[pURL] = remote
	return nil
}

// EvaluateProposal validates a proposed block for (localHeight+1, round) and signs a BFT PrecommitVote.
func (n *Node) EvaluateProposal(req ProposeRequest) (PrecommitVote, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	if n.roleLocked() != NodeRoleValidator {
		return PrecommitVote{}, fmt.Errorf("node role %q does not participate in BFT voting", n.roleLocked())
	}
	if halt, plan := n.upgradeHaltRequiredLocked(); halt {
		return PrecommitVote{}, &UpgradeHaltError{Plan: *plan, CurrentHeight: n.state.Height, CurrentVersion: n.softwareVersionLocked()}
	}
	expectedHeight := n.state.Height + 1
	b := req.Block
	if b.Header.Height != expectedHeight {
		return PrecommitVote{}, fmt.Errorf("proposal height %d does not match expected %d", b.Header.Height, expectedHeight)
	}
	if b.Header.ChainID != n.state.ChainID {
		return PrecommitVote{}, fmt.Errorf("proposal chain_id %q does not match %q", b.Header.ChainID, n.state.ChainID)
	}
	if b.Header.PrevHash != n.state.LastBlockHash {
		return PrecommitVote{}, fmt.Errorf("proposal prev_hash mismatch")
	}
	if err := b.VerifyIntegrity(); err != nil {
		return PrecommitVote{}, err
	}

	expectedProposer, err := SelectProposer(n.state.Validators, b.Header.Height, req.Round)
	if err != nil {
		return PrecommitVote{}, err
	}
	if b.Header.Proposer != expectedProposer.Address {
		return PrecommitVote{}, fmt.Errorf("proposal proposer %s does not match expected %s for (height=%d, round=%d)",
			b.Header.Proposer, expectedProposer.Address, b.Header.Height, req.Round)
	}
	if !strings.EqualFold(b.Header.ProposerPubKey, expectedProposer.PubKey) {
		return PrecommitVote{}, fmt.Errorf("proposal proposer_pub_key does not match active validator %s consensus key", expectedProposer.Address)
	}

	// Ensure this node is an active validator before signing a precommit.
	localValAddr := n.localValidatorAddressLocked()
	signer := n.signerLocked()
	isActiveVal := false
	for _, v := range ActiveValidators(n.state.Validators) {
		if v.Address == localValAddr && strings.EqualFold(v.PubKey, signer.PubKeyHex()) {
			isActiveVal = true
			break
		}
	}
	if !isActiveVal {
		return PrecommitVote{}, errors.New("local node is not an active validator")
	}

	// Deterministically simulate all transactions and verify StateRoot.
	sim := n.state.Clone()
	sim.CompleteActiveUpgrade(n.state.Height)
	for idx, tx := range b.Transactions {
		if err := sim.ApplyTransaction(tx, b.Header.Height, b.Header.Timestamp); err != nil {
			return PrecommitVote{}, fmt.Errorf("proposal tx %d failed execution: %w", idx, err)
		}
	}
	if err := sim.EndBlockStaking(b.Header.Height, b.Header.Proposer, b.Transactions); err != nil {
		return PrecommitVote{}, fmt.Errorf("proposal end-block staking failed: %w", err)
	}
	computedRoot, err := sim.StateRoot()
	if err != nil {
		return PrecommitVote{}, err
	}
	if b.Header.StateRoot != computedRoot {
		return PrecommitVote{}, fmt.Errorf("proposal state_root mismatch: got %s, expected %s", b.Header.StateRoot, computedRoot)
	}

	return SignPrecommitWithSigner(n.state.ChainID, b.Header.Height, req.Round, b.Hash, localValAddr, signer)
}

// ApplyCommittedBlock verifies a finalized block (including its BFT CommitCertificate and state transition)
// and durably commits it to disk and memory. Returns nil if height <= localHeight (idempotent).
func (n *Node) ApplyCommittedBlock(block Block) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	if block.Header.Height <= n.state.Height {
		return nil
	}
	if block.Header.Height != n.state.Height+1 {
		return fmt.Errorf("%w: got height %d, local height %d", ErrHeightGap, block.Header.Height, n.state.Height)
	}
	if block.Header.ChainID != n.state.ChainID {
		return fmt.Errorf("block chain_id %q does not match %q", block.Header.ChainID, n.state.ChainID)
	}
	if block.Header.PrevHash != n.state.LastBlockHash {
		return fmt.Errorf("block %d prev_hash mismatch", block.Header.Height)
	}
	if err := block.VerifyIntegrity(); err != nil {
		return err
	}

	activeCount := len(ActiveValidators(n.state.Validators))
	if block.Commit != nil {
		if err := VerifyCommitCertificate(block.Commit, block, n.state.Validators); err != nil {
			return err
		}
		expectedProposer, err := SelectProposer(n.state.Validators, block.Header.Height, block.Commit.Round)
		if err != nil {
			return err
		}
		if block.Header.Proposer != expectedProposer.Address {
			return fmt.Errorf("block %d proposer %s does not match expected %s (round %d)",
				block.Header.Height, block.Header.Proposer, expectedProposer.Address, block.Commit.Round)
		}
		if !strings.EqualFold(block.Header.ProposerPubKey, expectedProposer.PubKey) {
			return fmt.Errorf("block %d proposer_pub_key does not match active validator %s consensus key",
				block.Header.Height, expectedProposer.Address)
		}
	} else if activeCount > 1 {
		return fmt.Errorf("block %d missing BFT commit certificate for %d active validators", block.Header.Height, activeCount)
	}

	nextState := n.state.Clone()
	completedUpgrade := nextState.CompleteActiveUpgrade(n.state.Height)
	for idx, tx := range block.Transactions {
		if err := nextState.ApplyTransaction(tx, block.Header.Height, block.Header.Timestamp); err != nil {
			return fmt.Errorf("block %d tx %d failed execution: %w", block.Header.Height, idx, err)
		}
	}
	if err := nextState.EndBlockStaking(block.Header.Height, block.Header.Proposer, block.Transactions); err != nil {
		return fmt.Errorf("block %d end-block staking failed: %w", block.Header.Height, err)
	}
	computedRoot, err := nextState.StateRoot()
	if err != nil {
		return err
	}
	if block.Header.StateRoot != computedRoot {
		return fmt.Errorf("block %d state_root mismatch: got %s, expected %s", block.Header.Height, block.Header.StateRoot, computedRoot)
	}

	prevStateRoot := ""
	if len(n.blocks) > 0 {
		prevStateRoot = n.blocks[len(n.blocks)-1].Header.StateRoot
	}
	nextState.Height = block.Header.Height
	nextState.LastBlockHash = block.Hash
	if err := n.store.AppendBlock(block, nextState); err != nil {
		return err
	}

	n.state = nextState
	n.blocks = append(n.blocks, block)
	committedHashes := make(map[string]struct{}, len(block.Transactions))
	for idx, tx := range block.Transactions {
		n.txIndex[tx.Hash] = TxLocation{Height: block.Header.Height, Index: idx}
		committedHashes[tx.Hash] = struct{}{}
	}
	if len(committedHashes) > 0 && len(n.mempool) > 0 {
		remaining := n.mempool[:0]
		for _, pending := range n.mempool {
			if _, done := committedHashes[pending.Hash]; done {
				delete(n.memSet, pending.Hash)
				continue
			}
			remaining = append(remaining, pending)
		}
		n.mempool = remaining
	}
	n.round = 0
	n.mu.Unlock()
	n.publishEvent(EventBlockCommitted, map[string]any{
		"height":          block.Header.Height,
		"hash":            block.Hash,
		"tx_count":        len(block.Transactions),
		"proposer":        block.Header.Proposer,
		"timestamp":       block.Header.Timestamp,
		"prev_state_root": prevStateRoot,
		"state_root":      block.Header.StateRoot,
	})
	n.emitCommittedBlockWebhooks(block)
	if completedUpgrade != nil {
		n.publishEvent(EventUpgradeCompleted, map[string]any{
			"name":               completedUpgrade.Name,
			"target_version":     completedUpgrade.TargetVersion,
			"upgrade_height":     completedUpgrade.UpgradeHeight,
			"executed_at_height": completedUpgrade.ExecutedAtHeight,
			"resumed_at_height":  block.Header.Height,
			"proposal_id":        completedUpgrade.ProposalID,
		})
	}
	n.mu.Lock()
	return nil
}

// GossipTx broadcasts a transaction to all known peers (best-effort, deduplicated).
func (n *Node) GossipTx(tx Transaction, syncWait bool) {
	peers := n.Peers()
	if len(peers) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, p := range peers {
		if p.P2PURL == "" {
			continue
		}
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			var ignored map[string]any
			_ = n.p2pPostJSON(target+"/p2p/tx", tx, &ignored)
		}(p.P2PURL)
	}
	if syncWait {
		wg.Wait()
	}
}

// BroadcastBlock gossips a finalized block to all known peers.
func (n *Node) BroadcastBlock(block Block, syncWait bool) {
	peers := n.Peers()
	if len(peers) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, p := range peers {
		if p.P2PURL == "" {
			continue
		}
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			var ignored map[string]any
			_ = n.p2pPostJSON(target+"/p2p/block", block, &ignored)
		}(p.P2PURL)
	}
	if syncWait {
		wg.Wait()
	}
}

// SyncFromPeers queries known peers and pulls/verifies any missing blocks to catch up to the highest tip.
func (n *Node) SyncFromPeers() (int, error) {
	peers := n.Peers()
	if len(peers) == 0 {
		return 0, nil
	}

	local := n.LocalPeerInfo()
	var bestPeer PeerInfo
	localHeight := local.Height
	bestHeight := localHeight

	for _, p := range peers {
		var info PeerInfo
		if err := n.p2pGetJSON(p.P2PURL+"/p2p/info", &info); err != nil {
			n.mu.Lock()
			if existing, ok := n.peers[p.P2PURL]; ok {
				existing.Connected = false
				n.peers[p.P2PURL] = existing
			}
			n.mu.Unlock()
			continue
		}
		if info.ChainID != local.ChainID || info.GenesisHash != local.GenesisHash {
			continue
		}
		info.P2PURL = p.P2PURL
		info.Connected = true
		info.LastSeen = time.Now().UTC().Format(time.RFC3339Nano)
		n.mu.Lock()
		if _, isCfg := n.configuredPeers[p.P2PURL]; isCfg {
			info.Source = PeerSourceConfigured
		} else if existing, ok := n.peers[p.P2PURL]; ok && existing.Source != "" {
			info.Source = existing.Source
		} else {
			info.Source = PeerSourceDiscovered
		}
		n.peers[p.P2PURL] = info
		n.mu.Unlock()
		if info.Height > bestHeight {
			bestHeight = info.Height
			bestPeer = info
		}
	}

	if bestHeight <= localHeight || bestPeer.P2PURL == "" {
		return 0, nil
	}

	applied := 0
	for {
		curHeight := n.LocalPeerInfo().Height
		if curHeight >= bestHeight {
			break
		}
		from := curHeight + 1
		var resp BlocksSyncResponse
		url := fmt.Sprintf("%s/p2p/blocks?from=%d&limit=50", bestPeer.P2PURL, from)
		if err := n.p2pGetJSON(url, &resp); err != nil {
			return applied, fmt.Errorf("fetch blocks from %s: %w", bestPeer.P2PURL, err)
		}
		if len(resp.Blocks) == 0 {
			break
		}
		for _, blk := range resp.Blocks {
			if err := n.ApplyCommittedBlock(blk); err != nil {
				return applied, fmt.Errorf("apply synced block %d: %w", blk.Header.Height, err)
			}
			applied++
		}
	}
	return applied, nil
}

// registerP2PRoutes attaches all /p2p/* endpoints and /consensus onto mux.
func (n *Node) registerP2PRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/consensus", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.ConsensusSnapshot())
	})

	mux.HandleFunc("/p2p/info", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.LocalPeerInfo())
	})

	mux.HandleFunc("/p2p/peers", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.PeerBook())
	})

	mux.HandleFunc("/p2p/handshake", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxTxBodyBytes)
		var remote PeerInfo
		if err := json.NewDecoder(r.Body).Decode(&remote); err != nil {
			writeRPCError(w, http.StatusBadRequest, fmt.Sprintf("invalid handshake payload: %v", err))
			return
		}
		if err := n.validateAndRegisterPeer(remote, ""); err != nil {
			writeRPCError(w, http.StatusConflict, err.Error())
			return
		}
		writeRPCJSON(w, http.StatusOK, HandshakeResponse{
			Peer:  n.LocalPeerInfo(),
			Peers: n.PublicPeers(),
		})
	})

	mux.HandleFunc("/p2p/tx", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxTxBodyBytes)
		var tx Transaction
		if err := json.NewDecoder(r.Body).Decode(&tx); err != nil {
			writeRPCError(w, http.StatusBadRequest, fmt.Sprintf("invalid tx json: %v", err))
			return
		}
		// Deduplicate gossip so peers never loop infinitely.
		n.mu.RLock()
		_, inMem := n.memSet[tx.Hash]
		_, committed := n.txIndex[tx.Hash]
		n.mu.RUnlock()
		if inMem || committed {
			writeRPCJSON(w, http.StatusOK, map[string]any{"accepted": false, "duplicate": true, "tx_hash": tx.Hash})
			return
		}
		txHash, err := n.SubmitTx(tx)
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, err.Error())
			return
		}
		go n.GossipTx(tx, false)
		writeRPCJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "tx_hash": txHash})
	})

	mux.HandleFunc("/p2p/propose", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		var req ProposeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeRPCError(w, http.StatusBadRequest, fmt.Sprintf("invalid propose payload: %v", err))
			return
		}
		vote, err := n.EvaluateProposal(req)
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeRPCJSON(w, http.StatusOK, vote)
	})

	mux.HandleFunc("/p2p/block", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
		var blk Block
		if err := json.NewDecoder(r.Body).Decode(&blk); err != nil {
			writeRPCError(w, http.StatusBadRequest, fmt.Sprintf("invalid block payload: %v", err))
			return
		}
		prevHeight := n.LocalPeerInfo().Height
		err := n.ApplyCommittedBlock(blk)
		if errors.Is(err, ErrHeightGap) {
			go func() { _, _ = n.SyncFromPeers() }()
			writeRPCJSON(w, http.StatusAccepted, map[string]any{"synced": false, "syncing": true})
			return
		}
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, err.Error())
			return
		}
		if blk.Header.Height > prevHeight {
			go n.BroadcastBlock(blk, false)
		}
		writeRPCJSON(w, http.StatusOK, map[string]any{"committed": true, "height": blk.Header.Height, "hash": blk.Hash})
	})

	mux.HandleFunc("/p2p/blocks", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		from := uint64(0)
		limit := 50
		if raw := strings.TrimSpace(r.URL.Query().Get("from")); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				writeRPCError(w, http.StatusBadRequest, "invalid from height")
				return
			}
			from = v
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v <= 0 || v > 200 {
				writeRPCError(w, http.StatusBadRequest, "invalid limit (1..200)")
				return
			}
			limit = v
		}

		n.mu.RLock()
		tip := n.state.Height
		var out []Block
		if from >= n.baseHeight && from <= tip && len(n.blocks) > 0 {
			startIdx := from - n.baseHeight
			endIdx := startIdx + uint64(limit)
			if endIdx > uint64(len(n.blocks)) {
				endIdx = uint64(len(n.blocks))
			}
			out = make([]Block, endIdx-startIdx)
			copy(out, n.blocks[startIdx:endIdx])
		} else {
			out = []Block{}
		}
		n.mu.RUnlock()

		writeRPCJSON(w, http.StatusOK, BlocksSyncResponse{
			From:   from,
			Tip:    tip,
			Blocks: out,
		})
	})
}

func (n *Node) p2pGetJSON(endpoint string, dest any) error {
	resp, err := n.httpClient.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("GET %s failed (%d): %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if dest != nil {
		return json.Unmarshal(body, dest)
	}
	return nil
}

func (n *Node) p2pPostJSON(endpoint string, payload any, dest any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := n.httpClient.Post(endpoint, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("POST %s failed (%d): %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if dest != nil && len(body) > 0 {
		return json.Unmarshal(body, dest)
	}
	return nil
}

func normalizeURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		trimmed = "http://" + trimmed
	}
	return strings.TrimRight(trimmed, "/")
}
