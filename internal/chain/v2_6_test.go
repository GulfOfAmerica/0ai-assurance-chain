package chain

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustBuildGenesis(t *testing.T, kp KeyPair, moniker, chainID string, bal uint64) GenesisConfig {
	t.Helper()
	g, err := BuildGenesisFromProject("", kp, moniker, chainID, bal)
	if err != nil {
		t.Fatalf("BuildGenesisFromProject: %v", err)
	}
	return g
}

func TestV26ValidatorKeyRotationHappyPathAndSubsequentBlocks(t *testing.T) {
	home := t.TempDir()
	oldKey, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair old: %v", err)
	}
	newKey, err := GenerateKeyPair("val-1-rotated")
	if err != nil {
		t.Fatalf("GenerateKeyPair new: %v", err)
	}
	genesis := mustBuildGenesis(t, oldKey, "val-1", "0ai-v26-rot-1", DefaultInitialBalance)
	if _, _, _, err := InitStore(home, genesis, oldKey); err != nil {
		t.Fatalf("InitStore: %v", err)
	}

	node, err := OpenNode(home)
	if err != nil {
		t.Fatalf("OpenNode: %v", err)
	}

	// Verify StateRoot backward compatibility when no rotations exist.
	preState := node.StateSnapshot()
	preRaw, err := json.Marshal(preState)
	if err != nil {
		t.Fatalf("marshal preState: %v", err)
	}
	if strings.Contains(string(preRaw), "validator_key_rotations") {
		t.Fatalf("expected validator_key_rotations to be omitted when empty, got: %s", string(preRaw))
	}

	proofHex, err := SignValidatorKeyRotationProof(genesis.ChainID, oldKey.Address, oldKey.PubKeyHex(), newKey, 0)
	if err != nil {
		t.Fatalf("SignValidatorKeyRotationProof: %v", err)
	}
	tx, err := NewSignedTx(genesis.ChainID, TxRotateValidatorKey, 0, 1000, RotateValidatorKeyPayload{
		NewPubKey:   newKey.PubKeyHex(),
		NewKeyProof: proofHex,
		Reason:      "quarterly HSM key rotation",
	}, oldKey)
	if err != nil {
		t.Fatalf("NewSignedTx: %v", err)
	}
	if _, err := node.SubmitTx(tx); err != nil {
		t.Fatalf("SubmitTx rotate_validator_key: %v", err)
	}
	blk1, err := node.ProduceBlock(false)
	if err != nil || blk1 == nil {
		t.Fatalf("ProduceBlock(1): blk=%v err=%v", blk1, err)
	}

	// Verify GET /validators/key-rotations returns the rotation record.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/validators/key-rotations", nil)
	node.HTTPHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /validators/key-rotations status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rotResp struct {
		Rotations []ValidatorKeyRotationRecord `json:"rotations"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rotResp); err != nil {
		t.Fatalf("decode rotations response: %v", err)
	}
	if len(rotResp.Rotations) != 1 {
		t.Fatalf("expected 1 rotation record, got %d", len(rotResp.Rotations))
	}
	r := rotResp.Rotations[0]
	if r.Validator != oldKey.Address || r.OldPubKey != oldKey.PubKeyHex() || r.NewPubKey != newKey.PubKeyHex() || r.Height != 1 || r.TxHash != tx.Hash || r.Reason != "quarterly HSM key rotation" {
		t.Fatalf("unexpected rotation record: %+v", r)
	}

	// Invariants must remain healthy after rotation.
	if inv := CheckInvariants(node.StateSnapshot()); !inv.Healthy {
		t.Fatalf("expected healthy invariants after key rotation, got %+v", inv)
	}

	// Reopen node using ONLY the rotated newKey and produce/verify a subsequent BFT block!
	node2, err := OpenNodeWithKey(home, &newKey)
	if err != nil {
		t.Fatalf("OpenNodeWithKey(newKey): %v", err)
	}
	st2, err := node2.Status()
	if err != nil {
		t.Fatalf("Status after reopen: %v", err)
	}
	if st2.Proposer != oldKey.Address {
		t.Fatalf("expected node2 proposer to resolve to permanent validator address %s, got %s", oldKey.Address, st2.Proposer)
	}
	blk2, err := node2.ProduceBlock(true)
	if err != nil || blk2 == nil {
		t.Fatalf("ProduceBlock(2) with rotated key: blk=%v err=%v", blk2, err)
	}
	if blk2.Header.Proposer != oldKey.Address {
		t.Fatalf("expected blk2 proposer=%s, got %s", oldKey.Address, blk2.Header.Proposer)
	}
	if !strings.EqualFold(blk2.Header.ProposerPubKey, newKey.PubKeyHex()) {
		t.Fatalf("expected blk2 proposer_pub_key=%s, got %s", newKey.PubKeyHex(), blk2.Header.ProposerPubKey)
	}
	if err := VerifyCommitCertificate(blk2.Commit, *blk2, node2.StateSnapshot().Validators); err != nil {
		t.Fatalf("VerifyCommitCertificate on rotated-key block: %v", err)
	}
	report, err := VerifyChain(home)
	if err != nil || !report.Valid || report.TipHeight != 2 {
		t.Fatalf("VerifyChain after rotation failed: report=%+v err=%v", report, err)
	}
}

func TestV26ValidatorKeyRotationRejections(t *testing.T) {
	val1, _ := GenerateKeyPair("val-1")
	val2, _ := GenerateKeyPair("val-2")
	outsider, _ := GenerateKeyPair("outsider")
	newKey, _ := GenerateKeyPair("new-key")
	wrongKey, _ := GenerateKeyPair("wrong-key")

	genesis := mustBuildGenesis(t, val1, "val-1", "0ai-v26-rej-1", DefaultInitialBalance)
	genesis.Accounts = append(genesis.Accounts,
		GenesisAccount{Address: val2.Address, Balance: DefaultInitialBalance},
		GenesisAccount{Address: outsider.Address, Balance: DefaultInitialBalance},
	)
	genesis.Validators = append(genesis.Validators, Validator{
		ID:          "val-2",
		Moniker:     "val-2",
		Address:     val2.Address,
		PubKey:      val2.PubKeyHex(),
		VotingPower: 10,
		SelfBond:    DefaultMinSelfBond,
		Active:      true,
	})

	baseState, err := NewStateFromGenesis(genesis)
	if err != nil {
		t.Fatalf("NewStateFromGenesis: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	// 1. Bad new_key_proof (signed by wrongKey instead of newKey)
	badProof, _ := SignValidatorKeyRotationProof(genesis.ChainID, val1.Address, val1.PubKeyHex(), wrongKey, 0)
	txBadProof, _ := NewSignedTx(genesis.ChainID, TxRotateValidatorKey, 0, 1000, RotateValidatorKeyPayload{
		NewPubKey:   newKey.PubKeyHex(),
		NewKeyProof: badProof,
	}, val1)
	if err := baseState.Clone().ApplyTransaction(txBadProof, 1, now); err == nil {
		t.Fatalf("expected bad new_key_proof to be rejected")
	}

	// 2. Duplicate new_pub_key (already used by val2)
	dupProof, _ := SignValidatorKeyRotationProof(genesis.ChainID, val1.Address, val1.PubKeyHex(), val2, 0)
	txDup, _ := NewSignedTx(genesis.ChainID, TxRotateValidatorKey, 0, 1000, RotateValidatorKeyPayload{
		NewPubKey:   val2.PubKeyHex(),
		NewKeyProof: dupProof,
	}, val1)
	if err := baseState.Clone().ApplyTransaction(txDup, 1, now); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("expected duplicate new_pub_key error, got: %v", err)
	}

	// 3. Same key (new_pub_key == current pub_key)
	sameProof, _ := SignValidatorKeyRotationProof(genesis.ChainID, val1.Address, val1.PubKeyHex(), val1, 0)
	txSame, _ := NewSignedTx(genesis.ChainID, TxRotateValidatorKey, 0, 1000, RotateValidatorKeyPayload{
		NewPubKey:   val1.PubKeyHex(),
		NewKeyProof: sameProof,
	}, val1)
	if err := baseState.Clone().ApplyTransaction(txSame, 1, now); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("expected same key error, got: %v", err)
	}

	// 4. Non-validator sender
	outProof, _ := SignValidatorKeyRotationProof(genesis.ChainID, outsider.Address, outsider.PubKeyHex(), newKey, 0)
	txOutsider, _ := NewSignedTx(genesis.ChainID, TxRotateValidatorKey, 0, 1000, RotateValidatorKeyPayload{
		NewPubKey:   newKey.PubKeyHex(),
		NewKeyProof: outProof,
	}, outsider)
	if err := baseState.Clone().ApplyTransaction(txOutsider, 1, now); err == nil || !strings.Contains(err.Error(), "not a registered validator") {
		t.Fatalf("expected non-validator rejection, got: %v", err)
	}

	// 5. Jailed validator cannot rotate
	jailedState := baseState.Clone()
	jailedState.Validators["val-1"].Jailed = true
	goodProof, _ := SignValidatorKeyRotationProof(genesis.ChainID, val1.Address, val1.PubKeyHex(), newKey, 0)
	txGood, _ := NewSignedTx(genesis.ChainID, TxRotateValidatorKey, 0, 1000, RotateValidatorKeyPayload{
		NewPubKey:   newKey.PubKeyHex(),
		NewKeyProof: goodProof,
	}, val1)
	if err := jailedState.ApplyTransaction(txGood, 1, now); err == nil || !strings.Contains(err.Error(), "jailed") {
		t.Fatalf("expected jailed validator rejection, got: %v", err)
	}

	// 6. CheckInvariants catches duplicate active validator consensus pubkeys
	badInvState := baseState.Clone()
	badInvState.Validators["val-2"].PubKey = val1.PubKeyHex()
	if rep := CheckInvariants(badInvState); rep.Healthy {
		t.Fatalf("expected CheckInvariants to fail on duplicate validator consensus pubkey")
	}
}

func TestV26ExternalUnixSocketSignerEndToEnd(t *testing.T) {
	home := t.TempDir()
	valKey, err := GenerateKeyPair("hsm-val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	genesis := mustBuildGenesis(t, valKey, "hsm-val-1", "0ai-v26-hsm-1", DefaultInitialBalance)
	st, _, _, err := InitStore(home, genesis, valKey)
	if err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	// Delete plaintext node_key.json so the validator node has ZERO key material on disk!
	if err := os.Remove(st.NodeKeyPath()); err != nil {
		t.Fatalf("remove node_key.json: %v", err)
	}

	sockPath := filepath.Join(t.TempDir(), "signer.sock")
	srv, err := NewSignerServer(sockPath, NewLocalSigner(valKey))
	if err != nil {
		t.Fatalf("NewSignerServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.Serve(ctx, func(p string) { readyCh <- p })
	}()

	select {
	case <-readyCh:
	case err := <-srvErrCh:
		t.Fatalf("SignerServer failed to start: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for SignerServer")
	}

	// Verify socket permissions are 0600.
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat signer socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected signer socket permissions 0600, got %04o", perm)
	}

	sockSigner, err := NewSocketSigner(sockPath)
	if err != nil {
		t.Fatalf("NewSocketSigner: %v", err)
	}
	if sockSigner.Address() != valKey.Address || sockSigner.PubKeyHex() != valKey.PubKeyHex() || sockSigner.Backend() != SignerBackendExternalUnix {
		t.Fatalf("unexpected SocketSigner identity: addr=%s pub=%s backend=%s", sockSigner.Address(), sockSigner.PubKeyHex(), sockSigner.Backend())
	}

	node, err := OpenNodeWithSigner(home, sockSigner)
	if err != nil {
		t.Fatalf("OpenNodeWithSigner: %v", err)
	}
	status, err := node.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.SignerBackend != SignerBackendExternalUnix {
		t.Fatalf("expected signer_backend=%q, got %q", SignerBackendExternalUnix, status.SignerBackend)
	}

	// Produce & commit a BFT block signed entirely via the external Unix socket signer!
	blk, err := node.ProduceBlock(true)
	if err != nil || blk == nil {
		t.Fatalf("ProduceBlock with SocketSigner: blk=%v err=%v", blk, err)
	}
	if err := VerifyCommitCertificate(blk.Commit, *blk, node.StateSnapshot().Validators); err != nil {
		t.Fatalf("VerifyCommitCertificate failed: %v", err)
	}
	// Verify snapshot & checkpoint signing also work via SocketSigner.
	bundle, err := node.LatestSnapshotBundle()
	if err != nil {
		t.Fatalf("LatestSnapshotBundle with SocketSigner: %v", err)
	}
	if err := VerifyLatestSnapshotBundle(bundle, genesis.ChainID, bundle.GenesisHash); err != nil {
		t.Fatalf("VerifyLatestSnapshotBundle failed: %v", err)
	}
	cp, vals, found, err := BuildCheckpoint(node, blk.Header.Height)
	if err != nil || !found {
		t.Fatalf("BuildCheckpoint with SocketSigner: found=%v err=%v", found, err)
	}
	if err := VerifyCheckpoint(cp, vals); err != nil {
		t.Fatalf("VerifyCheckpoint failed: %v", err)
	}

	cancel()
	if err := <-srvErrCh; err != nil {
		t.Fatalf("SignerServer shutdown error: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected signer socket to be cleaned up on shutdown, stat err=%v", err)
	}
}

func TestV26SentryNodeRolePrivatePeersAndDisablePEX(t *testing.T) {
	valKey, _ := GenerateKeyPair("priv-val-1")
	sentryKey, _ := GenerateKeyPair("sentry-1")
	publicKey, _ := GenerateKeyPair("public-full-1")
	genesis := mustBuildGenesis(t, valKey, "priv-val-1", "0ai-v26-sentry-1", DefaultInitialBalance)

	valHome := t.TempDir()
	sentryHome := t.TempDir()
	publicHome := t.TempDir()

	if _, _, genBlk, err := InitStore(valHome, genesis, valKey); err != nil {
		t.Fatalf("InitStore val: %v", err)
	} else {
		// Initialize sentry and public nodes from identical genesis block.
		for _, pair := range []struct {
			h string
			k KeyPair
		}{{sentryHome, sentryKey}, {publicHome, publicKey}} {
			st := NewStore(pair.h)
			if err := os.MkdirAll(pair.h, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := SaveKeyFile(st.NodeKeyPath(), pair.k); err != nil {
				t.Fatalf("save key: %v", err)
			}
			if err := writeJSONAtomic(st.GenesisPath(), genesis, 0o644); err != nil {
				t.Fatalf("write genesis: %v", err)
			}
			initState, err := NewStateFromGenesis(genesis)
			if err != nil {
				t.Fatalf("NewStateFromGenesis: %v", err)
			}
			initState.LastBlockHash = genBlk.Hash
			if err := st.AppendBlock(genBlk, initState); err != nil {
				t.Fatalf("AppendBlock genesis: %v", err)
			}
		}
	}

	valNode, err := OpenNode(valHome)
	if err != nil {
		t.Fatalf("OpenNode val: %v", err)
	}
	sentryNode, err := OpenNode(sentryHome)
	if err != nil {
		t.Fatalf("OpenNode sentry: %v", err)
	}
	publicNode, err := OpenNode(publicHome)
	if err != nil {
		t.Fatalf("OpenNode public: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	valURLCh := make(chan string, 1)
	go func() {
		_ = valNode.ServeWithOptions(ctx, ServeOptions{
			RPCAddr:    "127.0.0.1:0",
			Role:       NodeRoleValidator,
			DisablePEX: true,
			OnListen: func(rpcAddr net.Addr, _ net.Addr) {
				valURLCh <- "http://" + rpcAddr.String()
			},
		})
	}()
	valURL := <-valURLCh

	// Verify validator has pex_enabled=false and ExchangePeers returns 0.
	if valNode.PEXEnabled() {
		t.Fatalf("expected validator PEXEnabled() == false when DisablePEX=true")
	}
	if n := valNode.ExchangePeers(); n != 0 {
		t.Fatalf("expected ExchangePeers() == 0 when DisablePEX=true, got %d", n)
	}

	sentryURLCh := make(chan string, 1)
	go func() {
		_ = sentryNode.ServeWithOptions(ctx, ServeOptions{
			RPCAddr:      "127.0.0.1:0",
			Role:         NodeRoleSentry,
			PrivatePeers: []string{valURL},
			OnListen: func(rpcAddr net.Addr, _ net.Addr) {
				sentryURLCh <- "http://" + rpcAddr.String()
			},
		})
	}()
	sentryURL := <-sentryURLCh

	// Connect sentry -> private validator and public -> sentry.
	if err := sentryNode.ConnectPeer(valURL); err != nil {
		t.Fatalf("sentry ConnectPeer(val): %v", err)
	}
	publicURLCh := make(chan string, 1)
	go func() {
		_ = publicNode.ServeWithOptions(ctx, ServeOptions{
			RPCAddr: "127.0.0.1:0",
			Role:    NodeRoleFull,
			Peers:   []string{sentryURL},
			OnListen: func(rpcAddr net.Addr, _ net.Addr) {
				publicURLCh <- "http://" + rpcAddr.String()
			},
		})
	}()
	<-publicURLCh
	if err := publicNode.ConnectPeer(sentryURL); err != nil {
		t.Fatalf("public ConnectPeer(sentry): %v", err)
	}

	// 1. Sentry node MUST NOT propose blocks or cast BFT precommit votes even if given a validator key.
	if blk, err := sentryNode.ProduceBlock(true); err != nil || blk != nil {
		t.Fatalf("expected sentry ProduceBlock to return (nil, nil), got blk=%v err=%v", blk, err)
	}
	if _, err := sentryNode.EvaluateProposal(ProposeRequest{Round: 0}); err == nil || !strings.Contains(err.Error(), "does not participate in BFT voting") {
		t.Fatalf("expected sentry EvaluateProposal rejection, got: %v", err)
	}

	// 2. Private validator URL MUST NOT leak in sentry's GET /p2p/peers or PEX!
	book := sentryNode.PeerBook()
	if book.NodeRole != NodeRoleSentry || !book.PEXEnabled {
		t.Fatalf("unexpected sentry PeerBook metadata: role=%q pex=%v", book.NodeRole, book.PEXEnabled)
	}
	for _, u := range book.ConfiguredPeers {
		if u == valURL {
			t.Fatalf("private validator URL %s leaked in configured_peers", valURL)
		}
	}
	for _, u := range book.DiscoveredPeers {
		if u == valURL {
			t.Fatalf("private validator URL %s leaked in discovered_peers", valURL)
		}
	}
	for _, p := range book.Peers {
		if p.P2PURL == valURL {
			t.Fatalf("private validator URL %s leaked in peers", valURL)
		}
	}

	// Public node running PEX against sentry must NOT discover the private validator URL.
	publicNode.ExchangePeers()
	for _, p := range publicNode.Peers() {
		if p.P2PURL == valURL {
			t.Fatalf("public node discovered private validator %s through sentry PEX!", valURL)
		}
	}

	// 3. Meanwhile, sentry still syncs committed blocks from its private validator!
	blk1, err := valNode.ProduceBlock(true)
	if err != nil || blk1 == nil {
		t.Fatalf("valNode ProduceBlock: blk=%v err=%v", blk1, err)
	}
	if _, err := sentryNode.SyncFromPeers(); err != nil {
		t.Fatalf("sentry SyncFromPeers: %v", err)
	}
	if sentryNode.LocalPeerInfo().Height != 1 {
		t.Fatalf("expected sentry height=1 after syncing from private validator, got %d", sentryNode.LocalPeerInfo().Height)
	}
}
