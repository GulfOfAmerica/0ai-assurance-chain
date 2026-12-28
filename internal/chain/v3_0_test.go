package chain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func produceAsLocal(t *testing.T, node *Node) *Block {
	t.Helper()
	for r := uint32(0); r < 16; r++ {
		blk, err := node.ProduceBlockAtRound(false, r)
		if err != nil {
			t.Fatalf("ProduceBlockAtRound(round=%d): %v", r, err)
		}
		if blk != nil {
			return blk
		}
	}
	t.Fatal("failed to produce block as local proposer within 16 rounds")
	return nil
}

func makeMultiValidatorCommit(t *testing.T, blk *Block, keys []KeyPair) {
	t.Helper()
	votes := make([]PrecommitVote, 0, len(keys))
	for _, kp := range keys {
		v, err := SignPrecommit(blk.Header.ChainID, blk.Header.Height, 0, blk.Hash, kp)
		if err != nil {
			t.Fatalf("sign precommit: %v", err)
		}
		votes = append(votes, v)
	}
	blk.Commit = &CommitCertificate{
		Height:    blk.Header.Height,
		Round:     0,
		BlockHash: blk.Hash,
		Votes:     votes,
	}
}

func setupMultiValChain(t *testing.T, chainID string) (*Node, []KeyPair) {
	t.Helper()
	dir := t.TempDir()
	keys := make([]KeyPair, 4)
	vals := make([]Validator, 4)
	accs := make([]GenesisAccount, 5)
	accs[0] = GenesisAccount{Address: TreasuryAddress, Balance: 100_000_000_000}
	for i := 0; i < 4; i++ {
		id := "val-" + string(rune('1'+i))
		kp, err := GenerateKeyPair(id)
		if err != nil {
			t.Fatalf("generate key %d: %v", i, err)
		}
		keys[i] = kp
		vals[i] = Validator{
			ID:      id,
			Moniker: "validator-" + string(rune('1'+i)),
			Address: kp.Address,
			PubKey:  kp.PubKeyHex(),
			VotingPower: func() uint64 {
				if i == 0 {
					return 70
				}
				return 10
			}(),
			SelfBond: DefaultMinSelfBond,
			Active:   true,
		}
		accs[i+1] = GenesisAccount{Address: kp.Address, Balance: DefaultInitialBalance, Reputation: 10}
	}
	gen := GenesisConfig{
		ChainID:        chainID,
		GenesisTime:    "2026-12-27T00:00:00Z",
		BaseDenom:      DefaultBaseDenom,
		DisplayDenom:   DefaultDisplayDenom,
		ProposalBond:   DefaultProposalBond,
		MinSelfBond:    DefaultMinSelfBond,
		MinAuditorBond: DefaultMinAuditorBond,
		Accounts:       accs,
		Validators:     vals,
	}
	if _, _, _, err := InitStore(dir, gen, keys[0]); err != nil {
		t.Fatalf("InitStore(%s): %v", chainID, err)
	}
	node, err := OpenNode(dir)
	if err != nil {
		t.Fatalf("OpenNode(%s): %v", chainID, err)
	}
	return node, keys
}

func TestV3LightClientProofExportAndOfflineVerification(t *testing.T) {
	nodeA, keysA := setupMultiValChain(t, "0ai-alpha-1")

	svcTx, err := NewSignedTx("0ai-alpha-1", TxTypeRegisterService, 0, 100, RegisterServicePayload{
		ServiceID:      "svc-llm-guard",
		Name:           "LLM Guardrail Service",
		RepoURL:        "https://github.com/0ai/llm-guard",
		MetadataDigest: "sha256:" + strings.Repeat("a", 64),
	}, keysA[0])
	if err != nil {
		t.Fatalf("sign register service: %v", err)
	}
	if _, err := nodeA.SubmitTx(svcTx); err != nil {
		t.Fatalf("submit register service: %v", err)
	}
	attTx, err := NewSignedTx("0ai-alpha-1", TxTypeAttestationSubmit, 1, 100, AttestationSubmitPayload{
		AttestationID:  "att-alpha-001",
		ServiceID:      "svc-llm-guard",
		ReleaseVersion: "v1.0.0",
		ArtifactDigest: "sha256:" + strings.Repeat("b", 64),
		Verdict:        VerdictPass,
		Notes:          "all safety checks passed",
		Bond:           DefaultMinAuditorBond,
	}, keysA[0])
	if err != nil {
		t.Fatalf("sign attestation: %v", err)
	}
	if _, err := nodeA.SubmitTx(attTx); err != nil {
		t.Fatalf("submit attestation: %v", err)
	}
	blk1 := produceAsLocal(t, nodeA)
	makeMultiValidatorCommit(t, blk1, keysA)
	nodeA.mu.Lock()
	nodeA.blocks[1] = *blk1
	nodeA.mu.Unlock()

	// 1. Export attestation proof (includes TxProof + BFT commit).
	proof, found, err := nodeA.BuildLightClientAssuranceProof(LightClientProofOptions{AttestationID: "att-alpha-001"})
	if err != nil || !found {
		t.Fatalf("BuildLightClientAssuranceProof(attestation): found=%v err=%v", found, err)
	}
	if proof.SubjectType != FederationSubjectAttestation || proof.TxProof == nil {
		t.Fatalf("expected attestation proof with TxProof, got type=%s txProof=%v", proof.SubjectType, proof.TxProof)
	}
	voted, quorum, err := VerifyAssuranceProof(proof, nil)
	if err != nil {
		t.Fatalf("VerifyAssuranceProof valid failed: %v", err)
	}
	if voted != 100 || quorum != 67 {
		t.Fatalf("unexpected power: voted=%d quorum=%d", voted, quorum)
	}

	// 2. Reject tampered header.
	tamperedHeader := proof
	tamperedHeader.Header.StateRoot = strings.Repeat("f", 64)
	if _, _, err := VerifyAssuranceProof(tamperedHeader, nil); err == nil {
		t.Fatal("expected tampered header to fail verification")
	}

	// 3. Reject tampered subject payload.
	tamperedPayload := proof
	tamperedPayload.SubjectData = json.RawMessage(`{"id":"att-alpha-001","verdict":"fail"}`)
	if _, _, err := VerifyAssuranceProof(tamperedPayload, nil); err == nil {
		t.Fatal("expected tampered subject_data to fail verification")
	}

	// 4. Reject tampered Merkle proof step.
	tamperedMerkle := proof
	mpCopy := *proof.TxProof
	mpCopy.Steps = append([]MerkleProofStep(nil), proof.TxProof.Steps...)
	if len(mpCopy.Steps) > 0 {
		mpCopy.Steps[0].Hash = strings.Repeat("0", 64)
	} else {
		mpCopy.TxMerkleRoot = strings.Repeat("0", 64)
	}
	tamperedMerkle.TxProof = &mpCopy
	if _, _, err := VerifyAssuranceProof(tamperedMerkle, nil); err == nil {
		t.Fatal("expected tampered Merkle proof to fail verification")
	}

	// 5. Reject duplicate validator signature.
	dupSig := proof
	ccDup := *proof.Commit
	ccDup.Votes = []PrecommitVote{proof.Commit.Votes[0], proof.Commit.Votes[0], proof.Commit.Votes[1]}
	dupSig.Commit = &ccDup
	if _, _, err := VerifyAssuranceProof(dupSig, nil); err == nil {
		t.Fatal("expected duplicate validator signature to fail verification")
	}

	// 6. Reject unknown validator signature.
	rogueKey, err := GenerateKeyPair("rogue")
	if err != nil {
		t.Fatalf("rogue key: %v", err)
	}
	rogueVote, err := SignPrecommit(proof.ChainID, proof.Height, 0, proof.BlockHash, rogueKey)
	if err != nil {
		t.Fatalf("rogue vote: %v", err)
	}
	unknownSig := proof
	ccUnknown := *proof.Commit
	ccUnknown.Votes = []PrecommitVote{proof.Commit.Votes[0], proof.Commit.Votes[1], rogueVote}
	unknownSig.Commit = &ccUnknown
	if _, _, err := VerifyAssuranceProof(unknownSig, nil); err == nil {
		t.Fatal("expected unknown validator signature to fail verification")
	}

	// 7. Reject < 2/3 quorum (validators 2+3+4 = 30 < 67).
	lowQuorum := proof
	ccLow := *proof.Commit
	ccLow.Votes = proof.Commit.Votes[1:]
	lowQuorum.Commit = &ccLow
	if _, _, err := VerifyAssuranceProof(lowQuorum, nil); err == nil {
		t.Fatal("expected < 2/3 quorum to fail verification")
	}

	// 8. Reject nil commit.
	noCommit := proof
	noCommit.Commit = nil
	if _, _, err := VerifyAssuranceProof(noCommit, nil); err == nil {
		t.Fatal("expected nil commit to fail verification")
	}
}

func TestV3TwoChainFederationEndToEnd(t *testing.T) {
	nodeA, keysA := setupMultiValChain(t, "0ai-alpha-1")
	nodeB, keysB := setupMultiValChain(t, "0ai-beta-1")

	attTx, err := NewSignedTx("0ai-alpha-1", TxTypeAttestationSubmit, 0, 0, AttestationSubmitPayload{
		AttestationID:  "att-cross-1",
		ServiceID:      "svc-fed",
		ReleaseVersion: "v2.0.0",
		ArtifactDigest: "sha256:" + strings.Repeat("c", 64),
		Verdict:        VerdictPass,
		Bond:           DefaultMinAuditorBond,
	}, keysA[0])
	if err != nil {
		t.Fatalf("sign attTx: %v", err)
	}
	if _, err := nodeA.SubmitTx(attTx); err != nil {
		t.Fatalf("submit attTx: %v", err)
	}
	blkA1 := produceAsLocal(t, nodeA)
	makeMultiValidatorCommit(t, blkA1, keysA)
	nodeA.mu.Lock()
	nodeA.blocks[1] = *blkA1
	nodeA.mu.Unlock()

	txA2, err := NewSignedTx("0ai-alpha-1", TxTypeTransfer, 1, 0, TransferPayload{To: keysA[1].Address, Amount: 100}, keysA[0])
	if err != nil {
		t.Fatalf("sign txA2: %v", err)
	}
	if _, err := nodeA.SubmitTx(txA2); err != nil {
		t.Fatalf("submit txA2: %v", err)
	}
	blkA2 := produceAsLocal(t, nodeA)
	makeMultiValidatorCommit(t, blkA2, keysA)
	nodeA.mu.Lock()
	nodeA.blocks[2] = *blkA2
	nodeA.mu.Unlock()

	srvA := httptest.NewServer(nodeA.HTTPHandler())
	defer srvA.Close()
	srvB := httptest.NewServer(nodeB.HTTPHandler())
	defer srvB.Close()

	respA1, err := http.Get(srvA.URL + "/light-client/proof?attestation_id=att-cross-1")
	if err != nil {
		t.Fatalf("GET Chain A proof 1: %v", err)
	}
	defer respA1.Body.Close()
	if respA1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from Chain A /light-client/proof, got %d", respA1.StatusCode)
	}
	var proofA1 LightClientAssuranceProof
	if err := json.NewDecoder(respA1.Body).Decode(&proofA1); err != nil {
		t.Fatalf("decode proofA1: %v", err)
	}

	respA2, err := http.Get(srvA.URL + "/light-client/proof?height=2")
	if err != nil {
		t.Fatalf("GET Chain A proof 2: %v", err)
	}
	defer respA2.Body.Close()
	var proofA2 LightClientAssuranceProof
	if err := json.NewDecoder(respA2.Body).Decode(&proofA2); err != nil {
		t.Fatalf("decode proofA2: %v", err)
	}

	// Chain B rejects proof before Chain A is registered.
	unregTx, err := NewSignedTx("0ai-beta-1", TxTypeFederationSubmitProof, 0, 0, FederationSubmitProofPayload{Proof: proofA1}, keysB[0])
	if err != nil {
		t.Fatalf("sign unregTx: %v", err)
	}
	if _, err := nodeB.SubmitTx(unregTx); err == nil {
		t.Fatal("expected proof submission for unregistered peer chain to fail")
	}

	// Non-validator on Chain B cannot register a federated peer chain.
	outsider, _ := GenerateKeyPair("outsider")
	fundTx, _ := NewSignedTx("0ai-beta-1", TxTypeTransfer, 0, 0, TransferPayload{To: outsider.Address, Amount: 1_000_000}, keysB[0])
	if _, err := nodeB.SubmitTx(fundTx); err != nil {
		t.Fatalf("fund outsider: %v", err)
	}
	_ = produceAsLocal(t, nodeB)
	unauthReg, _ := NewSignedTx("0ai-beta-1", TxTypeFederationRegisterChain, 0, 0, FederationRegisterChainPayload{
		ChainID:    "0ai-alpha-1",
		Validators: proofA1.ValidatorSet,
	}, outsider)
	if _, err := nodeB.SubmitTx(unauthReg); err == nil {
		t.Fatal("expected non-validator federation_register_chain to fail")
	}

	// Validator on Chain B registers Chain A.
	regTx, err := NewSignedTx("0ai-beta-1", TxTypeFederationRegisterChain, 1, 0, FederationRegisterChainPayload{
		ChainID:     "0ai-alpha-1",
		Description: "Alpha Assurance Chain",
		RPCURL:      srvA.URL,
		Validators:  proofA1.ValidatorSet,
	}, keysB[0])
	if err != nil {
		t.Fatalf("sign regTx: %v", err)
	}
	if _, err := nodeB.SubmitTx(regTx); err != nil {
		t.Fatalf("submit regTx: %v", err)
	}
	_ = produceAsLocal(t, nodeB)

	// Outsider (relayer) submits valid height-2 proof from Chain A to Chain B.
	subTx2, err := NewSignedTx("0ai-beta-1", TxTypeFederationSubmitProof, 0, 0, FederationSubmitProofPayload{Proof: proofA2}, outsider)
	if err != nil {
		t.Fatalf("sign subTx2: %v", err)
	}
	if _, err := nodeB.SubmitTx(subTx2); err != nil {
		t.Fatalf("submit valid proofA2: %v", err)
	}
	_ = produceAsLocal(t, nodeB)

	// Replay of proofA2 must be rejected.
	replayTx, _ := NewSignedTx("0ai-beta-1", TxTypeFederationSubmitProof, 1, 0, FederationSubmitProofPayload{Proof: proofA2}, outsider)
	if _, err := nodeB.SubmitTx(replayTx); err == nil {
		t.Fatal("expected duplicate proof replay to be rejected")
	}

	// Stale proofA1 (height 1 < latest verified height 2) must be rejected.
	staleTx, _ := NewSignedTx("0ai-beta-1", TxTypeFederationSubmitProof, 1, 0, FederationSubmitProofPayload{Proof: proofA1}, outsider)
	if _, err := nodeB.SubmitTx(staleTx); err == nil {
		t.Fatal("expected stale proof height 1 < 2 to be rejected")
	}

	// Verify GET /federation/chains and GET /federation/proofs on Chain B.
	cResp, err := http.Get(srvB.URL + "/federation/chains")
	if err != nil {
		t.Fatalf("GET /federation/chains: %v", err)
	}
	defer cResp.Body.Close()
	var chainsBody struct {
		Count  int              `json:"count"`
		Chains []FederatedChain `json:"chains"`
	}
	if err := json.NewDecoder(cResp.Body).Decode(&chainsBody); err != nil {
		t.Fatalf("decode /federation/chains: %v", err)
	}
	if chainsBody.Count != 1 || chainsBody.Chains[0].ChainID != "0ai-alpha-1" || chainsBody.Chains[0].LatestVerifiedHeight != 2 {
		t.Fatalf("unexpected /federation/chains response: %+v", chainsBody)
	}

	pResp, err := http.Get(srvB.URL + "/federation/proofs?chain_id=0ai-alpha-1")
	if err != nil {
		t.Fatalf("GET /federation/proofs: %v", err)
	}
	defer pResp.Body.Close()
	var proofsBody struct {
		Count  int                    `json:"count"`
		Proofs []FederatedProofRecord `json:"proofs"`
	}
	if err := json.NewDecoder(pResp.Body).Decode(&proofsBody); err != nil {
		t.Fatalf("decode /federation/proofs: %v", err)
	}
	if proofsBody.Count != 1 || proofsBody.Proofs[0].SourceHeight != 2 || proofsBody.Proofs[0].VotedPower != 100 {
		t.Fatalf("unexpected /federation/proofs response: %+v", proofsBody)
	}

	// Verify Explorer serves the Multi-Chain Federation & Light-Client Proofs card.
	expResp, err := http.Get(srvB.URL + "/explorer")
	if err != nil {
		t.Fatalf("GET /explorer: %v", err)
	}
	defer expResp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := expResp.Body.Read(buf)
		if n > 0 {
			sb.Write(buf[:n])
		}
		if rerr != nil {
			break
		}
	}
	html := sb.String()
	if !strings.Contains(html, "Multi-Chain Federation") || !strings.Contains(html, "btn-export-lc-proof") {
		t.Fatal("Explorer HTML missing Multi-Chain Federation & Light-Client Proofs card")
	}
}

func TestV3StateRootBackwardCompatibility(t *testing.T) {
	kp, err := GenerateKeyPair("compat-1")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	gen := GenesisConfig{
		ChainID:        "0ai-compat-1",
		GenesisTime:    "2026-12-27T00:00:00Z",
		BaseDenom:      DefaultBaseDenom,
		DisplayDenom:   DefaultDisplayDenom,
		ProposalBond:   DefaultProposalBond,
		MinSelfBond:    DefaultMinSelfBond,
		MinAuditorBond: DefaultMinAuditorBond,
		Accounts:       []GenesisAccount{{Address: kp.Address, Balance: DefaultInitialBalance}},
		Validators: []Validator{{
			ID: "val-1", Moniker: "v1", Address: kp.Address, PubKey: kp.PubKeyHex(),
			VotingPower: 20, SelfBond: DefaultMinSelfBond, Active: true,
		}},
	}
	stNil, err := NewStateFromGenesis(gen)
	if err != nil {
		t.Fatalf("NewStateFromGenesis: %v", err)
	}
	rootNil, err := stNil.StateRoot()
	if err != nil {
		t.Fatalf("StateRoot nil: %v", err)
	}

	stEmpty := stNil.Clone()
	stEmpty.ensureFederationMaps()
	rootEmpty, err := stEmpty.StateRoot()
	if err != nil {
		t.Fatalf("StateRoot empty: %v", err)
	}
	if rootNil != rootEmpty {
		t.Fatalf("empty federation maps changed StateRoot: nil=%s empty=%s", rootNil, rootEmpty)
	}

	raw, err := CanonicalJSON(stEmpty)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if strings.Contains(string(raw), "federated_chains") || strings.Contains(string(raw), "federated_proofs") {
		t.Fatalf("empty federation fields leaked into serialized ChainState: %s", string(raw))
	}
}
