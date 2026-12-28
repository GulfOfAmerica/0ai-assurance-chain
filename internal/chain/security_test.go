package chain

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testDigestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const testDigestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const testDigestC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func newSecurityTestNode(t *testing.T, chainID string) (*Node, string, KeyPair) {
	t.Helper()
	home := t.TempDir()
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", chainID, 20_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, gen, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	return node, home, val
}

func mustTx(t *testing.T, chainID, txType string, nonce, fee uint64, payload any, kp KeyPair) Transaction {
	t.Helper()
	tx, err := NewSignedTx(chainID, txType, nonce, fee, payload, kp)
	if err != nil {
		t.Fatalf("NewSignedTx %s: %v", txType, err)
	}
	return tx
}

func TestSecurityStateBackwardCompatibleLoad(t *testing.T) {
	node, _, _ := newSecurityTestNode(t, "0ai-sec-compat")
	st := node.StateSnapshot()
	rootBefore, err := st.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("security_scopes")) || bytes.Contains(raw, []byte("security_findings")) {
		t.Fatalf("empty security registries must be omitted from state json: %s", raw)
	}
	var legacy ChainState
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.SecurityScopes == nil || legacy.SecurityFindings == nil {
		t.Fatal("JSON load must nil-safely initialize security registries")
	}
	rootAfter, err := legacy.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if rootBefore != rootAfter {
		t.Fatalf("state root changed after loading v1.1.1-style state: %s vs %s", rootBefore, rootAfter)
	}
	clone := legacy.Clone()
	if clone.SecurityScopes == nil || clone.SecurityFindings == nil {
		t.Fatal("Clone must nil-safely initialize security registries")
	}
}

func TestAdversarialSignatureNonceAndChainReplay(t *testing.T) {
	node, _, val := newSecurityTestNode(t, "0ai-sec-replay")
	other, err := GenerateKeyPair("other")
	if err != nil {
		t.Fatal(err)
	}
	payload := TransferPayload{To: other.Address, Amount: 1000}

	good := mustTx(t, "0ai-sec-replay", TxTypeTransfer, 0, 1, payload, val)
	if err := good.VerifySignature(); err != nil {
		t.Fatalf("valid tx rejected: %v", err)
	}

	cross := good
	cross.ChainID = "other-chain"
	if _, err := node.SubmitTx(cross); err == nil {
		t.Fatal("cross-chain replay was accepted")
	}

	badNonce := mustTx(t, "0ai-sec-replay", TxTypeTransfer, 7, 1, payload, val)
	if _, err := node.SubmitTx(badNonce); err == nil {
		t.Fatal("nonce replay/skip was accepted")
	}

	forged := good
	forged.Signature = strings.Repeat("ab", 64)
	if err := forged.VerifySignature(); err == nil {
		t.Fatal("forged signature was accepted")
	}
	if _, err := node.SubmitTx(forged); err == nil {
		t.Fatal("forged signature submitted")
	}

	truncated := good
	truncated.Signature = good.Signature[:10]
	if err := truncated.VerifySignature(); err == nil {
		t.Fatal("truncated signature was accepted")
	}

	zero := good
	zero.Signature = strings.Repeat("00", 64)
	if err := zero.VerifySignature(); err == nil {
		t.Fatal("zero signature was accepted")
	}

	mismatch := good
	mismatch.PubKey = other.PubKeyHex()
	if err := mismatch.VerifySignature(); err == nil {
		t.Fatal("public-key/address mismatch was accepted")
	}

	if _, err := node.SubmitTx(good); err != nil {
		t.Fatalf("valid transfer rejected: %v", err)
	}
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	replay := good
	if _, err := node.SubmitTx(replay); err == nil {
		t.Fatal("committed transaction replay was accepted")
	}
	next := mustTx(t, "0ai-sec-replay", TxTypeTransfer, 0, 1, payload, val)
	if _, err := node.SubmitTx(next); err == nil {
		t.Fatal("nonce replay after commit was accepted")
	}
}

func TestIntegerOverflowAndUnderflowGuards(t *testing.T) {
	node, _, val := newSecurityTestNode(t, "0ai-sec-overflow")
	recipient, _ := GenerateKeyPair("recipient")

	overflowAmt := mustTx(t, "0ai-sec-overflow", TxTypeTransfer, 0, ^uint64(0), TransferPayload{To: recipient.Address, Amount: 1}, val)
	if _, err := node.SubmitTx(overflowAmt); err == nil {
		t.Fatal("fee+amount overflow transfer accepted")
	}
	tooMuch := mustTx(t, "0ai-sec-overflow", TxTypeTransfer, 0, 0, TransferPayload{To: recipient.Address, Amount: ^uint64(0)}, val)
	if _, err := node.SubmitTx(tooMuch); err == nil {
		t.Fatal("underflow/insufficient transfer accepted")
	}

	st := node.StateSnapshot()
	sender := st.Accounts[val.Address]
	if sender == nil {
		t.Fatal("missing sender")
	}
	st.Accounts[recipient.Address] = &Account{Address: recipient.Address, Balance: ^uint64(0)}
	tx := mustTx(t, "0ai-sec-overflow", TxTypeTransfer, sender.Nonce, 0, TransferPayload{To: recipient.Address, Amount: 1}, val)
	if err := st.ApplyTransaction(tx, 1, "t"); err == nil {
		t.Fatal("recipient balance overflow accepted")
	}

	dep := mustTx(t, "0ai-sec-overflow", TxTypeGovPropose, 0, ^uint64(0), GovProposePayload{Title: "overflow deposit", Deposit: 1}, val)
	if _, err := node.SubmitTx(dep); err == nil {
		t.Fatal("proposal deposit overflow accepted")
	}
}

func TestUnauthorizedScopeFindingAndUnattestedRelease(t *testing.T) {
	node, _, owner := newSecurityTestNode(t, "0ai-sec-authz")
	intruder, _ := GenerateKeyPair("intruder")
	chainID := "0ai-sec-authz"

	submitAndCommit(t, node, mustTx(t, chainID, TxTypeRegisterService, 0, 0, RegisterServicePayload{
		ServiceID: "svc-sec",
		Name:      "Security Service",
	}, owner))

	// Fund intruder so fee/balance is not the rejection reason.
	submitAndCommit(t, node, mustTx(t, chainID, TxTypeTransfer, 1, 0, TransferPayload{To: intruder.Address, Amount: 1_000_000}, owner))

	unauth := mustTx(t, chainID, TxTypeRegisterScope, 0, 0, RegisterScopePayload{
		ScopeID:           "scope-1",
		ServiceID:         "svc-sec",
		Title:             "Unauthorized scope",
		AuthorizedTargets: []string{"https://example.invalid/app"},
		RulesDigest:       testDigestA,
		MaxBountyU0AIG:    1000,
	}, intruder)
	if _, err := node.SubmitTx(unauth); err == nil {
		t.Fatal("unauthorized scope registration accepted")
	}

	submitAndCommit(t, node, mustTx(t, chainID, TxTypeRegisterScope, 2, 0, RegisterScopePayload{
		ScopeID:           "scope-1",
		ServiceID:         "svc-sec",
		Title:             "Authorized bug bounty scope",
		AuthorizedTargets: []string{"https://example.invalid/app"},
		OutOfScope:        []string{"third-party vendors"},
		RulesDigest:       testDigestA,
		MaxBountyU0AIG:    5_000_000,
	}, owner))

	submitAndCommit(t, node, mustTx(t, chainID, TxTypeSubmitFinding, 0, 0, SubmitFindingPayload{
		FindingID:    "finding-1",
		ScopeID:      "scope-1",
		Severity:     "high",
		Title:        "Hash-only disclosure receipt",
		CWE:          "CWE-79",
		CVE:          "CVE-2026-0001",
		ReportDigest: testDigestB,
		Summary:      "digest-only coordinated disclosure",
	}, intruder))

	badUpdate := mustTx(t, chainID, TxTypeUpdateFindingStatus, 1, 0, UpdateFindingStatusPayload{
		FindingID: "finding-1",
		Status:    FindingStatusTriaged,
	}, intruder)
	if _, err := node.SubmitTx(badUpdate); err == nil {
		t.Fatal("unauthorized finding status update accepted")
	}

	submitAndCommit(t, node, mustTx(t, chainID, TxTypeProposeRelease, 3, 0, ProposeReleasePayload{
		ServiceID:      "svc-sec",
		Version:        "v9.9.9",
		ArtifactDigest: testDigestC,
	}, owner))
	activate := mustTx(t, chainID, TxTypeActivateRelease, 4, 0, ActivateReleasePayload{ServiceID: "svc-sec", Version: "v9.9.9"}, owner)
	if _, err := node.SubmitTx(activate); err == nil {
		t.Fatal("unattested release activation accepted")
	}

	rawReport := mustTx(t, chainID, TxTypeSubmitFinding, 1, 0, SubmitFindingPayload{
		FindingID:    "finding-raw",
		ScopeID:      "scope-1",
		Severity:     "low",
		Title:        "raw report rejected",
		ReportDigest: "this is not a digest and must not be stored",
	}, intruder)
	if _, err := node.SubmitTx(rawReport); err == nil {
		t.Fatal("non-digest report payload accepted")
	}
}

func TestSecurityHTTPLimitsHeadersAndRateLimit(t *testing.T) {
	node, _, _ := newSecurityTestNode(t, "0ai-sec-http")
	handler := node.HTTPHandler()

	for _, path := range []string{"/status", "/explorer"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", path, rec.Code)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s X-Content-Type-Options = %q", path, got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("%s X-Frame-Options = %q", path, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("%s Referrer-Policy = %q", path, got)
		}
		if path == "/explorer" {
			csp := rec.Header().Get("Content-Security-Policy")
			if csp != ExplorerCSP {
				t.Fatalf("explorer CSP = %q", csp)
			}
			if !strings.Contains(csp, "script-src 'unsafe-inline'") || !strings.Contains(csp, "object-src") && !strings.Contains(csp, "default-src 'none'") {
				t.Fatalf("explorer CSP does not constrain external script/object/frame injection: %q", csp)
			}
			if !strings.Contains(rec.Body.String(), "Security &amp; Audits") {
				t.Fatal("explorer missing Security & Audits tab")
			}
		}
	}

	big := bytes.Repeat([]byte("a"), int(DefaultRPCBodyLimit)+1)
	req := httptest.NewRequest(http.MethodPost, "/tx", bytes.NewReader(big))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /tx status = %d, want 413 body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "error") {
		t.Fatalf("413 response is not JSON error: %s", rec.Body.String())
	}

	p2pBig := bytes.Repeat([]byte("b"), int(DefaultRPCBodyLimit)+1)
	req = httptest.NewRequest(http.MethodPost, "/p2p/tx", bytes.NewReader(p2pBig))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /p2p/tx status = %d, want 413", rec.Code)
	}

	limited, _, _ := newSecurityTestNode(t, "0ai-sec-rate")
	limited.SetSecurityConfig(NodeConfig{RPCRateLimitPerSecond: 0.0001, RPCRateBurst: 1})
	lh := limited.HTTPHandler()
	req = httptest.NewRequest(http.MethodGet, "/status", nil)
	rec = httptest.NewRecorder()
	lh.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first limited request status = %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/status", nil)
	rec = httptest.NewRecorder()
	lh.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second limited request status = %d, want 429 body=%s", rec.Code, rec.Body.String())
	}
}

func TestScopeFindingLifecycleBountyAndVerifyChain(t *testing.T) {
	node, home, owner := newSecurityTestNode(t, "0ai-sec-flow")
	researcher, _ := GenerateKeyPair("researcher")
	chainID := "0ai-sec-flow"

	submitAndCommit(t, node, mustTx(t, chainID, TxTypeRegisterService, 0, 0, RegisterServicePayload{ServiceID: "svc-flow", Name: "Flow Service"}, owner))
	submitAndCommit(t, node, mustTx(t, chainID, TxTypeTransfer, 1, 0, TransferPayload{To: researcher.Address, Amount: 1000}, owner))
	submitAndCommit(t, node, mustTx(t, chainID, TxTypeRegisterScope, 2, 0, RegisterScopePayload{
		ScopeID:           "scope-flow",
		ServiceID:         "svc-flow",
		Title:             "Flow scope",
		AuthorizedTargets: []string{"repo:example/flow"},
		RulesDigest:       "sha256:" + testDigestA,
		MaxBountyU0AIG:    100,
	}, owner))
	submitAndCommit(t, node, mustTx(t, chainID, TxTypeSubmitFinding, 0, 0, SubmitFindingPayload{
		FindingID:    "finding-flow",
		ScopeID:      "scope-flow",
		Severity:     "critical",
		Title:        "Critical receipt",
		CWE:          "CWE-287",
		ReportDigest: testDigestB,
		Summary:      "hash only",
	}, researcher))

	submitAndCommit(t, node, mustTx(t, chainID, TxTypeUpdateFindingStatus, 3, 0, UpdateFindingStatusPayload{
		FindingID: "finding-flow",
		Status:    FindingStatusTriaged,
	}, owner))
	submitAndCommit(t, node, mustTx(t, chainID, TxTypeUpdateFindingStatus, 4, 0, UpdateFindingStatusPayload{
		FindingID:           "finding-flow",
		Status:              FindingStatusPatched,
		PatchReleaseVersion: "v1.2.0",
	}, owner))

	over := mustTx(t, chainID, TxTypeUpdateFindingStatus, 5, 0, UpdateFindingStatusPayload{
		FindingID:   "finding-flow",
		Status:      FindingStatusVerified,
		BountyU0AIG: 101,
	}, owner)
	if _, err := node.SubmitTx(over); err == nil {
		t.Fatal("bounty above scope max accepted")
	}
	huge := mustTx(t, chainID, TxTypeUpdateFindingStatus, 5, 0, UpdateFindingStatusPayload{
		FindingID:   "finding-flow",
		Status:      FindingStatusVerified,
		BountyU0AIG: ^uint64(0),
	}, owner)
	if _, err := node.SubmitTx(huge); err == nil {
		t.Fatal("overflow bounty accepted")
	}

	beforeOwner := node.StateSnapshot().Accounts[owner.Address].Balance
	beforeResearcher := node.StateSnapshot().Accounts[researcher.Address].Balance
	submitAndCommit(t, node, mustTx(t, chainID, TxTypeUpdateFindingStatus, 5, 0, UpdateFindingStatusPayload{
		FindingID:           "finding-flow",
		Status:              FindingStatusVerified,
		PatchReleaseVersion: "v1.2.0",
		BountyU0AIG:         40,
	}, owner))
	after := node.StateSnapshot()
	finding := after.SecurityFindings["finding-flow"]
	if finding.Status != FindingStatusVerified || finding.BountyPaidU0AIG != 40 || finding.PatchReleaseVersion != "v1.2.0" {
		t.Fatalf("unexpected finding after verification: %+v", finding)
	}
	if after.Accounts[owner.Address].Balance != beforeOwner-40 {
		t.Fatalf("owner balance = %d, want %d", after.Accounts[owner.Address].Balance, beforeOwner-40)
	}
	if after.Accounts[researcher.Address].Balance != beforeResearcher+40 {
		t.Fatalf("researcher balance = %d, want %d", after.Accounts[researcher.Address].Balance, beforeResearcher+40)
	}

	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/security/scopes?service_id=svc-flow&status=active")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("scope-flow")) {
		t.Fatalf("scopes endpoint status=%d body=%s", resp.StatusCode, body)
	}
	resp, err = http.Get(srv.URL + "/security/findings?scope_id=scope-flow&severity=critical&status=verified")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("finding-flow")) {
		t.Fatalf("findings endpoint status=%d body=%s", resp.StatusCode, body)
	}

	report, err := VerifyChain(home)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !report.Valid {
		t.Fatalf("VerifyChain invalid: %+v", report)
	}
	reopened, err := OpenNode(home)
	if err != nil {
		t.Fatalf("reopen after security txs: %v", err)
	}
	if _, ok := reopened.StateSnapshot().SecurityFindings["finding-flow"]; !ok {
		t.Fatal("finding missing after replay")
	}
}

func FuzzTransactionDecodeAndVerify(f *testing.F) {
	kp, err := GenerateKeyPair("fuzz")
	if err != nil {
		f.Fatal(err)
	}
	tx, err := NewSignedTx("0ai-fuzz", TxTypeTransfer, 0, 0, TransferPayload{To: kp.Address, Amount: 1}, kp)
	if err != nil {
		f.Fatal(err)
	}
	seed, err := json.Marshal(tx)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte("{"))
	f.Add([]byte("null"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		var decoded Transaction
		if err := json.Unmarshal(data, &decoded); err != nil {
			return
		}
		_ = decoded.VerifySignature()
		_, _ = decoded.SignBytes()
		_, _ = decoded.ComputeHash()
	})
}

func FuzzBlockHeaderAndMerkle(f *testing.F) {
	f.Add([]byte(`{"header":{"height":1,"chain_id":"0ai-fuzz"},"transactions":[],"signature":"","hash":""}`))
	f.Add([]byte("not-json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var blk Block
		if err := json.Unmarshal(data, &blk); err != nil {
			_ = ComputeMerkleRoot(nil)
			return
		}
		_ = blk.ComputeTxRoot()
		_, _ = blk.ComputeHash()
		_ = blk.VerifyIntegrity()
		hashes := make([]string, 0, len(blk.Transactions))
		for _, tx := range blk.Transactions {
			hashes = append(hashes, tx.Hash)
		}
		_ = ComputeMerkleRoot(hashes)
	})
}
