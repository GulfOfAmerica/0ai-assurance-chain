package chain

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func submitAndCommitUpgradeGovProposal(t *testing.T, node *Node, val KeyPair, chainID string, nonce *uint64, title string, action *GovernanceAction) uint64 {
	t.Helper()
	st, err := node.Status()
	if err != nil {
		t.Fatal(err)
	}
	nextPropID := uint64(st.ProposalCount + 1)

	txP, err := NewSignedTx(chainID, TxTypeGovPropose, *nonce, 0, GovProposePayload{
		Title:       title,
		Description: "v2.5.0 upgrade governance proposal",
		Category:    "upgrade",
		House:       HouseTokenHouse,
		Deposit:     DefaultProposalBond,
		Action:      action,
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	*nonce++
	if _, err := node.SubmitTx(txP); err != nil {
		t.Fatalf("submit gov_propose: %v", err)
	}

	txV, err := NewSignedTx(chainID, TxTypeGovVote, *nonce, 0, GovVotePayload{
		ProposalID: nextPropID,
		Option:     VoteOptionYes,
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	*nonce++
	if _, err := node.SubmitTx(txV); err != nil {
		t.Fatalf("submit gov_vote: %v", err)
	}

	txT, err := NewSignedTx(chainID, TxTypeGovTally, *nonce, 0, GovTallyPayload{
		ProposalID: nextPropID,
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	*nonce++
	if _, err := node.SubmitTx(txT); err != nil {
		t.Fatalf("submit gov_tally: %v", err)
	}

	txE, err := NewSignedTx(chainID, TxTypeGovExecute, *nonce, 0, GovExecutePayload{
		ProposalID: nextPropID,
	}, val)
	if err != nil {
		t.Fatal(err)
	}
	*nonce++
	if _, err := node.SubmitTx(txE); err != nil {
		t.Fatalf("submit gov_execute: %v", err)
	}

	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatalf("produce block for proposal %d: %v", nextPropID, err)
	}
	return nextPropID
}

func TestUpgradeGovernanceScheduleAndCancelLifecycle(t *testing.T) {
	home := t.TempDir()
	chainID := "0ai-v25-gov-test"
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", chainID, DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	node.SetSoftwareVersion("v2.5.0")

	var nonce uint64
	propID := submitAndCommitUpgradeGovProposal(t, node, val, chainID, &nonce, "Schedule v2.6.0", &GovernanceAction{
		Type:            GovActionScheduleUpgrade,
		UpgradeName:     "v2.6.0-hsm-sentry",
		TargetVersion:   "v2.6.0",
		UpgradeHeight:   10,
		UpgradeInfo:     "https://github.com/GulfOfAmerica/0ai-assurance-chain/releases/tag/v2.6.0",
		UpgradeChecksum: strings.Repeat("ab", 32),
	})

	up := node.UpgradePlanStatus()
	if up.ActivePlan == nil {
		t.Fatalf("expected ActivePlan to be set")
	}
	if up.ActivePlan.Name != "v2.6.0-hsm-sentry" || up.ActivePlan.TargetVersion != "v2.6.0" ||
		up.ActivePlan.UpgradeHeight != 10 || up.ActivePlan.ProposalID != propID ||
		up.ActivePlan.Status != UpgradeStatusScheduled {
		t.Fatalf("unexpected active upgrade plan: %+v", up.ActivePlan)
	}
	if up.HaltRequired {
		t.Fatalf("expected HaltRequired=false before upgrade height")
	}
	if up.BlocksRemaining != 9 {
		t.Fatalf("expected blocks_remaining=9 (10-1), got %d", up.BlocksRemaining)
	}

	// Check governance invariants pass with active upgrade plan
	inv := CheckInvariants(node.StateSnapshot())
	if !inv.Healthy {
		t.Fatalf("expected healthy invariants with active upgrade plan, got: %+v", inv)
	}

	// Cancel the scheduled upgrade via governance
	submitAndCommitUpgradeGovProposal(t, node, val, chainID, &nonce, "Cancel v2.6.0", &GovernanceAction{
		Type: GovActionCancelUpgrade,
	})

	upAfter := node.UpgradePlanStatus()
	if upAfter.ActivePlan != nil {
		t.Fatalf("expected ActivePlan to be nil after cancel, got %+v", upAfter.ActivePlan)
	}
	if len(upAfter.History) != 1 || upAfter.History[0].Status != UpgradeStatusCanceled || upAfter.History[0].Name != "v2.6.0-hsm-sentry" {
		t.Fatalf("unexpected upgrade history after cancel: %+v", upAfter.History)
	}

	// Offline VerifyChain must pass
	rep, err := VerifyChain(home)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyChain failed: err=%v rep=%+v", err, rep)
	}
}

func TestUpgradeValidationAndInvariants(t *testing.T) {
	// Structural validation rejections
	badActions := []*GovernanceAction{
		{Type: GovActionScheduleUpgrade, TargetVersion: "v2.6.0", UpgradeHeight: 5},
		{Type: GovActionScheduleUpgrade, UpgradeName: "up1", UpgradeHeight: 5},
		{Type: GovActionScheduleUpgrade, UpgradeName: "up1", TargetVersion: "v2.6.0", UpgradeHeight: 0},
	}
	for i, act := range badActions {
		if err := ValidateGovernanceAction(act); err == nil {
			t.Fatalf("case %d: expected ValidateGovernanceAction error for %+v", i, act)
		}
	}

	// Execution rejections: height <= current height and cancel without active plan
	home := t.TempDir()
	chainID := "0ai-v25-val-test"
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", chainID, DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	// Advance to height 2
	if _, err := node.ProduceBlock(true); err != nil {
		t.Fatal(err)
	}
	if _, err := node.ProduceBlock(true); err != nil {
		t.Fatal(err)
	}

	// Propose height 2 (not strictly > blockHeight 3)
	var nonce uint64
	txP, _ := NewSignedTx(chainID, TxTypeGovPropose, nonce, 0, GovProposePayload{
		Title: "Past height", House: HouseTokenHouse, Deposit: DefaultProposalBond,
		Action: &GovernanceAction{Type: GovActionScheduleUpgrade, UpgradeName: "past", TargetVersion: "v2.6.0", UpgradeHeight: 2},
	}, val)
	nonce++
	_, _ = node.SubmitTx(txP)
	txV, _ := NewSignedTx(chainID, TxTypeGovVote, nonce, 0, GovVotePayload{ProposalID: 1, Option: VoteOptionYes}, val)
	nonce++
	_, _ = node.SubmitTx(txV)
	txT, _ := NewSignedTx(chainID, TxTypeGovTally, nonce, 0, GovTallyPayload{ProposalID: 1}, val)
	nonce++
	_, _ = node.SubmitTx(txT)
	if _, err := node.ProduceBlock(false); err != nil {
		t.Fatal(err)
	}
	txE, _ := NewSignedTx(chainID, TxTypeGovExecute, nonce, 0, GovExecutePayload{ProposalID: 1}, val)
	if _, err := node.SubmitTx(txE); err == nil || !strings.Contains(err.Error(), "strictly greater") {
		t.Fatalf("expected strictly greater height error, got: %v", err)
	}

	// Invariant check detects malformed ActiveUpgradePlan
	st := node.StateSnapshot()
	st.ActiveUpgradePlan = &UpgradePlan{Name: "", TargetVersion: "", UpgradeHeight: 0, Status: "bogus"}
	rep := CheckInvariants(st)
	if rep.Healthy {
		t.Fatalf("expected CheckInvariants to fail on malformed ActiveUpgradePlan")
	}
}

func TestUpgradeCoordinatedHaltAndSeamlessResume(t *testing.T) {
	home := t.TempDir()
	chainID := "0ai-v25-halt-test"
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", chainID, DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	node.SetSoftwareVersion("v2.5.0")

	subCh, cancelSub := node.events.Subscribe()
	defer cancelSub()

	// Block 1: schedule upgrade at height 3 targeting v2.6.0
	var nonce uint64
	submitAndCommitUpgradeGovProposal(t, node, val, chainID, &nonce, "Upgrade to v2.6.0", &GovernanceAction{
		Type:          GovActionScheduleUpgrade,
		UpgradeName:   "v2.6.0-hsm-sentry",
		TargetVersion: "v2.6.0",
		UpgradeHeight: 3,
	})

	// Produce block 2 and block 3 on old binary v2.5.0
	if _, err := node.ProduceBlock(true); err != nil {
		t.Fatalf("block 2 failed: %v", err)
	}
	if _, err := node.ProduceBlock(true); err != nil {
		t.Fatalf("block 3 failed: %v", err)
	}

	// Now at height 3 == upgrade_height: old binary MUST halt!
	halt, plan := node.UpgradeHaltRequired()
	if !halt || plan == nil || plan.UpgradeHeight != 3 {
		t.Fatalf("expected UpgradeHaltRequired=true at height 3, got halt=%v plan=%+v", halt, plan)
	}

	status, err := node.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !status.UpgradeHaltRequired {
		t.Fatalf("expected NodeStatus.UpgradeHaltRequired=true")
	}

	up := node.UpgradePlanStatus()
	if !up.HaltRequired || up.BlocksRemaining != 0 || up.ActivePlan == nil {
		t.Fatalf("unexpected UpgradePlanStatus at halt height: %+v", up)
	}

	// Attempting to produce block 4 on old binary returns UpgradeHaltError
	if _, err := node.ProduceBlock(true); err == nil {
		t.Fatalf("expected UpgradeHaltError when producing block 4 on old binary")
	} else {
		var haltErr *UpgradeHaltError
		if !errors.As(err, &haltErr) {
			t.Fatalf("expected *UpgradeHaltError, got %T: %v", err, err)
		}
		if haltErr.CurrentHeight != 3 || haltErr.Plan.TargetVersion != "v2.6.0" {
			t.Fatalf("unexpected UpgradeHaltError fields: %+v", haltErr)
		}
	}

	// Second attempt also returns UpgradeHaltError without emitting duplicate SSE event
	if _, err := node.ProduceBlock(true); err == nil {
		t.Fatalf("expected UpgradeHaltError on second attempt")
	}

	// Drain SSE events and count EventUpgradeHalt
	haltEvents := 0
	drain := func() []StreamEvent {
		var out []StreamEvent
		for {
			select {
			case ev := <-subCh:
				out = append(out, ev)
			case <-time.After(20 * time.Millisecond):
				return out
			}
		}
	}
	for _, ev := range drain() {
		if ev.Type == EventUpgradeHalt {
			haltEvents++
		}
	}
	if haltEvents != 1 {
		t.Fatalf("expected exactly 1 EventUpgradeHalt SSE event, got %d", haltEvents)
	}

	// Simulate operator restarting node on target_version binary v2.6.0
	node.SetSoftwareVersion("v2.6.0")
	if halt, _ := node.UpgradeHaltRequired(); halt {
		t.Fatalf("expected UpgradeHaltRequired=false on matching v2.6.0 binary")
	}

	// Block 4 commits cleanly, completes upgrade, and archives it to UpgradeHistory
	b4, err := node.ProduceBlock(true)
	if err != nil {
		t.Fatalf("expected block 4 to commit on v2.6.0, got: %v", err)
	}
	if b4.Header.Height != 4 {
		t.Fatalf("expected height 4, got %d", b4.Header.Height)
	}

	upResumed := node.UpgradePlanStatus()
	if upResumed.ActivePlan != nil {
		t.Fatalf("expected ActivePlan=nil after upgrade completion, got %+v", upResumed.ActivePlan)
	}
	if upResumed.HaltRequired {
		t.Fatalf("expected HaltRequired=false after resume")
	}
	if len(upResumed.History) != 1 || upResumed.History[0].Status != UpgradeStatusExecuted || upResumed.History[0].ExecutedAtHeight != 3 {
		t.Fatalf("unexpected UpgradeHistory after resume: %+v", upResumed.History)
	}

	completedEvents := 0
	for _, ev := range drain() {
		if ev.Type == EventUpgradeCompleted {
			completedEvents++
		}
	}
	if completedEvents != 1 {
		t.Fatalf("expected 1 EventUpgradeCompleted SSE event, got %d", completedEvents)
	}

	// Subsequent block 5 commits cleanly
	if b5, err := node.ProduceBlock(true); err != nil || b5.Header.Height != 5 {
		t.Fatalf("expected block 5 to commit cleanly: blk=%+v err=%v", b5, err)
	}

	// Full offline VerifyChain replay across the upgrade boundary must succeed 100%
	rep, err := VerifyChain(home)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyChain failed across upgrade boundary: err=%v rep=%+v", err, rep)
	}
}

func TestUpgradePlanRPCAndExplorer(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v25-rpc-test", DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, genesis, val); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	node.SetSoftwareVersion("v2.5.0")

	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()

	// GET /upgrade/plan when no upgrade scheduled
	resp, err := http.Get(srv.URL + "/upgrade/plan")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /upgrade/plan, got %d", resp.StatusCode)
	}
	var up UpgradePlanResponse
	if err := json.NewDecoder(resp.Body).Decode(&up); err != nil {
		t.Fatal(err)
	}
	if up.ChainID != "0ai-v25-rpc-test" || up.CurrentVersion != "v2.5.0" || up.HaltRequired || up.ActivePlan != nil {
		t.Fatalf("unexpected /upgrade/plan response: %+v", up)
	}

	// POST /upgrade/plan rejected with 405
	postResp, err := http.Post(srv.URL+"/upgrade/plan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /upgrade/plan, got %d", postResp.StatusCode)
	}

	// GET /explorer renders Upgrade Plan card without innerHTML
	expResp, err := http.Get(srv.URL + "/explorer")
	if err != nil {
		t.Fatal(err)
	}
	defer expResp.Body.Close()
	body, err := io.ReadAll(expResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	for _, needle := range []string{"upgrade-plan-card", "/upgrade/plan", "renderUpgradePlan", "tbl-upgrade-history"} {
		if !strings.Contains(html, needle) {
			t.Fatalf("explorer HTML missing %q", needle)
		}
	}
	if strings.Contains(html, "innerHTML") {
		t.Fatalf("explorer HTML must not use innerHTML")
	}
}

func TestUpgradeStateRootBackwardCompatibility(t *testing.T) {
	val, err := GenerateKeyPair("compat-val")
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := BuildGenesisFromProject("", val, "val-1", "0ai-v25-compat", DefaultInitialBalance)
	if err != nil {
		t.Fatal(err)
	}
	_, st, _, err := InitStore(t.TempDir(), genesis, val)
	if err != nil {
		t.Fatal(err)
	}
	rootBefore, err := st.StateRoot()
	if err != nil {
		t.Fatal(err)
	}

	// Serialize and reload: ActiveUpgradePlan and UpgradeHistory must be omitted when empty
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "active_upgrade_plan") || strings.Contains(string(raw), "upgrade_history") {
		t.Fatalf("empty upgrade fields should be omitted from JSON: %s", string(raw))
	}

	// Scheduling an upgrade changes the state root deterministically
	stWithPlan := st.Clone()
	stWithPlan.ActiveUpgradePlan = &UpgradePlan{
		Name:              "v2.6.0-hsm-sentry",
		TargetVersion:     "v2.6.0",
		UpgradeHeight:     10,
		ScheduledAtHeight: 1,
		Status:            UpgradeStatusScheduled,
	}
	rootWithPlan, err := stWithPlan.StateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if rootWithPlan == rootBefore {
		t.Fatalf("expected ActiveUpgradePlan to change state root")
	}
}
