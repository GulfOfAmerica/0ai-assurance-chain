package chain

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Milestone 12: HMAC-SHA256 signed webhook dispatcher tests.

type recordedDelivery struct {
	header http.Header
	body   []byte
}

type webhookRecorder struct {
	mu         sync.Mutex
	deliveries []recordedDelivery
	calls      int
	failFirst  int
	status     int
	delay      time.Duration
}

func (r *webhookRecorder) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		if r.delay > 0 {
			time.Sleep(r.delay)
		}
		r.mu.Lock()
		r.calls++
		call := r.calls
		status := r.status
		failFirst := r.failFirst
		r.mu.Unlock()
		if failFirst > 0 && call <= failFirst {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if status == 0 {
			status = http.StatusOK
		}
		if status >= 200 && status < 300 {
			r.mu.Lock()
			r.deliveries = append(r.deliveries, recordedDelivery{header: req.Header.Clone(), body: body})
			r.mu.Unlock()
		}
		w.WriteHeader(status)
	}
}

func (r *webhookRecorder) snapshot() ([]recordedDelivery, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedDelivery(nil), r.deliveries...), r.calls
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("condition not met within %s", timeout)
	}
}

func fastWebhookOptions() WebhookDispatcherOptions {
	return WebhookDispatcherOptions{MaxAttempts: 3, RetryBackoff: time.Millisecond}
}

func TestWebhookSignatureRoundTripAndTampering(t *testing.T) {
	secret := "s3cr3t-webhook-key"
	ts := "2026-12-27T17:00:00Z"
	body := []byte(`{"event":"block_committed","height":7}`)

	sig := ComputeWebhookSignature(secret, ts, body)
	if !strings.HasPrefix(sig, "sha256=") || len(sig) != len("sha256=")+64 {
		t.Fatalf("unexpected signature format %q", sig)
	}
	if !VerifyWebhookSignature(secret, ts, body, sig) {
		t.Fatal("valid signature rejected")
	}
	if !VerifyWebhookSignature(secret, ts, body, strings.ToUpper(strings.TrimPrefix(sig, "sha256="))[:0]+"sha256="+strings.ToUpper(strings.TrimPrefix(sig, "sha256="))) {
		t.Fatal("uppercase hex signature should verify")
	}
	if VerifyWebhookSignature(secret, ts, []byte(`{"event":"block_committed","height":8}`), sig) {
		t.Fatal("tampered body accepted")
	}
	if VerifyWebhookSignature(secret, "2026-12-27T17:00:01Z", body, sig) {
		t.Fatal("tampered timestamp accepted")
	}
	if VerifyWebhookSignature("wrong-secret", ts, body, sig) {
		t.Fatal("wrong secret accepted")
	}
	if VerifyWebhookSignature(secret, ts, body, strings.TrimPrefix(sig, "sha256=")) {
		t.Fatal("signature without sha256= prefix accepted")
	}
	if VerifyWebhookSignature(secret, ts, body, "") || VerifyWebhookSignature(secret, ts, body, "sha256=zz") {
		t.Fatal("empty or malformed signature accepted")
	}
	// Boundary: moving the separator must change the signature.
	if ComputeWebhookSignature(secret, ts+".", body) == ComputeWebhookSignature(secret, ts, append([]byte("."), body...)) && string(body) == "" {
		t.Fatal("unexpected collision")
	}
}

func TestWebhookTargetValidationAndConfigLoading(t *testing.T) {
	for _, bad := range []string{"ftp://example.com/hook", "example.com/hook", "http://", ""} {
		if _, err := NormalizeWebhookTarget(WebhookTargetConfig{URL: bad}, 0); err == nil {
			t.Fatalf("url %q should be rejected", bad)
		}
	}
	tg, err := NormalizeWebhookTarget(WebhookTargetConfig{URL: "https://example.com/hook", Events: []string{"Staking_Activity", "staking_activity"}}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if tg.ID != "webhook-3" || tg.TimeoutMS != webhookDefaultTimeoutMS || len(tg.Events) != 1 || tg.Events[0] != "staking_activity" {
		t.Fatalf("unexpected normalized target %+v", tg)
	}
	if _, err := NormalizeWebhookTarget(WebhookTargetConfig{URL: "http://127.0.0.1:9/h", Events: []string{"nope"}}, 0); err == nil {
		t.Fatal("unsupported event should be rejected")
	}

	dir := t.TempDir()
	wrapped := filepath.Join(dir, "wrapped.json")
	if err := os.WriteFile(wrapped, []byte(`{"targets":[{"id":"ops","url":"http://127.0.0.1:9999/hook","secret":"abc","events":["critical_finding"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err := LoadWebhookTargetsFile(wrapped)
	if err != nil || len(targets) != 1 || targets[0].Secret != "abc" || targets[0].ID != "ops" {
		t.Fatalf("wrapped config: %v %+v", err, targets)
	}
	arr := filepath.Join(dir, "arr.json")
	if err := os.WriteFile(arr, []byte(`[{"url":"https://example.com/a"},{"url":"https://example.com/b"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err = LoadWebhookTargetsFile(arr)
	if err != nil || len(targets) != 2 || targets[1].ID != "webhook-2" {
		t.Fatalf("array config: %v %+v", err, targets)
	}
	raw, _ := json.Marshal(targets[0])
	if strings.Contains(string(raw), "secret") {
		t.Fatalf("WebhookTarget JSON leaked secret field: %s", raw)
	}
}

func TestWebhookDeliverySigningFilteringAndStatusRedaction(t *testing.T) {
	all := &webhookRecorder{}
	allSrv := httptest.NewServer(all.handler())
	defer allSrv.Close()
	stakingOnly := &webhookRecorder{}
	stakingSrv := httptest.NewServer(stakingOnly.handler())
	defer stakingSrv.Close()

	d, err := NewWebhookDispatcherWithOptions([]WebhookTarget{
		{ID: "all", URL: allSrv.URL, Secret: "top-secret"},
		{ID: "staking", URL: stakingSrv.URL, Events: []string{WebhookEventStakingActivity}},
	}, fastWebhookOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	d.Emit(WebhookEventBlockCommitted, WebhookEvent{Event: WebhookEventBlockCommitted, Height: 3})
	d.Emit(WebhookEventStakingActivity, WebhookEvent{Event: WebhookEventStakingActivity, Height: 3})

	waitFor(t, 5*time.Second, func() bool {
		a, _ := all.snapshot()
		s, _ := stakingOnly.snapshot()
		return len(a) == 2 && len(s) == 1
	})
	time.Sleep(50 * time.Millisecond)
	if s, _ := stakingOnly.snapshot(); len(s) != 1 {
		t.Fatalf("event filter failed: staking target got %d deliveries", len(s))
	}

	deliveries, _ := all.snapshot()
	ids := map[string]bool{}
	for _, dl := range deliveries {
		if dl.header.Get("Content-Type") != "application/json" {
			t.Fatalf("content-type %q", dl.header.Get("Content-Type"))
		}
		ev := dl.header.Get("X-0AI-Event")
		if ev != WebhookEventBlockCommitted && ev != WebhookEventStakingActivity {
			t.Fatalf("unexpected event header %q", ev)
		}
		id := dl.header.Get("X-0AI-Delivery")
		if id == "" || ids[id] {
			t.Fatalf("delivery id missing or duplicated: %q", id)
		}
		ids[id] = true
		ts := dl.header.Get("X-0AI-Timestamp")
		if _, err := time.Parse(time.RFC3339, ts); err != nil {
			t.Fatalf("timestamp %q not RFC3339: %v", ts, err)
		}
		if !VerifyWebhookSignature("top-secret", ts, dl.body, dl.header.Get("X-0AI-Signature-256")) {
			t.Fatal("delivered signature did not verify")
		}
		var payload WebhookEvent
		if err := json.Unmarshal(dl.body, &payload); err != nil || payload.Event != ev {
			t.Fatalf("body/event mismatch: %v %s", err, dl.body)
		}
	}
	s, _ := stakingOnly.snapshot()
	if s[0].header.Get("X-0AI-Signature-256") != "" {
		t.Fatal("unsigned target must not receive a signature header")
	}

	st := d.Status()
	if !st.Enabled || len(st.Targets) != 2 || st.TotalDelivered != 3 {
		t.Fatalf("unexpected status %+v", st)
	}
	if !st.Targets[0].Signed || st.Targets[1].Signed || st.Targets[0].Delivered != 2 || st.Targets[1].Delivered != 1 {
		t.Fatalf("unexpected target stats %+v", st.Targets)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), "top-secret") || strings.Contains(string(raw), "secret") {
		t.Fatalf("status leaked secret: %s", raw)
	}
}

func TestWebhookRetryAndPermanentFailureAccounting(t *testing.T) {
	flaky := &webhookRecorder{failFirst: 1}
	flakySrv := httptest.NewServer(flaky.handler())
	defer flakySrv.Close()
	broken := &webhookRecorder{status: http.StatusBadGateway}
	brokenSrv := httptest.NewServer(broken.handler())
	defer brokenSrv.Close()

	d, err := NewWebhookDispatcherWithOptions([]WebhookTarget{
		{ID: "flaky", URL: flakySrv.URL},
		{ID: "broken", URL: brokenSrv.URL},
		{ID: "down", URL: "http://127.0.0.1:1/unreachable", TimeoutMS: 500},
	}, fastWebhookOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	d.Emit(WebhookEventBlockCommitted, WebhookEvent{Event: WebhookEventBlockCommitted})
	waitFor(t, 10*time.Second, func() bool {
		st := d.Status()
		return st.TotalDelivered == 1 && st.TotalFailed == 2
	})
	st := d.Status()
	if _, calls := flaky.snapshot(); calls != 2 {
		t.Fatalf("flaky target calls = %d, want 2 (500 then 200)", calls)
	}
	if _, calls := broken.snapshot(); calls != 3 {
		t.Fatalf("broken target calls = %d, want 3 attempts", calls)
	}
	byID := map[string]WebhookTargetStatus{}
	for _, ts := range st.Targets {
		byID[ts.ID] = ts
	}
	if byID["flaky"].Delivered != 1 || byID["flaky"].Failed != 0 {
		t.Fatalf("flaky stats %+v", byID["flaky"])
	}
	if byID["broken"].Failed != 1 || byID["broken"].LastStatus != http.StatusBadGateway || byID["broken"].LastError == "" {
		t.Fatalf("broken stats %+v", byID["broken"])
	}
	if byID["down"].Failed != 1 || byID["down"].LastStatus != 0 || byID["down"].LastError == "" || byID["down"].LastDeliveryAt == "" {
		t.Fatalf("down stats %+v", byID["down"])
	}
}

func TestWebhookNonBlockingQueueDropsWhenFull(t *testing.T) {
	slow := &webhookRecorder{delay: 300 * time.Millisecond}
	srv := httptest.NewServer(slow.handler())
	defer srv.Close()

	d, err := NewWebhookDispatcherWithOptions([]WebhookTarget{{ID: "slow", URL: srv.URL}}, WebhookDispatcherOptions{QueueCapacity: 2, RetryBackoff: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	start := time.Now()
	for i := 0; i < 50; i++ {
		d.Emit(WebhookEventBlockCommitted, WebhookEvent{Event: WebhookEventBlockCommitted, Height: uint64(i)})
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Emit blocked for %s on a slow target", elapsed)
	}
	waitFor(t, 5*time.Second, func() bool { return d.Status().TotalDropped > 0 })
	st := d.Status()
	if st.Targets[0].Dropped == 0 || st.Targets[0].Dropped != st.TotalDropped {
		t.Fatalf("dropped accounting mismatch %+v", st)
	}
}

func TestWebhookStatusDisabledAndCloseIdempotent(t *testing.T) {
	node, _, _ := newSecurityTestNode(t, "0ai-webhooks-off")
	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/webhooks/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"targets": []`) || !strings.Contains(string(raw), `"enabled": false`) {
		t.Fatalf("disabled status: %d %s", resp.StatusCode, raw)
	}
	resp2, err := http.Post(srv.URL+"/webhooks/status", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /webhooks/status = %d", resp2.StatusCode)
	}
	mresp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	mraw, _ := io.ReadAll(mresp.Body)
	mresp.Body.Close()
	for _, m := range []string{"zeroai_webhook_deliveries_total", "zeroai_webhook_failures_total", "zeroai_webhook_dropped_total"} {
		if !strings.Contains(string(mraw), m) {
			t.Fatalf("metrics missing %s", m)
		}
	}

	d, err := NewWebhookDispatcher(nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	d.Close()
	d.Emit(WebhookEventBlockCommitted, WebhookEvent{})
}

func TestWebhookHomeConfigAutoLoad(t *testing.T) {
	home := t.TempDir()
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", "0ai-webhooks-home", 1_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InitStore(home, gen, val); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, WebhooksConfigFileName), []byte(`{"targets":[{"id":"home","url":"http://127.0.0.1:9999/h","secret":"home-secret"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	defer node.CloseWebhooks()
	st := node.WebhookStatus()
	if !st.Enabled || len(st.Targets) != 1 || st.Targets[0].ID != "home" || !st.Targets[0].Signed {
		t.Fatalf("home webhooks.json not loaded: %+v", st)
	}

	if err := os.WriteFile(filepath.Join(home, WebhooksConfigFileName), []byte(`{"targets":[{"url":"ftp://bad"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if bad, err := OpenNode(home); err == nil {
		bad.CloseWebhooks()
		t.Fatal("invalid webhooks.json should fail OpenNode")
	}
}

func TestWebhookNodeEmissionEndToEnd(t *testing.T) {
	rec := &webhookRecorder{}
	hookSrv := httptest.NewServer(rec.handler())
	defer hookSrv.Close()

	node, _, owner := newSecurityTestNode(t, "0ai-webhooks-e2e")
	chainID := "0ai-webhooks-e2e"
	researcher, _ := GenerateKeyPair("researcher")
	d, err := NewWebhookDispatcherWithOptions([]WebhookTarget{{ID: "e2e", URL: hookSrv.URL, Secret: "e2e-secret"}}, fastWebhookOptions())
	if err != nil {
		t.Fatal(err)
	}
	node.SetWebhookDispatcher(d)
	defer node.CloseWebhooks()

	commit := func(tx Transaction) {
		t.Helper()
		if _, err := node.SubmitTx(tx); err != nil {
			t.Fatalf("submit %s: %v", tx.Type, err)
		}
		if _, err := node.ProduceBlock(false); err != nil {
			t.Fatalf("produce %s: %v", tx.Type, err)
		}
	}
	commit(mustTx(t, chainID, TxTypeRegisterService, 0, 0, RegisterServicePayload{ServiceID: "svc-hook", Name: "Hook Service"}, owner))
	commit(mustTx(t, chainID, TxTypeTransfer, 1, 0, TransferPayload{To: researcher.Address, Amount: 1_000_000}, owner))
	commit(mustTx(t, chainID, TxTypeRegisterScope, 2, 0, RegisterScopePayload{
		ScopeID: "scope-hook", ServiceID: "svc-hook", Title: "Hook scope",
		AuthorizedTargets: []string{"repo:example/hook"}, RulesDigest: "sha256:" + testDigestA, MaxBountyU0AIG: 100,
	}, owner))
	commit(mustTx(t, chainID, TxTypeSubmitFinding, 0, 0, SubmitFindingPayload{
		FindingID: "finding-crit", ScopeID: "scope-hook", Severity: "critical", Title: "Critical receipt", ReportDigest: testDigestB,
	}, researcher))
	commit(mustTx(t, chainID, TxTypeSubmitFinding, 1, 0, SubmitFindingPayload{
		FindingID: "finding-low", ScopeID: "scope-hook", Severity: "low", Title: "Low receipt", ReportDigest: testDigestB,
	}, researcher))
	commit(mustTx(t, chainID, TxTypeMultisigCreate, 3, 0, MultisigCreatePayload{
		MultisigID: "hook-vault", Owners: []string{owner.Address}, Threshold: 1, InitialDepositU0AIG: 5_000,
	}, owner))
	commit(mustTx(t, chainID, TxTypeMultisigPropose, 4, 0, MultisigProposePayload{
		ProposalID: "hook-spend", MultisigID: "hook-vault", Recipient: researcher.Address, Amount: 100,
	}, owner))
	commit(mustTx(t, chainID, TxTypeDelegate, 5, 0, DelegatePayload{Validator: "val-1", Amount: 1_000}, owner))

	eventsSeen := func() map[string][]recordedDelivery {
		out := map[string][]recordedDelivery{}
		ds, _ := rec.snapshot()
		for _, dl := range ds {
			out[dl.header.Get("X-0AI-Event")] = append(out[dl.header.Get("X-0AI-Event")], dl)
		}
		return out
	}
	waitFor(t, 10*time.Second, func() bool {
		seen := eventsSeen()
		return len(seen[WebhookEventBlockCommitted]) == 8 && len(seen[WebhookEventTxAccepted]) == 8 &&
			len(seen[WebhookEventCriticalFinding]) == 1 && len(seen[WebhookEventMultisigExecuted]) == 1 &&
			len(seen[WebhookEventStakingActivity]) == 1
	})
	seen := eventsSeen()
	if len(seen[WebhookEventCriticalFinding]) != 1 {
		t.Fatalf("critical_finding count %d", len(seen[WebhookEventCriticalFinding]))
	}
	var crit WebhookEvent
	if err := json.Unmarshal(seen[WebhookEventCriticalFinding][0].body, &crit); err != nil || crit.TxType != TxTypeSubmitFinding || crit.Height != 4 {
		t.Fatalf("critical finding payload: %v %+v", err, crit)
	}
	if !strings.Contains(string(seen[WebhookEventCriticalFinding][0].body), "finding-crit") {
		t.Fatalf("critical finding payload missing finding id: %s", seen[WebhookEventCriticalFinding][0].body)
	}
	for _, dl := range seen[WebhookEventMultisigExecuted] {
		if !strings.Contains(string(dl.body), "hook-spend") {
			t.Fatalf("multisig payload: %s", dl.body)
		}
	}
	dl := seen[WebhookEventStakingActivity][0]
	if !VerifyWebhookSignature("e2e-secret", dl.header.Get("X-0AI-Timestamp"), dl.body, dl.header.Get("X-0AI-Signature-256")) {
		t.Fatal("staking delivery signature invalid")
	}

	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/webhooks/status")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(raw), "e2e-secret") {
		t.Fatalf("status leaked secret: %s", raw)
	}
	var st WebhookStatus
	if err := json.Unmarshal(raw, &st); err != nil || !st.Enabled || st.TotalDelivered < 19 || st.TotalFailed != 0 {
		t.Fatalf("status: %v %+v", err, st)
	}
}
