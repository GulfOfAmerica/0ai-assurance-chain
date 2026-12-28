package chain

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Milestone 12: HMAC-SHA256 signed webhook alerts for committed blocks, accepted transactions,
// slashing evidence, critical CVD findings, governance execution, multisig execution, and staking activity.

const (
	WebhookEventBlockCommitted     = "block_committed"
	WebhookEventTxAccepted         = "tx_accepted"
	WebhookEventSlashingEvidence   = "slashing_evidence"
	WebhookEventCriticalFinding    = "critical_finding"
	WebhookEventGovernanceExecuted = "governance_executed"
	WebhookEventMultisigExecuted   = "multisig_executed"
	WebhookEventStakingActivity    = "staking_activity"

	WebhookSignaturePrefix = "sha256="
	WebhooksConfigFileName = "webhooks.json"

	webhookQueueCapacity      = 256
	webhookDefaultTimeoutMS   = 5000
	webhookDefaultMaxAttempts = 3
	webhookDefaultBackoff     = 250 * time.Millisecond
	webhookMaxResponseDrain   = 64 << 10
)

// SupportedWebhookEvents lists every event type a webhook target may subscribe to.
var SupportedWebhookEvents = []string{
	WebhookEventBlockCommitted,
	WebhookEventTxAccepted,
	WebhookEventSlashingEvidence,
	WebhookEventCriticalFinding,
	WebhookEventGovernanceExecuted,
	WebhookEventMultisigExecuted,
	WebhookEventStakingActivity,
}

// WebhookTarget is a configured webhook receiver. Secret is never serialized to JSON.
type WebhookTarget struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Secret    string   `json:"-"`
	Events    []string `json:"events"`
	TimeoutMS int      `json:"timeout_ms"`
}

// WebhookTargetConfig is the on-disk / CLI representation of a webhook target (includes the secret for loading only).
type WebhookTargetConfig struct {
	ID        string   `json:"id,omitempty"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret,omitempty"`
	Events    []string `json:"events,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
}

// WebhookEvent is the JSON body delivered to webhook targets.
type WebhookEvent struct {
	Event     string `json:"event"`
	ChainID   string `json:"chain_id,omitempty"`
	Height    uint64 `json:"height"`
	BlockHash string `json:"block_hash,omitempty"`
	TxHash    string `json:"tx_hash,omitempty"`
	TxType    string `json:"tx_type,omitempty"`
	Time      string `json:"time"`
	Data      any    `json:"data,omitempty"`
}

// WebhookTargetStatus is the redacted, read-only delivery status of one target.
type WebhookTargetStatus struct {
	ID             string   `json:"id"`
	URL            string   `json:"url"`
	Events         []string `json:"events"`
	TimeoutMS      int      `json:"timeout_ms"`
	Signed         bool     `json:"signed"`
	Delivered      uint64   `json:"delivered"`
	Failed         uint64   `json:"failed"`
	Dropped        uint64   `json:"dropped"`
	LastStatus     int      `json:"last_status"`
	LastError      string   `json:"last_error,omitempty"`
	LastDeliveryAt string   `json:"last_delivery_at,omitempty"`
}

// WebhookStatus is the response of GET /webhooks/status.
type WebhookStatus struct {
	Enabled        bool                  `json:"enabled"`
	Targets        []WebhookTargetStatus `json:"targets"`
	TotalDelivered uint64                `json:"total_delivered"`
	TotalFailed    uint64                `json:"total_failed"`
	TotalDropped   uint64                `json:"total_dropped"`
}

// WebhookDispatcherOptions tunes queue capacity, retries, and backoff (mainly for fast tests).
type WebhookDispatcherOptions struct {
	QueueCapacity int
	MaxAttempts   int
	RetryBackoff  time.Duration
}

type webhookTargetState struct {
	target WebhookTarget
	events map[string]struct{}
	client *http.Client

	mu     sync.Mutex
	status WebhookTargetStatus
}

type webhookJob struct {
	event string
	body  []byte
}

// WebhookDispatcher delivers events to configured targets from a bounded queue on a background worker,
// so webhook delivery never stalls consensus, P2P gossip, or RPC handlers.
type WebhookDispatcher struct {
	targets     []*webhookTargetState
	queue       chan webhookJob
	maxAttempts int
	backoff     time.Duration

	mu      sync.RWMutex
	closed  bool
	done    chan struct{}
	wg      sync.WaitGroup
	closeMu sync.Mutex

	delivered atomic.Uint64
	failed    atomic.Uint64
	dropped   atomic.Uint64
}

// ComputeWebhookSignature returns "sha256=<hex HMAC-SHA256>" over timestamp + "." + body.
func ComputeWebhookSignature(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return WebhookSignaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature checks a signature in constant time. Signatures without the "sha256=" prefix are rejected.
func VerifyWebhookSignature(secret, timestamp string, body []byte, signature string) bool {
	signature = strings.TrimSpace(signature)
	if !strings.HasPrefix(signature, WebhookSignaturePrefix) {
		return false
	}
	expected := ComputeWebhookSignature(secret, timestamp, body)
	return hmac.Equal([]byte(strings.ToLower(signature)), []byte(expected))
}

// ValidateWebhookURL accepts only absolute http:// or https:// URLs with a host.
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid webhook url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("webhook url %q must use http:// or https://", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("webhook url %q is missing a host", raw)
	}
	return nil
}

func isSupportedWebhookEvent(event string) bool {
	for _, e := range SupportedWebhookEvents {
		if e == event {
			return true
		}
	}
	return false
}

// NormalizeWebhookTarget validates a target config and fills defaults.
func NormalizeWebhookTarget(cfg WebhookTargetConfig, index int) (WebhookTarget, error) {
	t := WebhookTarget{
		ID:        strings.TrimSpace(cfg.ID),
		URL:       strings.TrimSpace(cfg.URL),
		Secret:    cfg.Secret,
		TimeoutMS: cfg.TimeoutMS,
	}
	if t.URL == "" {
		return WebhookTarget{}, errors.New("webhook target url is required")
	}
	if err := ValidateWebhookURL(t.URL); err != nil {
		return WebhookTarget{}, err
	}
	if t.ID == "" {
		t.ID = fmt.Sprintf("webhook-%d", index+1)
	}
	if t.TimeoutMS < 0 {
		return WebhookTarget{}, fmt.Errorf("webhook target %s: timeout_ms must be >= 0", t.ID)
	}
	if t.TimeoutMS == 0 {
		t.TimeoutMS = webhookDefaultTimeoutMS
	}
	seen := map[string]struct{}{}
	t.Events = make([]string, 0, len(cfg.Events))
	for _, e := range cfg.Events {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || e == "*" {
			continue
		}
		if !isSupportedWebhookEvent(e) {
			return WebhookTarget{}, fmt.Errorf("webhook target %s: unsupported event %q (supported: %s)", t.ID, e, strings.Join(SupportedWebhookEvents, ", "))
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		t.Events = append(t.Events, e)
	}
	return t, nil
}

// ParseWebhookEvents splits a comma-separated event list.
func ParseWebhookEvents(csv string) []string {
	out := []string{}
	for _, part := range strings.Split(csv, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// LoadWebhookTargetsFile reads webhook targets from a JSON file: either an array of targets
// or an object {"targets": [...]}.
func LoadWebhookTargetsFile(path string) ([]WebhookTarget, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read webhooks config: %w", err)
	}
	var cfgs []WebhookTargetConfig
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &cfgs); err != nil {
			return nil, fmt.Errorf("decode webhooks config %s: %w", path, err)
		}
	} else {
		var wrapped struct {
			Targets []WebhookTargetConfig `json:"targets"`
		}
		if err := json.Unmarshal(trimmed, &wrapped); err != nil {
			return nil, fmt.Errorf("decode webhooks config %s: %w", path, err)
		}
		cfgs = wrapped.Targets
	}
	out := make([]WebhookTarget, 0, len(cfgs))
	for i, cfg := range cfgs {
		t, err := NormalizeWebhookTarget(cfg, i)
		if err != nil {
			return nil, fmt.Errorf("webhooks config %s: %w", path, err)
		}
		out = append(out, t)
	}
	return out, nil
}

// NewWebhookDispatcher builds and starts a dispatcher with default options.
func NewWebhookDispatcher(targets []WebhookTarget) (*WebhookDispatcher, error) {
	return NewWebhookDispatcherWithOptions(targets, WebhookDispatcherOptions{})
}

// NewWebhookDispatcherWithOptions builds and starts a dispatcher.
func NewWebhookDispatcherWithOptions(targets []WebhookTarget, opts WebhookDispatcherOptions) (*WebhookDispatcher, error) {
	if opts.QueueCapacity <= 0 {
		opts.QueueCapacity = webhookQueueCapacity
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = webhookDefaultMaxAttempts
	}
	if opts.RetryBackoff <= 0 {
		opts.RetryBackoff = webhookDefaultBackoff
	}
	d := &WebhookDispatcher{
		queue:       make(chan webhookJob, opts.QueueCapacity),
		maxAttempts: opts.MaxAttempts,
		backoff:     opts.RetryBackoff,
		done:        make(chan struct{}),
	}
	ids := map[string]struct{}{}
	for i, t := range targets {
		norm, err := NormalizeWebhookTarget(WebhookTargetConfig{ID: t.ID, URL: t.URL, Secret: t.Secret, Events: t.Events, TimeoutMS: t.TimeoutMS}, i)
		if err != nil {
			return nil, err
		}
		if _, dup := ids[norm.ID]; dup {
			return nil, fmt.Errorf("duplicate webhook target id %q", norm.ID)
		}
		ids[norm.ID] = struct{}{}
		st := &webhookTargetState{
			target: norm,
			events: map[string]struct{}{},
			client: &http.Client{
				Timeout: time.Duration(norm.TimeoutMS) * time.Millisecond,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			},
		}
		for _, e := range norm.Events {
			st.events[e] = struct{}{}
		}
		st.status = WebhookTargetStatus{
			ID:        norm.ID,
			URL:       norm.URL,
			Events:    append([]string{}, norm.Events...),
			TimeoutMS: norm.TimeoutMS,
			Signed:    norm.Secret != "",
		}
		d.targets = append(d.targets, st)
	}
	d.wg.Add(1)
	go d.worker()
	return d, nil
}

func (t *webhookTargetState) subscribes(event string) bool {
	if len(t.events) == 0 {
		return true
	}
	_, ok := t.events[event]
	return ok
}

// Emit queues an event for asynchronous delivery. It never blocks: when the queue is full
// (or the dispatcher is closed) the event is dropped and counted against each subscribed target.
func (d *WebhookDispatcher) Emit(event string, payload any) {
	if d == nil {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return
	}
	select {
	case d.queue <- webhookJob{event: event, body: body}:
	default:
		for _, t := range d.targets {
			if t.subscribes(event) {
				t.mu.Lock()
				t.status.Dropped++
				t.mu.Unlock()
				d.dropped.Add(1)
			}
		}
	}
}

func (d *WebhookDispatcher) worker() {
	defer d.wg.Done()
	for {
		select {
		case job := <-d.queue:
			d.deliverJob(job)
		case <-d.done:
			// Drain whatever is still queued, then exit.
			for {
				select {
				case job := <-d.queue:
					d.deliverJob(job)
				default:
					return
				}
			}
		}
	}
}

func (d *WebhookDispatcher) deliverJob(job webhookJob) {
	for _, t := range d.targets {
		if t.subscribes(job.event) {
			d.deliverToTarget(t, job)
		}
	}
}

func newWebhookDeliveryID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("dlv-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (d *WebhookDispatcher) deliverToTarget(t *webhookTargetState, job webhookJob) {
	deliveryID := newWebhookDeliveryID()
	var lastStatus int
	var lastErr string
	for attempt := 1; attempt <= d.maxAttempts; attempt++ {
		timestamp := time.Now().UTC().Format(time.RFC3339)
		req, err := http.NewRequest(http.MethodPost, t.target.URL, bytes.NewReader(job.body))
		if err != nil {
			lastErr = err.Error()
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-0AI-Event", job.event)
		req.Header.Set("X-0AI-Delivery", deliveryID)
		req.Header.Set("X-0AI-Timestamp", timestamp)
		req.Header.Set("User-Agent", "0aid-webhooks/1")
		if t.target.Secret != "" {
			req.Header.Set("X-0AI-Signature-256", ComputeWebhookSignature(t.target.Secret, timestamp, job.body))
		}
		resp, err := t.client.Do(req)
		if err != nil {
			lastStatus = 0
			lastErr = err.Error()
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxResponseDrain))
			_ = resp.Body.Close()
			lastStatus = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				now := time.Now().UTC().Format(time.RFC3339Nano)
				t.mu.Lock()
				t.status.Delivered++
				t.status.LastStatus = resp.StatusCode
				t.status.LastError = ""
				t.status.LastDeliveryAt = now
				t.mu.Unlock()
				d.delivered.Add(1)
				return
			}
			lastErr = fmt.Sprintf("webhook target returned HTTP %d", resp.StatusCode)
		}
		if attempt < d.maxAttempts {
			select {
			case <-time.After(d.backoff * time.Duration(attempt)):
			case <-d.done:
				// Shutting down: stop retrying, record the failure below.
				attempt = d.maxAttempts
			}
		}
	}
	t.mu.Lock()
	t.status.Failed++
	t.status.LastStatus = lastStatus
	t.status.LastError = lastErr
	t.status.LastDeliveryAt = time.Now().UTC().Format(time.RFC3339Nano)
	t.mu.Unlock()
	d.failed.Add(1)
}

// Close stops the dispatcher, draining already-queued events. It is idempotent.
func (d *WebhookDispatcher) Close() {
	if d == nil {
		return
	}
	d.closeMu.Lock()
	defer d.closeMu.Unlock()
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	close(d.done)
	d.mu.Unlock()
	d.wg.Wait()
}

// Status returns redacted per-target delivery statistics (targets is never nil).
func (d *WebhookDispatcher) Status() WebhookStatus {
	st := WebhookStatus{Targets: []WebhookTargetStatus{}}
	if d == nil {
		return st
	}
	st.Enabled = len(d.targets) > 0
	for _, t := range d.targets {
		t.mu.Lock()
		cp := t.status
		cp.Events = append([]string{}, t.status.Events...)
		t.mu.Unlock()
		st.Targets = append(st.Targets, cp)
	}
	st.TotalDelivered = d.delivered.Load()
	st.TotalFailed = d.failed.Load()
	st.TotalDropped = d.dropped.Load()
	return st
}

// TargetCount returns the number of configured targets.
func (d *WebhookDispatcher) TargetCount() int {
	if d == nil {
		return 0
	}
	return len(d.targets)
}

// ---- Node wiring ----

func (n *Node) webhookDispatcher() *WebhookDispatcher {
	n.webhooksMu.Lock()
	defer n.webhooksMu.Unlock()
	return n.webhooks
}

// SetWebhookDispatcher installs (or clears, with nil) the node's webhook dispatcher, closing any previous one.
func (n *Node) SetWebhookDispatcher(d *WebhookDispatcher) {
	n.webhooksMu.Lock()
	prev := n.webhooks
	n.webhooks = d
	n.webhooksMu.Unlock()
	if prev != nil && prev != d {
		prev.Close()
	}
}

// AddWebhookTargets appends targets to the node's dispatcher (creating one if needed).
func (n *Node) AddWebhookTargets(targets []WebhookTarget) error {
	if len(targets) == 0 {
		return nil
	}
	n.webhooksMu.Lock()
	existing := []WebhookTarget{}
	if n.webhooks != nil {
		for _, t := range n.webhooks.targets {
			existing = append(existing, t.target)
		}
	}
	n.webhooksMu.Unlock()
	d, err := NewWebhookDispatcher(append(existing, targets...))
	if err != nil {
		return err
	}
	n.SetWebhookDispatcher(d)
	return nil
}

// CloseWebhooks stops the node's webhook dispatcher, if any.
func (n *Node) CloseWebhooks() {
	n.SetWebhookDispatcher(nil)
}

// WebhookStatus returns the node's webhook delivery status.
func (n *Node) WebhookStatus() WebhookStatus {
	return n.webhookDispatcher().Status()
}

func (n *Node) emitWebhook(event string, payload WebhookEvent) {
	d := n.webhookDispatcher()
	if d == nil || d.TargetCount() == 0 {
		return
	}
	if payload.Time == "" {
		payload.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	payload.Event = event
	d.Emit(event, payload)
}

func (n *Node) emitTxAcceptedWebhook(tx Transaction) {
	if d := n.webhookDispatcher(); d == nil || d.TargetCount() == 0 {
		return
	}
	n.mu.RLock()
	chainID := n.state.ChainID
	height := n.state.Height
	n.mu.RUnlock()
	n.emitWebhook(WebhookEventTxAccepted, WebhookEvent{
		ChainID: chainID,
		Height:  height,
		TxHash:  tx.Hash,
		TxType:  tx.Type,
		Data: map[string]any{
			"from":  tx.From,
			"nonce": tx.Nonce,
			"fee":   tx.Fee,
		},
	})
}

// emitCommittedBlockWebhooks emits block_committed plus derived events for notable committed transactions.
// Must be called without n.mu held, after the block has been committed to n.state.
func (n *Node) emitCommittedBlockWebhooks(block Block) {
	d := n.webhookDispatcher()
	if d == nil || d.TargetCount() == 0 {
		return
	}
	n.mu.RLock()
	chainID := n.state.ChainID
	type derived struct {
		event string
		tx    Transaction
		data  map[string]any
	}
	events := make([]derived, 0)
	for _, tx := range block.Transactions {
		base := map[string]any{"from": tx.From}
		switch tx.Type {
		case TxTypeSubmitEvidence:
			var p SubmitEvidencePayload
			_ = json.Unmarshal(tx.Payload, &p)
			base["evidence_id"] = p.EvidenceID
			base["validator"] = p.Validator
			base["evidence_height"] = p.Height
			base["kind"] = p.Kind
			if ev, ok := n.state.SlashingEvidence[p.EvidenceID]; ok {
				base["slashed_amount"] = ev.SlashedAmount
			}
			events = append(events, derived{WebhookEventSlashingEvidence, tx, base})
		case TxTypeSubmitFinding:
			var p SubmitFindingPayload
			_ = json.Unmarshal(tx.Payload, &p)
			if strings.EqualFold(strings.TrimSpace(p.Severity), SeverityCritical) {
				base["finding_id"] = p.FindingID
				base["scope_id"] = p.ScopeID
				base["severity"] = p.Severity
				base["title"] = p.Title
				base["report_digest"] = p.ReportDigest
				events = append(events, derived{WebhookEventCriticalFinding, tx, base})
			}
		case TxTypeGovExecute:
			var p GovExecutePayload
			_ = json.Unmarshal(tx.Payload, &p)
			base["proposal_id"] = p.ProposalID
			events = append(events, derived{WebhookEventGovernanceExecuted, tx, base})
		case TxTypeMultisigApprove, TxTypeMultisigPropose:
			pid := ""
			if tx.Type == TxTypeMultisigApprove {
				var p MultisigApprovePayload
				_ = json.Unmarshal(tx.Payload, &p)
				pid = strings.TrimSpace(p.ProposalID)
			} else {
				var p MultisigProposePayload
				_ = json.Unmarshal(tx.Payload, &p)
				pid = strings.TrimSpace(p.ProposalID)
			}
			prop, ok := n.state.MultisigProposals[pid]
			if !ok || prop.Status != MultisigStatusExecuted || prop.ExecutedHeight != block.Header.Height {
				continue
			}
			base["proposal_id"] = prop.ProposalID
			base["multisig_id"] = prop.MultisigID
			base["recipient"] = prop.Recipient
			base["amount"] = prop.Amount
			base["approvals"] = len(prop.Approvals)
			events = append(events, derived{WebhookEventMultisigExecuted, tx, base})
		case TxTypeDelegate, TxTypeUndelegate, TxTypeClaimRewards:
			var p map[string]any
			if err := json.Unmarshal(tx.Payload, &p); err == nil {
				for k, v := range p {
					base[k] = v
				}
			}
			events = append(events, derived{WebhookEventStakingActivity, tx, base})
		}
	}
	n.mu.RUnlock()

	n.emitWebhook(WebhookEventBlockCommitted, WebhookEvent{
		ChainID:   chainID,
		Height:    block.Header.Height,
		BlockHash: block.Hash,
		Data: map[string]any{
			"tx_count":  len(block.Transactions),
			"proposer":  block.Header.Proposer,
			"timestamp": block.Header.Timestamp,
		},
	})
	for _, ev := range events {
		n.emitWebhook(ev.event, WebhookEvent{
			ChainID:   chainID,
			Height:    block.Header.Height,
			BlockHash: block.Hash,
			TxHash:    ev.tx.Hash,
			TxType:    ev.tx.Type,
			Data:      ev.data,
		})
	}
}

func (n *Node) registerWebhookRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/webhooks/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.WebhookStatus())
	})
}

// loadHomeWebhooks loads <home>/webhooks.json when present.
func loadHomeWebhooks(home string) ([]WebhookTarget, bool, error) {
	path := filepath.Join(home, WebhooksConfigFileName)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	targets, err := LoadWebhookTargetsFile(path)
	if err != nil {
		return nil, true, err
	}
	return targets, true, nil
}
