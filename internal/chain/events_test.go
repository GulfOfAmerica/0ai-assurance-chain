package chain

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type sseFrame struct {
	event string
	data  string
}

func readSSEFrame(t *testing.T, reader *bufio.Reader) sseFrame {
	t.Helper()
	var frame sseFrame
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read sse: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if frame.event != "" || frame.data != "" {
				return frame
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			frame.event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		}
		if strings.HasPrefix(line, "data:") {
			frame.data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
}

func TestEventHubSlowSubscriberDoesNotBlock(t *testing.T) {
	hub := NewEventHub()
	_, cancel := hub.Subscribe()
	defer cancel()
	done := make(chan struct{})
	go func() {
		for i := 0; i < eventSubscriberBuffer+10; i++ {
			hub.Publish(EventTxAccepted, map[string]any{"i": i})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("publish blocked on a slow subscriber")
	}
	cancel()
	cancel()
	if hub.SubscriberCount() != 0 {
		t.Fatalf("subscriber leaked: %d", hub.SubscriberCount())
	}
}

func TestSSEDeliversConnectedTxAndBlock(t *testing.T) {
	node, _, val := newSecurityTestNode(t, "0ai-sse-test")
	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type %q", ct)
	}
	if resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("cache-control %q", resp.Header.Get("Cache-Control"))
	}
	reader := bufio.NewReader(resp.Body)
	connected := readSSEFrame(t, reader)
	if connected.event != EventConnected {
		t.Fatalf("first event %q", connected.event)
	}

	other, err := GenerateKeyPair("sse-recipient")
	if err != nil {
		t.Fatal(err)
	}
	tx := mustTx(t, "0ai-sse-test", TxTypeTransfer, 0, 1, TransferPayload{To: other.Address, Amount: 10}, val)
	if _, err := node.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	accepted := readSSEFrame(t, reader)
	if accepted.event != EventTxAccepted {
		t.Fatalf("expected tx_accepted, got %q %s", accepted.event, accepted.data)
	}
	var txData map[string]any
	if err := json.Unmarshal([]byte(accepted.data), &txData); err != nil {
		t.Fatal(err)
	}
	if txData["hash"] != tx.Hash || txData["type"] != TxTypeTransfer || txData["from"] != val.Address {
		t.Fatalf("tx_accepted payload: %v", txData)
	}

	block, err := node.ProduceBlock(false)
	if err != nil {
		t.Fatal(err)
	}
	if block == nil {
		t.Fatal("expected block")
	}
	committed := readSSEFrame(t, reader)
	if committed.event != EventBlockCommitted {
		t.Fatalf("expected block_committed, got %q %s", committed.event, committed.data)
	}
	var blockData map[string]any
	if err := json.Unmarshal([]byte(committed.data), &blockData); err != nil {
		t.Fatal(err)
	}
	if blockData["hash"] != block.Hash || blockData["proposer"] != block.Header.Proposer {
		t.Fatalf("block_committed payload: %v", blockData)
	}
	if int(blockData["tx_count"].(float64)) != 1 || int(blockData["height"].(float64)) != int(block.Header.Height) {
		t.Fatalf("block_committed counts: %v", blockData)
	}

	slashResp, err := http.Get(srv.URL + "/slashing/evidence")
	if err != nil {
		t.Fatal(err)
	}
	defer slashResp.Body.Close()
	var report SlashingReport
	if err := json.NewDecoder(slashResp.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if report.Evidence == nil || report.JailedValidators == nil {
		t.Fatal("nil slices in slashing report")
	}
}
