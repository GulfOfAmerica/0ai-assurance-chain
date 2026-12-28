package chain

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Milestone 8: real-time Server-Sent Events stream of accepted transactions and committed blocks.

const (
	EventConnected        = "connected"
	EventTxAccepted       = "tx_accepted"
	EventBlockCommitted   = "block_committed"
	EventUpgradeHalt      = "upgrade_halt"
	EventUpgradeCompleted = "upgrade_completed"

	eventSubscriberBuffer = 64
)

// StreamEvent is one fan-out event delivered to SSE subscribers.
type StreamEvent struct {
	Type string
	Data any
}

// EventHub is a concurrency-safe, non-blocking publish/subscribe hub.
// A slow subscriber never stalls publishers: when its buffer is full the event is dropped for that subscriber.
type EventHub struct {
	mu     sync.Mutex
	subs   map[chan StreamEvent]struct{}
	closed bool
}

// NewEventHub constructs an empty event hub.
func NewEventHub() *EventHub {
	return &EventHub{subs: make(map[chan StreamEvent]struct{})}
}

// Subscribe registers a subscriber and returns its channel plus an idempotent unsubscribe function.
func (h *EventHub) Subscribe() (<-chan StreamEvent, func()) {
	ch := make(chan StreamEvent, eventSubscriberBuffer)
	h.mu.Lock()
	if h.closed {
		close(ch)
	} else {
		h.subs[ch] = struct{}{}
	}
	h.mu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, ok := h.subs[ch]; ok {
				delete(h.subs, ch)
				close(ch)
			}
			h.mu.Unlock()
		})
	}
	return ch, cancel
}

// Publish fans an event out to all subscribers without blocking.
func (h *EventHub) Publish(eventType string, data any) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- StreamEvent{Type: eventType, Data: data}:
		default:
		}
	}
}

// SubscriberCount returns the number of active subscribers.
func (h *EventHub) SubscriberCount() int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

func (n *Node) eventHub() *EventHub {
	n.eventsMu.Lock()
	defer n.eventsMu.Unlock()
	if n.events == nil {
		n.events = NewEventHub()
	}
	return n.events
}

func (n *Node) publishEvent(eventType string, data any) {
	n.eventHub().Publish(eventType, data)
}

func writeSSE(w http.ResponseWriter, eventType string, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, raw)
	return err
}

func (n *Node) registerEventRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeRPCError(w, http.StatusInternalServerError, "streaming unsupported")
			return
		}
		// The RPC server sets a 15s WriteTimeout; SSE streams are long-lived, so clear it for this response.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

		hub := n.eventHub()
		ch, cancel := hub.Subscribe()
		defer cancel()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		n.mu.RLock()
		height := n.state.Height
		chainID := n.state.ChainID
		n.mu.RUnlock()
		if err := writeSSE(w, EventConnected, map[string]any{
			"chain_id": chainID,
			"height":   height,
			"time":     time.Now().UTC().Format(time.RFC3339Nano),
		}); err != nil {
			return
		}
		flusher.Flush()

		keepalive := time.NewTicker(10 * time.Second)
		defer keepalive.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case ev, open := <-ch:
				if !open {
					return
				}
				if err := writeSSE(w, ev.Type, ev.Data); err != nil {
					return
				}
				flusher.Flush()
			case <-keepalive.C:
				if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	})
}
