package chain

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRPCBodyLimit caps /tx and P2P JSON request bodies at 1 MiB.
	DefaultRPCBodyLimit int64 = 1 << 20
	// SnapshotBodyLimit caps snapshot restore/upload request bodies at 32 MiB.
	SnapshotBodyLimit int64 = 32 << 20
	// DefaultRPCRatePerSecond is the default per-IP sustained RPC request rate.
	DefaultRPCRatePerSecond = 200.0
	// DefaultRPCRateBurst is the default per-IP token-bucket burst.
	DefaultRPCRateBurst = 400.0

	p2pProposeBodyLimit int64 = 8 << 20
	p2pBlockBodyLimit   int64 = 16 << 20

	maxTrackedRateLimitIPs = 4096
)

// NodeConfig tunes RPC security middleware. Zero values select the generous defaults
// (200 req/s, burst 400) so localnet seeding and Explorer polling are not throttled.
type NodeConfig struct {
	RPCRateLimitPerSecond float64
	RPCRateBurst          float64
	DisableRPCRateLimit   bool
}

type ipBucket struct {
	tokens float64
	last   time.Time
}

// IPRateLimiter is a pure-stdlib per-IP token-bucket limiter.
type IPRateLimiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*ipBucket
	now     func() time.Time
}

// NewIPRateLimiter constructs a per-IP token bucket. Non-positive rate or burst selects defaults.
func NewIPRateLimiter(ratePerSecond, burst float64) *IPRateLimiter {
	if ratePerSecond <= 0 {
		ratePerSecond = DefaultRPCRatePerSecond
	}
	if burst <= 0 {
		burst = DefaultRPCRateBurst
	}
	return &IPRateLimiter{
		rate:    ratePerSecond,
		burst:   burst,
		buckets: make(map[string]*ipBucket),
		now:     time.Now,
	}
}

func (l *IPRateLimiter) allow(ip string) bool {
	if l == nil {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= maxTrackedRateLimitIPs {
			l.evictLocked(now)
		}
		b = &ipBucket{tokens: l.burst, last: now}
		l.buckets[ip] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *IPRateLimiter) evictLocked(now time.Time) {
	for ip, b := range l.buckets {
		if now.Sub(b.last) > 2*time.Minute {
			delete(l.buckets, ip)
		}
	}
	if len(l.buckets) < maxTrackedRateLimitIPs {
		return
	}
	// Drop an arbitrary entry if every bucket is still fresh.
	for ip := range l.buckets {
		delete(l.buckets, ip)
		return
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || strings.TrimSpace(host) == "" {
		if strings.TrimSpace(r.RemoteAddr) == "" {
			return "unknown"
		}
		return r.RemoteAddr
	}
	return host
}

func bodyLimitForPath(path string) int64 {
	switch {
	case path == "/snapshot" || strings.HasPrefix(path, "/snapshot/"):
		return SnapshotBodyLimit
	case path == "/p2p/block" || path == "/p2p/blocks":
		// Preserve the existing block-gossip ceiling so multi-validator sync stays compatible.
		return p2pBlockBodyLimit
	case path == "/p2p/propose":
		return p2pProposeBodyLimit
	default:
		return DefaultRPCBodyLimit
	}
}

func setSecurityHeaders(w http.ResponseWriter, path string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if path == "/explorer" || path == "/" {
		h.Set("Content-Security-Policy", ExplorerCSP)
	}
}

func (n *Node) rpcLimiter() *IPRateLimiter {
	n.secMu.Lock()
	defer n.secMu.Unlock()
	if n.security.DisableRPCRateLimit {
		return nil
	}
	if n.limiter == nil {
		n.limiter = NewIPRateLimiter(n.security.RPCRateLimitPerSecond, n.security.RPCRateBurst)
	}
	return n.limiter
}

// SetSecurityConfig replaces RPC security settings and rebuilds the per-IP limiter.
func (n *Node) SetSecurityConfig(cfg NodeConfig) {
	n.secMu.Lock()
	defer n.secMu.Unlock()
	n.security = cfg
	n.limiter = nil
}

// WithSecurity returns the node after applying RPC security settings. Useful for tests.
func (n *Node) WithSecurity(cfg NodeConfig) *Node {
	n.SetSecurityConfig(cfg)
	return n
}

func (n *Node) wrapSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w, r.URL.Path)
		if limiter := n.rpcLimiter(); limiter != nil && !limiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "1")
			writeRPCError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			limit := bodyLimitForPath(r.URL.Path)
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			data, err := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) || strings.Contains(err.Error(), "request body too large") {
					writeRPCError(w, http.StatusRequestEntityTooLarge, "request body too large")
					return
				}
				writeRPCError(w, http.StatusBadRequest, "unable to read request body")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
			r.ContentLength = int64(len(data))
		}
		next.ServeHTTP(w, r)
	})
}
