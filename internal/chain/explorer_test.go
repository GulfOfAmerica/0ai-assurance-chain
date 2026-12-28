package chain

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func newTestExplorerNode(t *testing.T, chainID string) *Node {
	t.Helper()
	home := t.TempDir()
	val, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	gen, err := BuildGenesisFromProject("", val, "validator-1", chainID, 10_000_000_000)
	if err != nil {
		t.Fatalf("BuildGenesisFromProject: %v", err)
	}
	if _, _, _, err := InitStore(home, gen, val); err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatalf("OpenNode: %v", err)
	}
	return node
}

func TestNodeExplorerRoutes(t *testing.T) {
	node := newTestExplorerNode(t, "0ai-explorer-test")
	handler := node.HTTPHandler()

	// GET /explorer returns 200 OK, text/html, strict CSP, and expected UI markers
	req := httptest.NewRequest(http.MethodGet, "/explorer", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /explorer status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != ExplorerCSP {
		t.Fatalf("Content-Security-Policy = %q, want %q", csp, ExplorerCSP)
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	if xfo := rec.Header().Get("X-Frame-Options"); xfo != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", xfo)
	}

	body := rec.Body.String()
	for _, marker := range []string{
		"0AI Assurance Chain Explorer",
		"Blocks &amp; Transactions",
		"Validators &amp; Consensus",
		"Governance &amp; Signers",
		"Service Registry &amp; Attestations",
		"Snapshots &amp; Metrics",
		"/indexer/txs",
		"/verify",
		"/metrics",
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("GET /explorer body missing marker %q", marker)
		}
	}
	if strings.Contains(body, "innerHTML") {
		t.Errorf("GET /explorer body must not use innerHTML for XSS safety")
	}

	// POST /explorer is rejected with 405
	postReq := httptest.NewRequest(http.MethodPost, "/explorer", nil)
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /explorer status = %d, want 405", postRec.Code)
	}

	// GET / redirects cleanly to /explorer
	rootReq := httptest.NewRequest(http.MethodGet, "/", nil)
	rootRec := httptest.NewRecorder()
	handler.ServeHTTP(rootRec, rootReq)
	if rootRec.Code != http.StatusFound {
		t.Fatalf("GET / status = %d, want 302", rootRec.Code)
	}
	if loc := rootRec.Header().Get("Location"); loc != "/explorer" {
		t.Fatalf("GET / Location = %q, want /explorer", loc)
	}

	// Unknown path returns 404 (not redirected to /explorer)
	notFoundReq := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	notFoundRec := httptest.NewRecorder()
	handler.ServeHTTP(notFoundRec, notFoundReq)
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("GET /does-not-exist status = %d, want 404", notFoundRec.Code)
	}
}

func TestNewExplorerProxyHandlerValidation(t *testing.T) {
	for _, bad := range []string{"", "   ", "ftp://127.0.0.1:26657", "http://", "://bad"} {
		if _, err := NewExplorerProxyHandler(bad); err == nil {
			t.Errorf("NewExplorerProxyHandler(%q) expected error, got nil", bad)
		}
	}
}

func TestExplorerProxyReadOnlyAndProxying(t *testing.T) {
	node := newTestExplorerNode(t, "0ai-proxy-test")

	upstream := httptest.NewServer(node.HTTPHandler())
	defer upstream.Close()

	proxyHandler, err := NewExplorerProxyHandler(upstream.URL)
	if err != nil {
		t.Fatalf("NewExplorerProxyHandler: %v", err)
	}
	proxySrv := httptest.NewServer(proxyHandler)
	defer proxySrv.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// GET / redirects to /explorer
	resp, err := client.Get(proxySrv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/explorer" {
		t.Fatalf("GET / = %d Location=%q, want 302 /explorer", resp.StatusCode, resp.Header.Get("Location"))
	}

	// GET /explorer serves HTML directly
	resp, err = client.Get(proxySrv.URL + "/explorer")
	if err != nil {
		t.Fatalf("GET /explorer: %v", err)
	}
	rawHTML, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(rawHTML), "0AI Assurance Chain Explorer") {
		t.Fatalf("GET /explorer status=%d len=%d", resp.StatusCode, len(rawHTML))
	}

	// Read-only RPC endpoints proxy cleanly
	for _, endpoint := range []string{"/status", "/blocks", "/indexer/txs", "/verify", "/metrics"} {
		r, err := client.Get(proxySrv.URL + endpoint)
		if err != nil {
			t.Fatalf("GET %s: %v", endpoint, err)
		}
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200 (body=%s)", endpoint, r.StatusCode, string(body))
		}
		if endpoint == "/status" {
			var st NodeStatus
			if err := json.Unmarshal(body, &st); err != nil {
				t.Fatalf("unmarshal /status: %v", err)
			}
			if st.ChainID != "0ai-proxy-test" {
				t.Fatalf("/status chain_id = %q, want 0ai-proxy-test", st.ChainID)
			}
		}
		if endpoint == "/metrics" && !strings.Contains(string(body), "zeroai_chain_height") {
			t.Fatalf("/metrics missing zeroai_chain_height")
		}
	}

	// Non-GET mutating requests are strictly blocked with 405 Method Not Allowed
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/tx"},
		{http.MethodPost, "/block/produce"},
		{http.MethodPost, "/snapshot/create"},
		{http.MethodPut, "/status"},
		{http.MethodDelete, "/status"},
	} {
		req, err := http.NewRequest(tc.method, proxySrv.URL+tc.path, strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", tc.method, tc.path, err)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s status = %d, want 405", tc.method, tc.path, r.StatusCode)
		}
	}
}

func TestExplorerScriptHasNoUnescapedNewlinesAndPassesNodeCheck(t *testing.T) {
	start := strings.Index(explorerHTML, "<script>")
	end := strings.Index(explorerHTML, "</script>")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("explorerHTML missing <script> block")
	}
	script := explorerHTML[start+len("<script>") : end]

	for _, marker := range []string{".split(\"", ".join(\""} {
		searchFrom := 0
		for {
			idx := strings.Index(script[searchFrom:], marker)
			if idx < 0 {
				break
			}
			abs := searchFrom + idx + len(marker)
			closeIdx := strings.Index(script[abs:], "\"")
			if closeIdx < 0 {
				t.Fatalf("unterminated string after %s", marker)
			}
			literal := script[abs : abs+closeIdx]
			if strings.Contains(literal, "\n") || strings.Contains(literal, "\r") {
				t.Fatalf("unescaped literal newline inside %s...)", marker)
			}
			searchFrom = abs + closeIdx + 1
		}
	}

	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Log("node not in PATH; skipping node --check")
		return
	}
	tmp, err := os.CreateTemp(t.TempDir(), "explorer-*.js")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.WriteString(script); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(nodePath, "--check", tmp.Name())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node --check failed: %v\n%s", err, out)
	}
}
