package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

const sampleSARIF = `{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {"driver": {"name": "Semgrep"}},
      "results": [
        {"ruleId": "r1", "level": "error", "message": {"text": "SECRET-SNIPPET-DO-NOT-PRINT"}},
        {"ruleId": "r2", "level": "warning", "message": {"text": "another message"}},
        {"ruleId": "r3", "message": {"text": "default level"}}
      ]
    },
    {
      "tool": {"driver": {"name": "Trivy"}},
      "results": [
        {"ruleId": "r4", "level": "note"},
        {"ruleId": "r5", "level": "none"}
      ]
    }
  ]
}`

func captureSecurityStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	return <-done, runErr
}

func TestSecuritySARIFDigestCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.sarif")
	if err := os.WriteFile(path, []byte(sampleSARIF), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := captureSecurityStdout(t, func() error { return run([]string{"security", "sarif-digest", "--file", path}) })
	if err != nil {
		t.Fatalf("sarif-digest: %v", err)
	}
	if strings.Contains(out, "SECRET-SNIPPET-DO-NOT-PRINT") || strings.Contains(out, "another message") {
		t.Fatalf("sarif-digest leaked finding text: %s", out)
	}
	var summary SARIFDigestSummary
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode summary: %v (%s)", err, out)
	}
	sum := sha256.Sum256([]byte(sampleSARIF))
	if summary.ReportDigest != hex.EncodeToString(sum[:]) {
		t.Fatalf("report_digest = %s, want sha256 of file bytes", summary.ReportDigest)
	}
	if summary.ToolName != "Semgrep,Trivy" || summary.Runs != 2 || summary.ResultCount != 5 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	want := map[string]int{"error": 1, "warning": 2, "note": 1, "none": 1}
	for k, v := range want {
		if summary.SeverityCounts[k] != v {
			t.Fatalf("severity_counts[%s] = %d, want %d (%+v)", k, summary.SeverityCounts[k], v, summary.SeverityCounts)
		}
	}

	if _, err := captureSecurityStdout(t, func() error { return run([]string{"security", "sarif-digest"}) }); err == nil {
		t.Fatal("missing --file should fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.sarif")
	_ = os.WriteFile(bad, []byte(`{"version":"1.0.0","runs":[]}`), 0o644)
	if _, err := captureSecurityStdout(t, func() error { return run([]string{"security", "sarif-digest", "--file", bad}) }); err == nil {
		t.Fatal("unsupported SARIF version should fail")
	}
	_ = os.WriteFile(bad, []byte("not json"), 0o644)
	if _, err := captureSecurityStdout(t, func() error { return run([]string{"security", "sarif-digest", "--file", bad}) }); err == nil {
		t.Fatal("invalid JSON should fail")
	}
	if err := run([]string{"security", "bogus"}); err == nil {
		t.Fatal("unknown security subcommand should fail")
	}
}

func TestSecurityCLIQueriesAndSignedSubmission(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "chain-home")
	if err := run([]string{"node", "init", "--home", home, "--root", filepath.Join("..", ".."), "--moniker", "validator-1"}); err != nil {
		t.Fatalf("node init: %v", err)
	}
	node, err := chain.OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- node.Serve(ctx, "127.0.0.1:0", 0, func(addr net.Addr) { ready <- "http://" + addr.String() })
	}()
	rpcURL := <-ready
	defer func() {
		cancel()
		<-done
	}()
	ownerKey := filepath.Join(home, "node_key.json")
	owner, err := chain.LoadKeyFile(ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	researcherKey := filepath.Join(tmp, "researcher.json")
	if err := run([]string{"keys", "new", "--name", "researcher", "--out", researcherKey}); err != nil {
		t.Fatal(err)
	}
	researcher, err := chain.LoadKeyFile(researcherKey)
	if err != nil {
		t.Fatal(err)
	}

	digest := strings.Repeat("ab", 32)
	steps := [][]string{
		{"tx", "register-service", "--key", ownerKey, "--id", "svc-cli", "--name", "CLI Service", "--rpc", rpcURL, "--commit"},
		{"tx", "transfer", "--key", ownerKey, "--to", researcher.Address, "--amount", "1000000", "--rpc", rpcURL, "--commit"},
		{"security", "scope-register", "--rpc", rpcURL, "--key", ownerKey, "--scope-id", "scope-cli", "--service-id", "svc-cli",
			"--title", "CLI scope", "--targets", "repo:example/cli,https://example.invalid", "--rules-digest", digest, "--max-bounty", "5000", "--produce"},
		{"security", "finding-submit", "--rpc", rpcURL, "--key", researcherKey, "--finding-id", "cvd-cli-1", "--scope-id", "scope-cli",
			"--severity", "critical", "--title", "CLI critical receipt", "--report-digest", digest, "--cwe", "CWE-79", "--cve", "CVE-2026-1", "--summary", "hash only", "--produce"},
		{"security", "finding-submit", "--rpc", rpcURL, "--key", researcherKey, "--finding-id", "cvd-cli-2", "--scope-id", "scope-cli",
			"--severity", "high", "--title", "CLI high receipt", "--report-digest", digest, "--produce"},
	}
	for _, args := range steps {
		out, err := captureSecurityStdout(t, func() error { return run(args) })
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(out, `"committed": true`) {
			t.Fatalf("%v did not commit: %s", args, out)
		}
	}
	_ = owner

	out, err := captureSecurityStdout(t, func() error { return run([]string{"security", "posture", "--rpc", rpcURL}) })
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	var posture chain.SecurityPosture
	if err := json.Unmarshal([]byte(out), &posture); err != nil {
		t.Fatalf("decode posture: %v (%s)", err, out)
	}
	if posture.ActiveScopes != 1 || posture.TotalFindings != 2 || posture.OpenCritical != 1 || posture.OpenHigh != 1 {
		t.Fatalf("unexpected posture: %+v", posture)
	}
	if len(posture.ServiceGates) != 1 || posture.ServiceGates[0].Status != chain.ReleaseGateBlocked || strings.Join(posture.ServiceGates[0].BlockingFindings, ",") != "cvd-cli-1" {
		t.Fatalf("unexpected gates: %+v", posture.ServiceGates)
	}

	out, err = captureSecurityStdout(t, func() error { return run([]string{"security", "scopes", "--rpc", rpcURL, "--service", "svc-cli"}) })
	if err != nil {
		t.Fatalf("scopes: %v", err)
	}
	var scopes struct {
		Scopes []chain.SecurityScope `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(out), &scopes); err != nil || len(scopes.Scopes) != 1 || scopes.Scopes[0].ScopeID != "scope-cli" || len(scopes.Scopes[0].AuthorizedTargets) != 2 {
		t.Fatalf("unexpected scopes: %v %s", err, out)
	}
	out, err = captureSecurityStdout(t, func() error { return run([]string{"security", "scopes", "--rpc", rpcURL, "--service", "nope"}) })
	if err != nil || strings.Contains(out, "scope-cli") {
		t.Fatalf("service filter failed: %v %s", err, out)
	}

	out, err = captureSecurityStdout(t, func() error {
		return run([]string{"security", "findings", "--rpc", rpcURL, "--scope", "scope-cli", "--severity", "critical", "--status", "reported"})
	})
	if err != nil {
		t.Fatalf("findings: %v", err)
	}
	var findings struct {
		Findings []chain.SecurityFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &findings); err != nil || len(findings.Findings) != 1 || findings.Findings[0].FindingID != "cvd-cli-1" || findings.Findings[0].CWE != "CWE-79" {
		t.Fatalf("unexpected findings: %v %s", err, out)
	}

	// Unauthorized update is rejected by the node.
	if _, err := captureSecurityStdout(t, func() error {
		return run([]string{"security", "finding-update", "--rpc", rpcURL, "--key", researcherKey, "--finding-id", "cvd-cli-1", "--status", "triaged", "--produce"})
	}); err == nil {
		t.Fatal("non-owner finding update should be rejected")
	}

	for _, st := range []string{"triaged", "patched"} {
		args := []string{"security", "finding-update", "--rpc", rpcURL, "--key", ownerKey, "--finding-id", "cvd-cli-1", "--status", st, "--produce"}
		if st == "patched" {
			args = append(args, "--patch-version", "v1.3.0", "--bounty", "1000")
		}
		if out, err := captureSecurityStdout(t, func() error { return run(args) }); err != nil || !strings.Contains(out, `"committed": true`) {
			t.Fatalf("finding-update %s: %v %s", st, err, out)
		}
	}
	out, err = captureSecurityStdout(t, func() error { return run([]string{"security", "posture", "--rpc", rpcURL}) })
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &posture); err != nil {
		t.Fatal(err)
	}
	if posture.OpenCritical != 0 || posture.TotalBountiesPaidU0AIG != 1000 || posture.ServiceGates[0].Status != chain.ReleaseGateClear {
		t.Fatalf("posture after patch: %+v", posture)
	}

	// Offline signing writes the signed tx without contacting RPC.
	txOut := filepath.Join(tmp, "scope-tx.json")
	if _, err := captureSecurityStdout(t, func() error {
		return run([]string{"security", "scope-register", "--key", ownerKey, "--nonce", "9", "--scope-id", "scope-offline", "--service-id", "svc-cli",
			"--title", "offline", "--targets", "x", "--rules-digest", digest, "--out", txOut})
	}); err != nil {
		t.Fatalf("offline scope-register: %v", err)
	}
	raw, err := os.ReadFile(txOut)
	if err != nil {
		t.Fatal(err)
	}
	var tx chain.Transaction
	if err := json.Unmarshal(raw, &tx); err != nil || tx.Type != chain.TxTypeRegisterScope {
		t.Fatalf("offline tx invalid: %v %+v", err, tx)
	}
	if err := tx.VerifySignature(); err != nil {
		t.Fatalf("offline tx signature: %v", err)
	}
	if _, err := captureSecurityStdout(t, func() error { return run([]string{"security", "finding-submit", "--scope-id", "x"}) }); err == nil {
		t.Fatal("missing --key should fail")
	}
}
