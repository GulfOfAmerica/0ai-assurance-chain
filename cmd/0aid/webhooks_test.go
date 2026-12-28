package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func TestWebhooksCLIStatusAndVerify(t *testing.T) {
	node, _, _ := func() (*chain.Node, string, chain.KeyPair) {
		home := t.TempDir()
		val, err := chain.GenerateKeyPair("val-1")
		if err != nil {
			t.Fatal(err)
		}
		gen, err := chain.BuildGenesisFromProject("", val, "validator-1", "0ai-webhooks-cli", 1_000_000_000)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := chain.InitStore(home, gen, val); err != nil {
			t.Fatal(err)
		}
		n, err := chain.OpenNode(home)
		if err != nil {
			t.Fatal(err)
		}
		return n, home, val
	}()
	if err := node.AddWebhookTargets([]chain.WebhookTarget{{ID: "cli", URL: "http://127.0.0.1:9999/hook", Secret: "cli-secret", Events: []string{chain.WebhookEventSlashingEvidence}}}); err != nil {
		t.Fatal(err)
	}
	defer node.CloseWebhooks()
	srv := httptest.NewServer(node.HTTPHandler())
	defer srv.Close()

	stdout, err := captureSecurityStdout(t, func() error {
		return run([]string{"webhooks", "status", "--rpc", srv.URL})
	})
	if err != nil {
		t.Fatalf("status: %v (%s)", err, stdout)
	}
	if strings.Contains(stdout, "cli-secret") {
		t.Fatalf("status leaked secret: %s", stdout)
	}
	var st chain.WebhookStatus
	if err := json.Unmarshal([]byte(stdout), &st); err != nil || !st.Enabled || len(st.Targets) != 1 || !st.Targets[0].Signed {
		t.Fatalf("unexpected status %v %+v (%s)", err, st, stdout)
	}

	dir := t.TempDir()
	payload := []byte(`{"event":"slashing_evidence","height":12}`)
	file := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(file, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	ts := "2026-12-27T17:00:00Z"
	sig := chain.ComputeWebhookSignature("cli-secret", ts, payload)

	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"webhooks", "verify", "--secret", "cli-secret", "--timestamp", ts, "--signature", sig, "--file", file})
	})
	if err != nil || !strings.Contains(stdout, `"valid": true`) {
		t.Fatalf("verify valid: %v (%s)", err, stdout)
	}
	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"webhooks", "verify", "--secret", "wrong", "--timestamp", ts, "--signature", sig, "--file", file})
	})
	if err == nil || !strings.Contains(stdout, `"valid": false`) {
		t.Fatalf("verify tampered secret should fail: %v (%s)", err, stdout)
	}

	if err := run([]string{"webhooks"}); err == nil {
		t.Fatal("missing subcommand must error")
	}
	if err := run([]string{"webhooks", "bogus"}); err == nil {
		t.Fatal("unknown subcommand must error")
	}
	if err := run([]string{"webhooks", "verify", "--secret", "x"}); err == nil {
		t.Fatal("missing verify flags must error")
	}
}

func TestConfigureNodeWebhooksFlags(t *testing.T) {
	home := t.TempDir()
	val, err := chain.GenerateKeyPair("val-1")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := chain.BuildGenesisFromProject("", val, "validator-1", "0ai-webhooks-flags", 1_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := chain.InitStore(home, gen, val); err != nil {
		t.Fatal(err)
	}
	node, err := chain.OpenNode(home)
	if err != nil {
		t.Fatal(err)
	}
	defer node.CloseWebhooks()

	cfg := filepath.Join(t.TempDir(), "hooks.json")
	if err := os.WriteFile(cfg, []byte(`[{"id":"cfg","url":"https://example.com/cfg"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := configureNodeWebhooks(node, cfg, "http://127.0.0.1:9999/cli", "s", "block_committed,tx_accepted"); err != nil {
		t.Fatal(err)
	}
	st := node.WebhookStatus()
	if len(st.Targets) != 2 || st.Targets[0].ID != "cfg" || st.Targets[1].ID != "cli-webhook" || !st.Targets[1].Signed || len(st.Targets[1].Events) != 2 {
		t.Fatalf("unexpected targets %+v", st.Targets)
	}
	if err := configureNodeWebhooks(node, "", "ftp://bad", "", ""); err == nil {
		t.Fatal("non-http webhook url must be rejected")
	}
	if err := configureNodeWebhooks(node, "", "", "secret-without-url", ""); err == nil {
		t.Fatal("--webhook-secret without --webhook-url must be rejected")
	}
}
