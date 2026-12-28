package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

// Milestone 12: HMAC-SHA256 signed webhook alerts CLI.

const webhooksUsage = "usage: 0aid webhooks <status|verify> [flags]\n" +
	"  0aid webhooks status --rpc http://127.0.0.1:26657\n" +
	"  0aid webhooks verify --secret <secret> --timestamp <ts> --signature <sig> --file <payload.json>"

func runWebhooks(args []string) error {
	if len(args) == 0 {
		return errors.New(webhooksUsage)
	}
	switch args[0] {
	case "status":
		return runWebhooksStatus(args[1:])
	case "verify":
		return runWebhooksVerify(args[1:])
	default:
		return fmt.Errorf("unknown webhooks command %q\n%s", args[0], webhooksUsage)
	}
}

func runWebhooksStatus(args []string) error {
	fs := flag.NewFlagSet("webhooks status", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	body, status, err := proofGET(base, "/webhooks/status")
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("webhooks status: RPC returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func runWebhooksVerify(args []string) error {
	fs := flag.NewFlagSet("webhooks verify", flag.ContinueOnError)
	secret := fs.String("secret", "", "HMAC-SHA256 webhook secret")
	timestamp := fs.String("timestamp", "", "X-0AI-Timestamp header value")
	signature := fs.String("signature", "", "X-0AI-Signature-256 header value (sha256=<hex>)")
	file := fs.String("file", "", "raw webhook payload JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *secret == "" || strings.TrimSpace(*timestamp) == "" || strings.TrimSpace(*signature) == "" || strings.TrimSpace(*file) == "" {
		return errors.New("webhooks verify requires --secret <secret> --timestamp <ts> --signature <sig> --file <payload.json>")
	}
	body, err := os.ReadFile(*file)
	if err != nil {
		return fmt.Errorf("read payload: %w", err)
	}
	valid := chain.VerifyWebhookSignature(*secret, strings.TrimSpace(*timestamp), body, *signature)
	if err := printJSON(map[string]any{
		"valid":     valid,
		"timestamp": strings.TrimSpace(*timestamp),
		"algorithm": "HMAC-SHA256",
	}); err != nil {
		return err
	}
	if !valid {
		return errors.New("webhook signature verification failed")
	}
	return nil
}

// configureNodeWebhooks applies --webhooks-config and --webhook-url flags on top of any
// <home>/webhooks.json already loaded by chain.OpenNode.
func configureNodeWebhooks(node *chain.Node, configPath, webhookURL, webhookSecret, webhookEvents string) error {
	var extra []chain.WebhookTarget
	if p := strings.TrimSpace(configPath); p != "" {
		targets, err := chain.LoadWebhookTargetsFile(p)
		if err != nil {
			return err
		}
		extra = append(extra, targets...)
	}
	if u := strings.TrimSpace(webhookURL); u != "" {
		t, err := chain.NormalizeWebhookTarget(chain.WebhookTargetConfig{
			ID:     "cli-webhook",
			URL:    u,
			Secret: webhookSecret,
			Events: chain.ParseWebhookEvents(webhookEvents),
		}, len(extra))
		if err != nil {
			return err
		}
		extra = append(extra, t)
	} else if strings.TrimSpace(webhookSecret) != "" || strings.TrimSpace(webhookEvents) != "" {
		return errors.New("--webhook-secret and --webhook-events require --webhook-url")
	}
	return node.AddWebhookTargets(extra)
}
