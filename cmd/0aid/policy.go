package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Milestone 13: assurance policy query CLI.

const policyUsage = "usage: 0aid policy <list|evaluate> [flags]\n" +
	"  0aid policy list --rpc http://127.0.0.1:26657\n" +
	"  0aid policy evaluate --service-id <id> --rpc http://127.0.0.1:26657"

func runPolicy(args []string) error {
	if len(args) == 0 {
		return errors.New(policyUsage)
	}
	switch args[0] {
	case "list":
		return runPolicyQuery(args[1:], false)
	case "evaluate":
		return runPolicyQuery(args[1:], true)
	default:
		return fmt.Errorf("unknown policy command %q\n%s", args[0], policyUsage)
	}
}

func runPolicyQuery(args []string, evaluate bool) error {
	kind := "list"
	if evaluate {
		kind = "evaluate"
	}
	fs := flag.NewFlagSet("policy "+kind, flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	serviceID := fs.String("service-id", "", "service ID to evaluate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	path := "/policies"
	if evaluate {
		svc := strings.TrimSpace(*serviceID)
		if svc == "" {
			return errors.New("policy evaluate requires --service-id")
		}
		path = "/policies/evaluate?service_id=" + url.QueryEscape(svc)
	}
	body, status, err := proofGET(base, path)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("policy %s: RPC returned HTTP %d: %s", kind, status, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}
