package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runModules(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid modules <list|invariants> [flags]")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("modules list", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var resp map[string]any
		if err := rpcGetJSON(strings.TrimSpace(*rpc), "/modules", &resp); err != nil {
			return err
		}
		return printJSON(resp)

	case "invariants":
		fs := flag.NewFlagSet("modules invariants", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var report chain.InvariantReport
		if err := rpcGetJSON(strings.TrimSpace(*rpc), "/modules/invariants", &report); err != nil {
			return err
		}
		if err := printJSON(report); err != nil {
			return err
		}
		if !report.Healthy {
			return fmt.Errorf("chain invariants unhealthy at height %d", report.CheckedAtHeight)
		}
		return nil

	default:
		return errors.New("usage: 0aid modules <list|invariants> [flags]")
	}
}
