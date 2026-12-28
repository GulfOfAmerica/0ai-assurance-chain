package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runUpgrade(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid upgrade <plan> [flags]")
	}
	switch args[0] {
	case "plan":
		return runUpgradePlan(args[1:])
	default:
		return fmt.Errorf("unknown upgrade subcommand %q (usage: 0aid upgrade <plan> [flags])", args[0])
	}
}

func runUpgradePlan(args []string) error {
	fs := flag.NewFlagSet("upgrade plan", flag.ContinueOnError)
	rpcURL := fs.String("rpc", "http://127.0.0.1:26657", "node HTTP JSON-RPC base URL")
	asJSON := fs.Bool("json", true, "output upgrade plan as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(*rpcURL), "/") + "/upgrade/plan"
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(endpoint)
	if err != nil {
		return fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read %s: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s failed (%d): %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var plan chain.UpgradePlanResponse
	if err := json.Unmarshal(body, &plan); err != nil {
		return fmt.Errorf("decode /upgrade/plan response: %w", err)
	}
	if *asJSON {
		return printJSON(plan)
	}
	fmt.Printf("Chain: %s (height %d, version %s)\n", plan.ChainID, plan.CurrentHeight, plan.CurrentVersion)
	fmt.Printf("  halt_required:    %v\n", plan.HaltRequired)
	if plan.ActivePlan == nil {
		fmt.Printf("  active_plan:      none\n")
	} else {
		ap := plan.ActivePlan
		fmt.Printf("  active_plan:      %s -> %s @ height %d (%d blocks remaining, status=%s)\n",
			ap.Name, ap.TargetVersion, ap.UpgradeHeight, plan.BlocksRemaining, ap.Status)
		if ap.Info != "" {
			fmt.Printf("  info:             %s\n", ap.Info)
		}
		if ap.Checksum != "" {
			fmt.Printf("  checksum:         %s\n", ap.Checksum)
		}
	}
	fmt.Printf("  history_count:    %d\n", len(plan.History))
	return nil
}
