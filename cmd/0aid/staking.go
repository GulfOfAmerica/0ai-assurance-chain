package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Milestone 11: staking delegation, unbonding, and rewards CLI.

const stakingUsage = "usage: 0aid staking <delegations|unbonding|rewards> [flags]\n" +
	"  0aid staking delegations --rpc http://127.0.0.1:26657 [--delegator addr] [--validator id]\n" +
	"  0aid staking unbonding --rpc http://127.0.0.1:26657 [--delegator addr]\n" +
	"  0aid staking rewards --rpc http://127.0.0.1:26657 [--address addr]"

func runStaking(args []string) error {
	if len(args) == 0 {
		return errors.New(stakingUsage)
	}
	switch args[0] {
	case "delegations":
		return runStakingQuery(args[1:], "delegations")
	case "unbonding":
		return runStakingQuery(args[1:], "unbonding")
	case "rewards":
		return runStakingQuery(args[1:], "rewards")
	default:
		return fmt.Errorf("unknown staking command %q\n%s", args[0], stakingUsage)
	}
}

func runStakingQuery(args []string, kind string) error {
	fs := flag.NewFlagSet("staking "+kind, flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	delegator := fs.String("delegator", "", "filter by delegator address")
	validator := fs.String("validator", "", "filter by validator ID or address")
	address := fs.String("address", "", "filter rewards by address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	q := url.Values{}
	switch kind {
	case "delegations":
		if v := strings.TrimSpace(*delegator); v != "" {
			q.Set("delegator", v)
		}
		if v := strings.TrimSpace(*validator); v != "" {
			q.Set("validator", v)
		}
	case "unbonding":
		if v := strings.TrimSpace(*delegator); v != "" {
			q.Set("delegator", v)
		}
	case "rewards":
		if v := strings.TrimSpace(*address); v != "" {
			q.Set("address", v)
		}
	}
	path := "/staking/" + kind
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	body, status, err := proofGET(base, path)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("staking %s: RPC returned HTTP %d: %s", kind, status, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}
