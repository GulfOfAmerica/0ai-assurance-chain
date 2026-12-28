package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

// Milestone 10: portable BFT-signed checkpoint CLI.

const checkpointUsage = "usage: 0aid checkpoint <latest|verify> [flags]\n" +
	"  0aid checkpoint latest --rpc http://127.0.0.1:26657 [--height N] [--verify] [--out file.json]\n" +
	"  0aid checkpoint verify --file <checkpoint.json> --validators <validators.json>"

func runCheckpoint(args []string) error {
	if len(args) == 0 {
		return errors.New(checkpointUsage)
	}
	switch args[0] {
	case "latest":
		return runCheckpointLatest(args[1:])
	case "verify":
		return runCheckpointVerify(args[1:])
	default:
		return fmt.Errorf("unknown checkpoint command %q\n%s", args[0], checkpointUsage)
	}
}

func runCheckpointLatest(args []string) error {
	fs := flag.NewFlagSet("checkpoint latest", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	height := fs.String("height", "", "checkpoint height (default: latest)")
	verify := fs.Bool("verify", false, "verify the checkpoint hash, node signature, validator set hash, and BFT commit locally")
	outPath := fs.String("out", "", "write the checkpoint JSON to this file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	path := "/checkpoint/latest"
	if raw := strings.TrimSpace(*height); raw != "" {
		h, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid --height %q", raw)
		}
		path += "?height=" + strconv.FormatUint(h, 10)
	}
	body, status, err := proofGET(base, path)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("checkpoint latest: RPC returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	var resp chain.CheckpointResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("decode checkpoint: %w", err)
	}
	if strings.TrimSpace(*outPath) != "" {
		raw, err := json.MarshalIndent(resp.AssuranceCheckpoint, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*outPath, append(raw, '\n'), 0o644); err != nil {
			return fmt.Errorf("write checkpoint: %w", err)
		}
	}
	out := map[string]any{
		"checkpoint": resp.AssuranceCheckpoint,
		"validators": resp.Validators,
	}
	if *verify {
		vals := resp.Validators
		if len(vals) == 0 {
			vbody, vstatus, err := proofGET(base, "/validators")
			if err != nil {
				return err
			}
			if vstatus != http.StatusOK {
				return fmt.Errorf("checkpoint latest: GET /validators returned HTTP %d", vstatus)
			}
			var vresp struct {
				Validators []chain.Validator `json:"validators"`
			}
			if err := json.Unmarshal(vbody, &vresp); err != nil {
				return fmt.Errorf("decode validators: %w", err)
			}
			vals = vresp.Validators
		}
		if err := chain.VerifyCheckpoint(resp.AssuranceCheckpoint, vals); err != nil {
			out["verified"] = false
			out["verify_error"] = err.Error()
			_ = printJSON(out)
			return fmt.Errorf("checkpoint verification failed: %w", err)
		}
		out["verified"] = true
		out["commit_verified"] = resp.Commit != nil
	}
	return printJSON(out)
}

func loadValidatorsFile(path string) ([]chain.Validator, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read validators: %w", err)
	}
	var wrapped struct {
		Validators []chain.Validator `json:"validators"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Validators != nil {
		return wrapped.Validators, nil
	}
	var list []chain.Validator
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode validators: %w", err)
	}
	return list, nil
}

func runCheckpointVerify(args []string) error {
	fs := flag.NewFlagSet("checkpoint verify", flag.ContinueOnError)
	file := fs.String("file", "", "checkpoint JSON file")
	validators := fs.String("validators", "", "validators JSON file (array or {\"validators\": [...]})")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*file) == "" || strings.TrimSpace(*validators) == "" {
		return errors.New("checkpoint verify requires --file <checkpoint.json> --validators <validators.json>")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return fmt.Errorf("read checkpoint: %w", err)
	}
	var cp chain.AssuranceCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return fmt.Errorf("decode checkpoint: %w", err)
	}
	vals, err := loadValidatorsFile(*validators)
	if err != nil {
		return err
	}
	if err := chain.VerifyCheckpoint(cp, vals); err != nil {
		_ = printJSON(map[string]any{"verified": false, "checkpoint_hash": cp.CheckpointHash, "error": err.Error()})
		return fmt.Errorf("checkpoint verification failed: %w", err)
	}
	return printJSON(map[string]any{
		"verified":        true,
		"chain_id":        cp.ChainID,
		"height":          cp.Height,
		"checkpoint_hash": cp.CheckpointHash,
		"commit_verified": cp.Commit != nil,
	})
}
