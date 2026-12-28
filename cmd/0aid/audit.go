package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runAudit(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid audit <bundle|verify> [flags]")
	}
	switch args[0] {
	case "bundle":
		fs := flag.NewFlagSet("audit bundle", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		out := fs.String("out", "", "optional output file path for audit bundle JSON")
		verify := fs.Bool("verify", false, "verify bundle offline immediately after fetching")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var bundle chain.ExternalAuditBundle
		if err := rpcGetJSON(strings.TrimSpace(*rpc), "/audit/bundle", &bundle); err != nil {
			return err
		}
		if *verify {
			if err := chain.VerifyExternalAuditBundle(bundle); err != nil {
				_ = printJSON(map[string]any{
					"verified":    false,
					"bundle_hash": bundle.BundleHash,
					"error":       err.Error(),
				})
				return fmt.Errorf("audit bundle verification failed: %w", err)
			}
		}
		if strings.TrimSpace(*out) != "" {
			clean := filepath.Clean(*out)
			if err := os.MkdirAll(filepath.Dir(clean), 0o755); err != nil {
				return fmt.Errorf("create output directory: %w", err)
			}
			encoded, err := json.MarshalIndent(bundle, "", "  ")
			if err != nil {
				return err
			}
			encoded = append(encoded, '\n')
			if err := os.WriteFile(clean, encoded, 0o644); err != nil {
				return fmt.Errorf("write audit bundle: %w", err)
			}
			return printJSON(map[string]any{
				"written":     true,
				"file":        clean,
				"chain_id":    bundle.ChainID,
				"height":      bundle.Height,
				"bundle_hash": bundle.BundleHash,
				"verified":    *verify,
				"healthy":     bundle.Invariants.Healthy,
			})
		}
		return printJSON(bundle)

	case "verify":
		fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
		file := fs.String("file", "", "audit bundle JSON file to verify offline")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*file) == "" {
			return errors.New("audit verify requires --file <audit-bundle.json>")
		}
		raw, err := os.ReadFile(filepath.Clean(*file))
		if err != nil {
			return fmt.Errorf("read audit bundle: %w", err)
		}
		var bundle chain.ExternalAuditBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return fmt.Errorf("decode audit bundle: %w", err)
		}
		if err := chain.VerifyExternalAuditBundle(bundle); err != nil {
			_ = printJSON(map[string]any{
				"verified":    false,
				"bundle_hash": bundle.BundleHash,
				"error":       err.Error(),
			})
			return fmt.Errorf("audit bundle verification failed: %w", err)
		}
		return printJSON(map[string]any{
			"verified":        true,
			"schema_version":  bundle.SchemaVersion,
			"chain_id":        bundle.ChainID,
			"height":          bundle.Height,
			"bundle_hash":     bundle.BundleHash,
			"checkpoint_hash": bundle.Checkpoint.CheckpointHash,
			"healthy":         bundle.Invariants.Healthy,
			"modules":         len(bundle.Modules),
			"services":        len(bundle.RegistrySummary),
		})

	default:
		return errors.New("usage: 0aid audit <bundle|verify> [flags]")
	}
}
