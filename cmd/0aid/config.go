package main

import (
	"errors"
	"flag"
	"path/filepath"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runConfig(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid config <init|validate> [flags]")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("config init", flag.ContinueOnError)
		profile := fs.String("profile", chain.ProfileDev, "config profile: dev, testnet, or mainnet")
		out := fs.String("out", "", "output node config JSON file path")
		chainID := fs.String("chain-id", "", "optional chain ID override")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		cfg, err := chain.DefaultValidatorValidatorNodeConfig(*profile)
		if err != nil {
			return err
		}
		if strings.TrimSpace(*chainID) != "" {
			cfg.ChainID = strings.TrimSpace(*chainID)
		}
		if err := chain.ValidateValidatorValidatorNodeConfig(cfg); err != nil {
			return err
		}
		if strings.TrimSpace(*out) != "" {
			clean := filepath.Clean(*out)
			if err := chain.SaveValidatorValidatorNodeConfig(clean, cfg); err != nil {
				return err
			}
			return printJSON(map[string]any{
				"written":  true,
				"file":     clean,
				"profile":  cfg.Profile,
				"chain_id": cfg.ChainID,
				"version":  cfg.Version,
			})
		}
		return printJSON(cfg)

	case "validate":
		fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
		file := fs.String("file", "", "node config JSON file to validate")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*file) == "" {
			return errors.New("config validate requires --file <node.config.json>")
		}
		cfg, err := chain.LoadValidatorValidatorNodeConfig(*file)
		if err != nil {
			_ = printJSON(map[string]any{"valid": false, "file": filepath.Clean(*file), "error": err.Error()})
			return err
		}
		return printJSON(map[string]any{
			"valid":    true,
			"file":     filepath.Clean(*file),
			"version":  cfg.Version,
			"profile":  cfg.Profile,
			"chain_id": cfg.ChainID,
		})

	default:
		return errors.New("usage: 0aid config <init|validate> [flags]")
	}
}

func runGenesis(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid genesis <validate> [flags]")
	}
	switch args[0] {
	case "validate":
		fs := flag.NewFlagSet("genesis validate", flag.ContinueOnError)
		file := fs.String("file", "", "genesis JSON file to validate")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*file) == "" {
			return errors.New("genesis validate requires --file <genesis.json>")
		}
		clean := filepath.Clean(*file)
		if err := chain.ValidateGenesisFile(clean); err != nil {
			_ = printJSON(map[string]any{"valid": false, "file": clean, "error": err.Error()})
			return err
		}
		return printJSON(map[string]any{
			"valid": true,
			"file":  clean,
		})

	default:
		return errors.New("usage: 0aid genesis <validate> [flags]")
	}
}
