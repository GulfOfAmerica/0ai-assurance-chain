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
		role := fs.String("role", "", "optional node role: validator, sentry, or full")
		privatePeersCSV := fs.String("private-peers", "", "optional comma-separated private peer P2P URLs")
		disablePEX := fs.Bool("disable-pex", false, "disable periodic peer exchange (PEX)")
		signerSocket := fs.String("signer-socket", "", "optional Unix domain socket path for external signer daemon")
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
		if strings.TrimSpace(*role) != "" {
			normRole, rerr := chain.NormalizeNodeRole(*role)
			if rerr != nil {
				return rerr
			}
			cfg.Role = normRole
		}
		if pp := splitCSV(*privatePeersCSV); len(pp) > 0 {
			cfg.PrivatePeers = pp
		}
		if *disablePEX {
			cfg.DisablePEX = true
		}
		if strings.TrimSpace(*signerSocket) != "" {
			cfg.SignerSocket = strings.TrimSpace(*signerSocket)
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
		return errors.New("usage: 0aid genesis <init|validate> [flags]")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("genesis init", flag.ContinueOnError)
		chainID := fs.String("chain-id", "", "chain ID (defaults to profile default)")
		validators := fs.Int("validators", 4, "number of validators to initialize (1..21)")
		profile := fs.String("profile", chain.ProfileTestnet, "validator config profile: dev, testnet, or mainnet")
		outDir := fs.String("out-dir", "", "output directory for genesis.json, val-1..val-N, and manifest.json")
		baseRPCPort := fs.Int("base-rpc-port", 26657, "base localhost RPC port (increments by 1000 per validator)")
		baseP2PPort := fs.Int("base-p2p-port", 26656, "base localhost P2P port (increments by 1000 per validator)")
		baseMetricsPort := fs.Int("base-metrics-port", 26660, "base localhost metrics port (increments by 1000 per validator)")
		initialBalance := fs.Uint64("initial-balance", chain.DefaultInitialBalance, "initial balance per validator in base denom")
		genesisTime := fs.String("genesis-time", "", "optional RFC3339 genesis timestamp (deterministic default when seed is provided)")
		seedEnv := fs.String("seed-env", "", "optional environment variable holding deterministic master seed")
		seedFile := fs.String("seed-file", "", "optional file path holding deterministic master seed")
		sealPassEnv := fs.String("seal-passphrase-env", "", "optional environment variable holding passphrase to seal validator keys")
		sealPassFile := fs.String("seal-passphrase-file", "", "optional file path holding passphrase to seal validator keys")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*outDir) == "" {
			return errors.New("genesis init requires --out-dir <dir>")
		}

		var seed []byte
		if strings.TrimSpace(*seedEnv) != "" || strings.TrimSpace(*seedFile) != "" {
			var err error
			seed, err = chain.ReadSecretFromEnvOrFile(*seedEnv, *seedFile, "genesis init master seed")
			if err != nil {
				return err
			}
		}

		var sealPass []byte
		if strings.TrimSpace(*sealPassEnv) != "" || strings.TrimSpace(*sealPassFile) != "" {
			var err error
			sealPass, err = chain.ReadSecretFromEnvOrFile(*sealPassEnv, *sealPassFile, "genesis init seal passphrase")
			if err != nil {
				return err
			}
		}

		manifest, err := chain.InitGenesisNetwork(chain.GenesisInitOptions{
			ChainID:         strings.TrimSpace(*chainID),
			Validators:      *validators,
			Profile:         strings.TrimSpace(*profile),
			OutDir:          strings.TrimSpace(*outDir),
			BaseRPCPort:     *baseRPCPort,
			BaseP2PPort:     *baseP2PPort,
			BaseMetricsPort: *baseMetricsPort,
			InitialBalance:  *initialBalance,
			GenesisTime:     strings.TrimSpace(*genesisTime),
			Seed:            seed,
			SealPassphrase:  sealPass,
		})
		if err != nil {
			return err
		}
		return printJSON(manifest)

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
		return errors.New("usage: 0aid genesis <init|validate> [flags]")
	}
}
