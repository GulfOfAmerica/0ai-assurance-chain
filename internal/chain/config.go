package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// ValidatorValidatorNodeConfigVersion identifies the v2.0 validator node configuration schema.
	ValidatorValidatorNodeConfigVersion = "2.0"

	ProfileDev     = "dev"
	ProfileTestnet = "testnet"
	ProfileMainnet = "mainnet"
)

// ValidatorNodeConfig defines the versioned validator/node runtime configuration template.
type ValidatorNodeConfig struct {
	Version                string   `json:"version"`
	Profile                string   `json:"profile"`
	ChainID                string   `json:"chain_id"`
	RPCAddr                string   `json:"rpc_addr"`
	P2PListen              string   `json:"p2p_listen"`
	P2PURL                 string   `json:"p2p_url,omitempty"`
	MetricsListen          string   `json:"metrics_listen,omitempty"`
	BlockTime              string   `json:"block_time"`
	Peers                  []string `json:"peers"`
	RateLimitRPS           float64  `json:"rate_limit_rps"`
	SnapshotIntervalBlocks uint64   `json:"snapshot_interval_blocks"`
	WebhooksConfig         string   `json:"webhooks_config,omitempty"`
	SealedKeyPath          string   `json:"sealed_key_path,omitempty"`
}

// DefaultValidatorValidatorNodeConfig returns a validated v2.0 ValidatorNodeConfig template for dev, testnet, or mainnet.
func DefaultValidatorValidatorNodeConfig(profile string) (ValidatorNodeConfig, error) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case ProfileDev:
		return ValidatorNodeConfig{
			Version:                ValidatorValidatorNodeConfigVersion,
			Profile:                ProfileDev,
			ChainID:                "0ai-assurance-dev-1",
			RPCAddr:                "127.0.0.1:26657",
			P2PListen:              "127.0.0.1:26656",
			P2PURL:                 "http://127.0.0.1:26656",
			MetricsListen:          "127.0.0.1:26660",
			BlockTime:              "1s",
			Peers:                  []string{},
			RateLimitRPS:           200,
			SnapshotIntervalBlocks: 50,
		}, nil
	case ProfileTestnet:
		return ValidatorNodeConfig{
			Version:                ValidatorValidatorNodeConfigVersion,
			Profile:                ProfileTestnet,
			ChainID:                "0ai-assurance-testnet-1",
			RPCAddr:                "127.0.0.1:26657",
			P2PListen:              "0.0.0.0:26656",
			MetricsListen:          "127.0.0.1:26660",
			BlockTime:              "2s",
			Peers:                  []string{},
			RateLimitRPS:           100,
			SnapshotIntervalBlocks: 100,
			SealedKeyPath:          "config/validator.sealed.json",
		}, nil
	case ProfileMainnet:
		return ValidatorNodeConfig{
			Version:                ValidatorValidatorNodeConfigVersion,
			Profile:                ProfileMainnet,
			ChainID:                DefaultChainID,
			RPCAddr:                "127.0.0.1:26657",
			P2PListen:              "0.0.0.0:26656",
			MetricsListen:          "127.0.0.1:26660",
			BlockTime:              "3s",
			Peers:                  []string{},
			RateLimitRPS:           60,
			SnapshotIntervalBlocks: 250,
			SealedKeyPath:          "config/validator.sealed.json",
		}, nil
	default:
		return ValidatorNodeConfig{}, fmt.Errorf("unknown profile %q (expected dev, testnet, or mainnet)", profile)
	}
}

func validateHostPort(field, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fmt.Errorf("%s is required", field)
	}
	_, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, value, err)
	}
	if strings.TrimSpace(port) == "" {
		return fmt.Errorf("%s %q must include a port", field, value)
	}
	return nil
}

func validateHTTPURL(field, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid %s %q: expected http(s) URL", field, raw)
	}
	return nil
}

// ValidateValidatorValidatorNodeConfig enforces schema and profile-specific safety guardrails on a ValidatorNodeConfig.
func ValidateValidatorValidatorNodeConfig(cfg ValidatorNodeConfig) error {
	if strings.TrimSpace(cfg.Version) != ValidatorValidatorNodeConfigVersion {
		return fmt.Errorf("unsupported config version %q (expected %q)", cfg.Version, ValidatorValidatorNodeConfigVersion)
	}
	switch cfg.Profile {
	case ProfileDev, ProfileTestnet, ProfileMainnet:
	default:
		return fmt.Errorf("invalid profile %q (expected dev, testnet, or mainnet)", cfg.Profile)
	}
	if strings.TrimSpace(cfg.ChainID) == "" {
		return errors.New("chain_id is required")
	}
	if err := validateHostPort("rpc_addr", cfg.RPCAddr); err != nil {
		return err
	}
	if err := validateHostPort("p2p_listen", cfg.P2PListen); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.MetricsListen) != "" {
		if err := validateHostPort("metrics_listen", cfg.MetricsListen); err != nil {
			return err
		}
	}
	if strings.TrimSpace(cfg.P2PURL) != "" {
		if err := validateHTTPURL("p2p_url", cfg.P2PURL); err != nil {
			return err
		}
	}
	dur, err := time.ParseDuration(strings.TrimSpace(cfg.BlockTime))
	if err != nil || dur <= 0 {
		return fmt.Errorf("invalid block_time %q: must be a positive duration", cfg.BlockTime)
	}
	if cfg.RateLimitRPS < 0 {
		return errors.New("rate_limit_rps must be >= 0")
	}
	for i, peer := range cfg.Peers {
		if err := validateHTTPURL(fmt.Sprintf("peers[%d]", i), peer); err != nil {
			return err
		}
	}
	if cfg.Profile == ProfileMainnet {
		if dur < time.Second {
			return errors.New("mainnet profile requires block_time >= 1s")
		}
		if cfg.RateLimitRPS <= 0 {
			return errors.New("mainnet profile requires rate_limit_rps > 0")
		}
		if strings.TrimSpace(cfg.SealedKeyPath) == "" {
			return errors.New("mainnet profile requires sealed_key_path")
		}
	}
	return nil
}

// SaveValidatorValidatorNodeConfig validates and writes cfg to disk as formatted JSON.
func SaveValidatorValidatorNodeConfig(path string, cfg ValidatorNodeConfig) error {
	if err := ValidateValidatorValidatorNodeConfig(cfg); err != nil {
		return err
	}
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode node config: %w", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(clean, raw, 0o644); err != nil {
		return fmt.Errorf("write node config: %w", err)
	}
	return nil
}

// LoadValidatorValidatorNodeConfig reads, parses, and validates a ValidatorNodeConfig JSON file.
func LoadValidatorValidatorNodeConfig(path string) (ValidatorNodeConfig, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return ValidatorNodeConfig{}, fmt.Errorf("read node config: %w", err)
	}
	var cfg ValidatorNodeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ValidatorNodeConfig{}, fmt.Errorf("parse node config: %w", err)
	}
	if err := ValidateValidatorValidatorNodeConfig(cfg); err != nil {
		return ValidatorNodeConfig{}, err
	}
	return cfg, nil
}

// ValidateGenesisConfig verifies chain_id, accounts, validator identities/pubkeys, voting power,
// and BFT quorum reachability (>= 67% of total voting power active and unjailed).
func ValidateGenesisConfig(gen GenesisConfig) error {
	if strings.TrimSpace(gen.ChainID) == "" {
		return errors.New("genesis chain_id is required")
	}
	if strings.TrimSpace(gen.BaseDenom) == "" {
		return errors.New("genesis base_denom is required")
	}
	if len(gen.Validators) == 0 {
		return errors.New("genesis requires at least one validator")
	}

	seenAccounts := make(map[string]struct{}, len(gen.Accounts))
	for i, acct := range gen.Accounts {
		if err := ValidateAddress(acct.Address); err != nil {
			return fmt.Errorf("genesis accounts[%d]: %w", i, err)
		}
		if _, dup := seenAccounts[acct.Address]; dup {
			return fmt.Errorf("genesis duplicate account address %q", acct.Address)
		}
		seenAccounts[acct.Address] = struct{}{}
	}

	seenValIDs := make(map[string]struct{}, len(gen.Validators))
	seenValAddrs := make(map[string]struct{}, len(gen.Validators))
	var totalPower uint64
	var activePower uint64

	for i, v := range gen.Validators {
		if strings.TrimSpace(v.ID) == "" {
			return fmt.Errorf("genesis validators[%d]: id is required", i)
		}
		if _, dup := seenValIDs[v.ID]; dup {
			return fmt.Errorf("genesis duplicate validator id %q", v.ID)
		}
		seenValIDs[v.ID] = struct{}{}

		if err := ValidateAddress(v.Address); err != nil {
			return fmt.Errorf("genesis validator %q address: %w", v.ID, err)
		}
		if _, dup := seenValAddrs[v.Address]; dup {
			return fmt.Errorf("genesis duplicate validator address %q", v.Address)
		}
		seenValAddrs[v.Address] = struct{}{}

		pub, err := ParsePubKeyHex(v.PubKey)
		if err != nil {
			return fmt.Errorf("genesis validator %q pub_key: %w", v.ID, err)
		}
		if derived := AddressFromPubKey(pub); derived != v.Address {
			return fmt.Errorf("genesis validator %q address %s does not match pub_key address %s", v.ID, v.Address, derived)
		}
		if v.VotingPower == 0 {
			return fmt.Errorf("genesis validator %q voting_power must be > 0", v.ID)
		}
		nextTotal, err := safeAddUint64(totalPower, v.VotingPower)
		if err != nil {
			return fmt.Errorf("genesis total voting power overflow: %w", err)
		}
		totalPower = nextTotal
		if v.Active && !v.Jailed {
			activePower += v.VotingPower
		}
	}

	if totalPower == 0 || activePower == 0 {
		return errors.New("genesis has no active voting power")
	}
	if activePower*100 < totalPower*67 {
		return fmt.Errorf("genesis quorum unreachable: active voting power %d is below 67%% of total %d", activePower, totalPower)
	}
	return nil
}

// ValidateGenesisFile reads and validates a genesis JSON file from disk.
func ValidateGenesisFile(path string) error {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("read genesis file: %w", err)
	}
	var gen GenesisConfig
	if err := json.Unmarshal(raw, &gen); err != nil {
		return fmt.Errorf("parse genesis file: %w", err)
	}
	return ValidateGenesisConfig(gen)
}
