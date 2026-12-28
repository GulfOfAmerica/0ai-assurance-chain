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

	// NodeRole constants control whether a node participates in BFT consensus or acts as a sentry/full relay.
	NodeRoleValidator = "validator"
	NodeRoleSentry    = "sentry"
	NodeRoleFull      = "full"
)

// NormalizeNodeRole validates and normalizes a node role string (empty defaults to "validator").
func NormalizeNodeRole(raw string) (string, error) {
	role := strings.ToLower(strings.TrimSpace(raw))
	if role == "" {
		return NodeRoleValidator, nil
	}
	switch role {
	case NodeRoleValidator, NodeRoleSentry, NodeRoleFull:
		return role, nil
	default:
		return "", fmt.Errorf("invalid node role %q (expected validator, sentry, or full)", raw)
	}
}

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
	Home                   string   `json:"home,omitempty"`
	WebhooksConfig         string   `json:"webhooks_config,omitempty"`
	SealedKeyPath          string   `json:"sealed_key_path,omitempty"`
	SealedKeyFile          string   `json:"sealed_key_file,omitempty"`
	SignerSocket           string   `json:"signer_socket,omitempty"`
	Role                   string   `json:"role,omitempty"`
	PrivatePeers           []string `json:"private_peers,omitempty"`
	DisablePEX             bool     `json:"disable_pex,omitempty"`
}

// EffectiveSealedKeyPath returns the configured sealed key path from either sealed_key_file or sealed_key_path.
func (c ValidatorNodeConfig) EffectiveSealedKeyPath() string {
	if s := strings.TrimSpace(c.SealedKeyFile); s != "" {
		return s
	}
	return strings.TrimSpace(c.SealedKeyPath)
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
	if _, err := NormalizeNodeRole(cfg.Role); err != nil {
		return err
	}
	for i, peer := range cfg.Peers {
		if err := validateHTTPURL(fmt.Sprintf("peers[%d]", i), peer); err != nil {
			return err
		}
	}
	for i, peer := range cfg.PrivatePeers {
		if err := validateHTTPURL(fmt.Sprintf("private_peers[%d]", i), peer); err != nil {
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
		role, _ := NormalizeNodeRole(cfg.Role)
		if role == NodeRoleValidator && cfg.EffectiveSealedKeyPath() == "" && strings.TrimSpace(cfg.SignerSocket) == "" {
			return errors.New("mainnet profile requires sealed_key_path, sealed_key_file, or signer_socket")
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

// DeterministicGenesisTime is used when initializing a deterministic genesis network without an explicit timestamp.
const DeterministicGenesisTime = "2026-01-01T00:00:00Z"

// GenesisInitOptions configures one-command multi-validator network initialization.
type GenesisInitOptions struct {
	ChainID         string
	Validators      int
	Profile         string
	OutDir          string
	BaseRPCPort     int
	BaseP2PPort     int
	BaseMetricsPort int
	InitialBalance  uint64
	GenesisTime     string
	Seed            []byte
	SealPassphrase  []byte
}

// GenesisInitValidatorSpec describes a single initialized validator in a genesis network manifest.
type GenesisInitValidatorSpec struct {
	ID            string   `json:"id"`
	Moniker       string   `json:"moniker"`
	Address       string   `json:"address"`
	PubKey        string   `json:"pub_key"`
	VotingPower   uint64   `json:"voting_power"`
	Home          string   `json:"home"`
	ConfigFile    string   `json:"config_file"`
	KeyFile       string   `json:"key_file"`
	Sealed        bool     `json:"sealed"`
	RPCAddr       string   `json:"rpc_addr"`
	P2PListen     string   `json:"p2p_listen"`
	P2PURL        string   `json:"p2p_url"`
	MetricsListen string   `json:"metrics_listen"`
	Peers         []string `json:"peers"`
}

// GenesisInitManifest is the summary manifest written to <out-dir>/manifest.json by InitGenesisNetwork.
type GenesisInitManifest struct {
	SchemaVersion     string                     `json:"schema_version"`
	ChainID           string                     `json:"chain_id"`
	Profile           string                     `json:"profile"`
	BaseDenom         string                     `json:"base_denom"`
	GenesisTime       string                     `json:"genesis_time"`
	GenesisFile       string                     `json:"genesis_file"`
	GenesisHash       string                     `json:"genesis_hash"`
	StateRoot         string                     `json:"state_root"`
	Deterministic     bool                       `json:"deterministic"`
	SealedKeys        bool                       `json:"sealed_keys"`
	TotalVotingPower  uint64                     `json:"total_voting_power"`
	QuorumVotingPower uint64                     `json:"quorum_voting_power"`
	Validators        []GenesisInitValidatorSpec `json:"validators"`
}

// InitGenesisNetwork creates a validated multi-validator genesis.json, per-validator home directories
// with shared block 0, keys (plaintext or AES-256-GCM sealed), pre-wired v2.0 validator.json configs,
// and a summary manifest.json.
func InitGenesisNetwork(opts GenesisInitOptions) (GenesisInitManifest, error) {
	if strings.TrimSpace(opts.OutDir) == "" {
		return GenesisInitManifest{}, errors.New("out_dir is required")
	}
	if opts.Validators < 1 || opts.Validators > 21 {
		return GenesisInitManifest{}, errors.New("validators must be between 1 and 21")
	}
	profile := strings.ToLower(strings.TrimSpace(opts.Profile))
	if profile == "" {
		profile = ProfileTestnet
	}
	templateCfg, err := DefaultValidatorValidatorNodeConfig(profile)
	if err != nil {
		return GenesisInitManifest{}, err
	}

	chainID := strings.TrimSpace(opts.ChainID)
	if chainID == "" {
		chainID = templateCfg.ChainID
	}
	baseRPC := opts.BaseRPCPort
	if baseRPC <= 0 {
		baseRPC = 26657
	}
	baseP2P := opts.BaseP2PPort
	if baseP2P <= 0 {
		baseP2P = 26656
	}
	baseMetrics := opts.BaseMetricsPort
	if baseMetrics <= 0 {
		baseMetrics = 26660
	}
	initialBalance := opts.InitialBalance
	if initialBalance == 0 {
		initialBalance = DefaultInitialBalance
	}

	deterministic := len(opts.Seed) > 0
	sealedKeys := len(opts.SealPassphrase) > 0

	genesisTime := strings.TrimSpace(opts.GenesisTime)
	if genesisTime == "" {
		if deterministic {
			genesisTime = DeterministicGenesisTime
		} else {
			genesisTime = time.Now().UTC().Format(time.RFC3339)
		}
	} else if _, err := time.Parse(time.RFC3339, genesisTime); err != nil {
		return GenesisInitManifest{}, fmt.Errorf("invalid genesis_time %q (expected RFC3339): %w", genesisTime, err)
	}

	cleanOut := filepath.Clean(opts.OutDir)
	if err := os.MkdirAll(cleanOut, 0o755); err != nil {
		return GenesisInitManifest{}, fmt.Errorf("create output directory: %w", err)
	}

	keys := make([]KeyPair, opts.Validators)
	validators := make([]Validator, opts.Validators)
	accounts := make([]GenesisAccount, 0, opts.Validators+1)
	accounts = append(accounts, GenesisAccount{
		Address: TreasuryAddress,
		Balance: 100_000_000_000,
	})

	var totalPower uint64
	for i := 0; i < opts.Validators; i++ {
		id := fmt.Sprintf("val-%d", i+1)
		moniker := fmt.Sprintf("validator-%d", i+1)
		var kp KeyPair
		if deterministic {
			path := fmt.Sprintf("m/0ai/%s/validator/%d", chainID, i+1)
			kp, err = DeriveDeterministicKeyPair(opts.Seed, path, moniker)
		} else {
			kp, err = GenerateKeyPair(moniker)
		}
		if err != nil {
			return GenesisInitManifest{}, fmt.Errorf("create key for %s: %w", id, err)
		}
		keys[i] = kp
		power := uint64(10)
		totalPower += power

		validators[i] = Validator{
			ID:          id,
			Moniker:     moniker,
			Address:     kp.Address,
			PubKey:      kp.PubKeyHex(),
			VotingPower: power,
			SelfBond:    DefaultMinSelfBond,
			Active:      true,
		}
		accounts = append(accounts, GenesisAccount{
			Address: kp.Address,
			Balance: initialBalance,
		})
	}

	genesis := GenesisConfig{
		ChainID:        chainID,
		GenesisTime:    genesisTime,
		BaseDenom:      DefaultBaseDenom,
		DisplayDenom:   DefaultDisplayDenom,
		ProposalBond:   DefaultProposalBond,
		MinSelfBond:    DefaultMinSelfBond,
		MinAuditorBond: DefaultMinAuditorBond,
		Accounts:       accounts,
		Validators:     validators,
	}
	if err := ValidateGenesisConfig(genesis); err != nil {
		return GenesisInitManifest{}, fmt.Errorf("generated genesis failed validation: %w", err)
	}

	genesisFile := filepath.Join(cleanOut, genesisFileName)
	if err := writeJSONAtomic(genesisFile, genesis, 0o644); err != nil {
		return GenesisInitManifest{}, fmt.Errorf("write root genesis.json: %w", err)
	}

	state, err := NewStateFromGenesis(genesis)
	if err != nil {
		return GenesisInitManifest{}, err
	}
	stateRoot, err := state.StateRoot()
	if err != nil {
		return GenesisInitManifest{}, err
	}
	genesisBlock := Block{
		Header: BlockHeader{
			Height:    0,
			ChainID:   genesis.ChainID,
			Timestamp: genesis.GenesisTime,
			PrevHash:  ZeroHash,
			StateRoot: stateRoot,
		},
		Transactions: []Transaction{},
	}
	if err := genesisBlock.Sign(keys[0]); err != nil {
		return GenesisInitManifest{}, fmt.Errorf("sign shared genesis block: %w", err)
	}

	p2pURLs := make([]string, opts.Validators)
	for i := 0; i < opts.Validators; i++ {
		p2pURLs[i] = fmt.Sprintf("http://127.0.0.1:%d", baseP2P+i*1000)
	}

	specs := make([]GenesisInitValidatorSpec, opts.Validators)
	for i := 0; i < opts.Validators; i++ {
		v := validators[i]
		valHome := filepath.Join(cleanOut, v.ID)
		rpcAddr := fmt.Sprintf("127.0.0.1:%d", baseRPC+i*1000)
		p2pListen := fmt.Sprintf("127.0.0.1:%d", baseP2P+i*1000)
		metricsListen := fmt.Sprintf("127.0.0.1:%d", baseMetrics+i*1000)
		peers := make([]string, 0, opts.Validators-1)
		for j, u := range p2pURLs {
			if j != i {
				peers = append(peers, u)
			}
		}

		var keyFile string
		if sealedKeys {
			sealed, err := SealKeyPair(keys[i], opts.SealPassphrase)
			if err != nil {
				return GenesisInitManifest{}, fmt.Errorf("seal key for %s: %w", v.ID, err)
			}
			_, _, keyFile, err = InitStoreWithGenesisBlockSealed(valHome, genesis, genesisBlock, sealed)
			if err != nil {
				return GenesisInitManifest{}, fmt.Errorf("init sealed store for %s: %w", v.ID, err)
			}
		} else {
			st, _, err := InitStoreWithGenesisBlock(valHome, genesis, genesisBlock, keys[i])
			if err != nil {
				return GenesisInitManifest{}, fmt.Errorf("init store for %s: %w", v.ID, err)
			}
			keyFile = st.NodeKeyPath()
		}

		nodeCfg := templateCfg
		nodeCfg.ChainID = chainID
		nodeCfg.Home = valHome
		nodeCfg.RPCAddr = rpcAddr
		nodeCfg.P2PListen = p2pListen
		nodeCfg.P2PURL = p2pURLs[i]
		nodeCfg.MetricsListen = metricsListen
		nodeCfg.Peers = peers
		if sealedKeys {
			nodeCfg.SealedKeyPath = "node_key.sealed.json"
			nodeCfg.SealedKeyFile = "node_key.sealed.json"
		}
		configFile := filepath.Join(valHome, "validator.json")
		if err := SaveValidatorValidatorNodeConfig(configFile, nodeCfg); err != nil {
			return GenesisInitManifest{}, fmt.Errorf("write validator config for %s: %w", v.ID, err)
		}

		specs[i] = GenesisInitValidatorSpec{
			ID:            v.ID,
			Moniker:       v.Moniker,
			Address:       v.Address,
			PubKey:        v.PubKey,
			VotingPower:   v.VotingPower,
			Home:          valHome,
			ConfigFile:    configFile,
			KeyFile:       keyFile,
			Sealed:        sealedKeys,
			RPCAddr:       rpcAddr,
			P2PListen:     p2pListen,
			P2PURL:        p2pURLs[i],
			MetricsListen: metricsListen,
			Peers:         peers,
		}
	}

	manifest := GenesisInitManifest{
		SchemaVersion:     ValidatorValidatorNodeConfigVersion,
		ChainID:           chainID,
		Profile:           profile,
		BaseDenom:         genesis.BaseDenom,
		GenesisTime:       genesisTime,
		GenesisFile:       genesisFile,
		GenesisHash:       genesisBlock.Hash,
		StateRoot:         stateRoot,
		Deterministic:     deterministic,
		SealedKeys:        sealedKeys,
		TotalVotingPower:  totalPower,
		QuorumVotingPower: QuorumVotingPower(totalPower),
		Validators:        specs,
	}
	manifestPath := filepath.Join(cleanOut, "manifest.json")
	if err := writeJSONAtomic(manifestPath, manifest, 0o644); err != nil {
		return GenesisInitManifest{}, fmt.Errorf("write manifest.json: %w", err)
	}
	return manifest, nil
}
