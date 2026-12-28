package chain

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestValidatorNodeConfigTemplatesAndValidation(t *testing.T) {
	for _, profile := range []string{ProfileDev, ProfileTestnet, ProfileMainnet} {
		cfg, err := DefaultValidatorValidatorNodeConfig(profile)
		if err != nil {
			t.Fatalf("DefaultValidatorValidatorNodeConfig(%s): %v", profile, err)
		}
		if err := ValidateValidatorValidatorNodeConfig(cfg); err != nil {
			t.Fatalf("ValidateValidatorValidatorNodeConfig(%s) failed: %v", profile, err)
		}
		path := filepath.Join(t.TempDir(), profile+".config.json")
		if err := SaveValidatorValidatorNodeConfig(path, cfg); err != nil {
			t.Fatalf("SaveValidatorValidatorNodeConfig(%s): %v", profile, err)
		}
		loaded, err := LoadValidatorValidatorNodeConfig(path)
		if err != nil {
			t.Fatalf("LoadValidatorValidatorNodeConfig(%s): %v", profile, err)
		}
		if loaded.Profile != profile || loaded.Version != ValidatorValidatorNodeConfigVersion {
			t.Fatalf("unexpected loaded config: %+v", loaded)
		}
	}

	if _, err := DefaultValidatorValidatorNodeConfig("staging"); err == nil {
		t.Fatal("expected error for unknown profile")
	}

	// Mainnet guardrails
	mainCfg, _ := DefaultValidatorValidatorNodeConfig(ProfileMainnet)
	badMain := mainCfg
	badMain.SealedKeyPath = ""
	if err := ValidateValidatorValidatorNodeConfig(badMain); err == nil {
		t.Fatal("expected mainnet validation to require sealed_key_path")
	}
	badMain = mainCfg
	badMain.BlockTime = "200ms"
	if err := ValidateValidatorValidatorNodeConfig(badMain); err == nil {
		t.Fatal("expected mainnet validation to reject block_time < 1s")
	}
	badMain = mainCfg
	badMain.RPCAddr = "not-a-host-port"
	if err := ValidateValidatorValidatorNodeConfig(badMain); err == nil {
		t.Fatal("expected validation error for invalid rpc_addr")
	}
}

func TestValidateGenesisConfigAndFile(t *testing.T) {
	val1, _ := GenerateKeyPair("val-1")
	val2, _ := GenerateKeyPair("val-2")
	val3, _ := GenerateKeyPair("val-3")

	validGen := GenesisConfig{
		ChainID:      "0ai-assurance-v2-test",
		BaseDenom:    DefaultBaseDenom,
		DisplayDenom: DefaultDisplayDenom,
		Accounts: []GenesisAccount{
			{Address: TreasuryAddress, Balance: 1_000_000},
			{Address: val1.Address, Balance: 1_000_000},
		},
		Validators: []Validator{
			{ID: "val-1", Moniker: "v1", Address: val1.Address, PubKey: val1.PubKeyHex(), VotingPower: 10, Active: true},
			{ID: "val-2", Moniker: "v2", Address: val2.Address, PubKey: val2.PubKeyHex(), VotingPower: 10, Active: true},
			{ID: "val-3", Moniker: "v3", Address: val3.Address, PubKey: val3.PubKeyHex(), VotingPower: 10, Active: true},
		},
	}
	if err := ValidateGenesisConfig(validGen); err != nil {
		t.Fatalf("expected valid genesis, got %v", err)
	}

	path := filepath.Join(t.TempDir(), "genesis.json")
	raw, _ := json.MarshalIndent(validGen, "", "  ")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateGenesisFile(path); err != nil {
		t.Fatalf("ValidateGenesisFile failed: %v", err)
	}

	// Empty validators rejected
	noVals := validGen
	noVals.Validators = nil
	if err := ValidateGenesisConfig(noVals); err == nil {
		t.Fatal("expected error for empty validators")
	}

	// Mismatched pubkey/address rejected
	badPub := validGen
	badPub.Validators = append([]Validator(nil), validGen.Validators...)
	badPub.Validators[0].PubKey = val2.PubKeyHex()
	if err := ValidateGenesisConfig(badPub); err == nil {
		t.Fatal("expected error for mismatched validator pubkey/address")
	}

	// Quorum unreachable (< 67% active) rejected
	noQuorum := validGen
	noQuorum.Validators = append([]Validator(nil), validGen.Validators...)
	noQuorum.Validators[1].Active = false
	noQuorum.Validators[2].Active = false
	if err := ValidateGenesisConfig(noQuorum); err == nil {
		t.Fatal("expected error when active voting power < 67%")
	}
}
