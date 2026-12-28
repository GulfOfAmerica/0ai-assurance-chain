package chain

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildInfoInNodeStatus(t *testing.T) {
	home := filepath.Join(t.TempDir(), "node")
	kp, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	gen, err := BuildGenesisFromProject("", kp, "val-1", "", DefaultInitialBalance)
	if err != nil {
		t.Fatalf("BuildGenesisFromProject: %v", err)
	}
	if _, _, _, err := InitStore(home, gen, kp); err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatalf("OpenNode: %v", err)
	}

	origVer, origCommit := GetBuildInfo()
	t.Cleanup(func() { SetBuildInfo(origVer, origCommit) })

	SetBuildInfo("", "")
	stEmpty, err := node.Status()
	if err != nil {
		t.Fatalf("Status(empty): %v", err)
	}
	rawEmpty, err := json.Marshal(stEmpty)
	if err != nil {
		t.Fatalf("marshal empty status: %v", err)
	}
	if strings.Contains(string(rawEmpty), `"version"`) || strings.Contains(string(rawEmpty), `"commit"`) {
		t.Fatalf("expected version/commit omitted when unset, got %s", string(rawEmpty))
	}

	SetBuildInfo("v2.1.0", "1234567890ab")
	stStamped, err := node.Status()
	if err != nil {
		t.Fatalf("Status(stamped): %v", err)
	}
	if stStamped.Version != "v2.1.0" || stStamped.Commit != "1234567890ab" {
		t.Fatalf("unexpected build info in status: %+v", stStamped)
	}
}

func TestInitGenesisNetworkDeterministicAndValid(t *testing.T) {
	seed := []byte("0ai-v2.1.0-deterministic-master-seed-32bytes!")
	dirA := filepath.Join(t.TempDir(), "net-a")
	dirB := filepath.Join(t.TempDir(), "net-b")

	mA, err := InitGenesisNetwork(GenesisInitOptions{
		ChainID:    "0ai-det-1",
		Validators: 4,
		Profile:    ProfileTestnet,
		OutDir:     dirA,
		Seed:       seed,
	})
	if err != nil {
		t.Fatalf("InitGenesisNetwork A: %v", err)
	}
	mB, err := InitGenesisNetwork(GenesisInitOptions{
		ChainID:    "0ai-det-1",
		Validators: 4,
		Profile:    ProfileTestnet,
		OutDir:     dirB,
		Seed:       seed,
	})
	if err != nil {
		t.Fatalf("InitGenesisNetwork B: %v", err)
	}

	if !mA.Deterministic || !mB.Deterministic {
		t.Fatalf("expected deterministic=true")
	}
	if mA.GenesisHash != mB.GenesisHash || mA.StateRoot != mB.StateRoot {
		t.Fatalf("deterministic genesis mismatch: hash %s vs %s, root %s vs %s", mA.GenesisHash, mB.GenesisHash, mA.StateRoot, mB.StateRoot)
	}
	if len(mA.Validators) != 4 {
		t.Fatalf("expected 4 validators, got %d", len(mA.Validators))
	}
	if err := ValidateGenesisFile(mA.GenesisFile); err != nil {
		t.Fatalf("ValidateGenesisFile failed: %v", err)
	}

	seenRPC := make(map[string]bool)
	seenP2P := make(map[string]bool)
	for i := range mA.Validators {
		if mA.Validators[i].Address != mB.Validators[i].Address || mA.Validators[i].PubKey != mB.Validators[i].PubKey {
			t.Fatalf("validator %d key mismatch across deterministic runs", i+1)
		}
		if seenRPC[mA.Validators[i].RPCAddr] {
			t.Fatalf("duplicate rpc_addr %s", mA.Validators[i].RPCAddr)
		}
		seenRPC[mA.Validators[i].RPCAddr] = true
		if seenP2P[mA.Validators[i].P2PListen] {
			t.Fatalf("duplicate p2p_listen %s", mA.Validators[i].P2PListen)
		}
		seenP2P[mA.Validators[i].P2PListen] = true
		if len(mA.Validators[i].Peers) != 3 {
			t.Fatalf("expected 3 peers for val-%d, got %d", i+1, len(mA.Validators[i].Peers))
		}
		cfg, err := LoadValidatorValidatorNodeConfig(mA.Validators[i].ConfigFile)
		if err != nil {
			t.Fatalf("LoadValidatorValidatorNodeConfig val-%d: %v", i+1, err)
		}
		if cfg.ChainID != "0ai-det-1" || cfg.Profile != ProfileTestnet {
			t.Fatalf("unexpected validator config: %+v", cfg)
		}
	}
}

func TestInitGenesisNetworkSealedKeysAndInMemoryBoot(t *testing.T) {
	pass := []byte("super-strong-v2.1-passphrase")
	outDir := filepath.Join(t.TempDir(), "sealed-net")

	manifest, err := InitGenesisNetwork(GenesisInitOptions{
		ChainID:        "0ai-sealed-1",
		Validators:     3,
		Profile:        ProfileMainnet,
		OutDir:         outDir,
		Seed:           []byte("sealed-mainnet-seed-material-0123456789"),
		SealPassphrase: pass,
	})
	if err != nil {
		t.Fatalf("InitGenesisNetwork sealed: %v", err)
	}
	if !manifest.SealedKeys {
		t.Fatalf("expected sealed_keys=true")
	}
	if err := ValidateGenesisFile(manifest.GenesisFile); err != nil {
		t.Fatalf("ValidateGenesisFile: %v", err)
	}

	val1 := manifest.Validators[0]
	if !val1.Sealed {
		t.Fatalf("expected val1.Sealed=true")
	}
	// Plaintext node_key.json must NOT exist!
	plainKeyPath := filepath.Join(val1.Home, "node_key.json")
	if _, err := os.Stat(plainKeyPath); !os.IsNotExist(err) {
		t.Fatalf("expected no plaintext node_key.json at %s, stat err=%v", plainKeyPath, err)
	}
	info, err := os.Stat(val1.KeyFile)
	if err != nil {
		t.Fatalf("stat sealed key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on sealed key, got %o", info.Mode().Perm())
	}

	sf, err := LoadSealedKeyFile(val1.KeyFile)
	if err != nil {
		t.Fatalf("LoadSealedKeyFile: %v", err)
	}
	kp, err := UnsealKeyPair(sf, pass)
	if err != nil {
		t.Fatalf("UnsealKeyPair: %v", err)
	}
	if kp.Address != val1.Address {
		t.Fatalf("unsealed address %s != manifest address %s", kp.Address, val1.Address)
	}

	node, err := OpenNodeWithKey(val1.Home, &kp)
	if err != nil {
		t.Fatalf("OpenNodeWithKey: %v", err)
	}
	st, err := node.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Proposer != val1.Address || st.ChainID != "0ai-sealed-1" {
		t.Fatalf("unexpected node status after sealed boot: %+v", st)
	}
	// Still no plaintext node_key.json on disk.
	if _, err := os.Stat(plainKeyPath); !os.IsNotExist(err) {
		t.Fatalf("plaintext node_key.json appeared after boot: %v", err)
	}
}

func TestExternalAuditBundleEd25519SigningAndVerification(t *testing.T) {
	home := filepath.Join(t.TempDir(), "audit-node")
	valKP, err := GenerateKeyPair("val-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair val: %v", err)
	}
	gen, err := BuildGenesisFromProject("", valKP, "val-1", "", DefaultInitialBalance)
	if err != nil {
		t.Fatalf("BuildGenesisFromProject: %v", err)
	}
	if _, _, _, err := InitStore(home, gen, valKP); err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	node, err := OpenNode(home)
	if err != nil {
		t.Fatalf("OpenNode: %v", err)
	}

	bundle, err := BuildExternalAuditBundle(node)
	if err != nil {
		t.Fatalf("BuildExternalAuditBundle: %v", err)
	}
	origHash := bundle.BundleHash

	// 1. Unsigned bundle still passes standard verification.
	if err := VerifyExternalAuditBundle(bundle); err != nil {
		t.Fatalf("unsigned bundle should pass VerifyExternalAuditBundle: %v", err)
	}
	if err := VerifyExternalAuditBundleWithAuditor(bundle, ""); err != nil {
		t.Fatalf("unsigned bundle should pass VerifyExternalAuditBundleWithAuditor empty: %v", err)
	}

	auditorKP, err := GenerateKeyPair("ext-auditor")
	if err != nil {
		t.Fatalf("GenerateKeyPair auditor: %v", err)
	}
	otherKP, err := GenerateKeyPair("other-auditor")
	if err != nil {
		t.Fatalf("GenerateKeyPair other: %v", err)
	}

	// Unsigned bundle fails when an expected auditor is required.
	if err := VerifyExternalAuditBundleWithAuditor(bundle, auditorKP.Address); err == nil {
		t.Fatalf("expected error when unsigned bundle checked against expected auditor")
	}

	// 2. Sign bundle and verify bundle_hash is unchanged.
	if err := SignExternalAuditBundle(&bundle, &auditorKP); err != nil {
		t.Fatalf("SignExternalAuditBundle: %v", err)
	}
	if bundle.BundleHash != origHash {
		t.Fatalf("signing mutated bundle_hash: got %s, want %s", bundle.BundleHash, origHash)
	}
	if err := VerifyExternalAuditBundle(bundle); err != nil {
		t.Fatalf("signed bundle failed VerifyExternalAuditBundle: %v", err)
	}
	if err := VerifyExternalAuditBundleWithAuditor(bundle, auditorKP.Address); err != nil {
		t.Fatalf("signed bundle failed VerifyExternalAuditBundleWithAuditor: %v", err)
	}

	// 3. Wrong expected auditor fails.
	if err := VerifyExternalAuditBundleWithAuditor(bundle, otherKP.Address); err == nil {
		t.Fatalf("expected error for wrong expected auditor")
	}

	// 4. Tampered signature fails.
	badSig := bundle
	if strings.HasPrefix(badSig.AuditorSignature, "00") {
		badSig.AuditorSignature = "ff" + badSig.AuditorSignature[2:]
	} else {
		badSig.AuditorSignature = "00" + badSig.AuditorSignature[2:]
	}
	if err := VerifyExternalAuditBundle(badSig); err == nil {
		t.Fatalf("expected tampered auditor_signature to fail")
	}

	// 5. Mismatched pubkey/address fails.
	badAddr := bundle
	badAddr.AuditorAddress = otherKP.Address
	if err := VerifyExternalAuditBundle(badAddr); err == nil {
		t.Fatalf("expected mismatched auditor_address to fail")
	}

	// 6. Incomplete auditor fields fail.
	partial := bundle
	partial.AuditorSignature = ""
	if err := VerifyExternalAuditBundle(partial); err == nil {
		t.Fatalf("expected incomplete auditor fields to fail")
	}

	// 7. Sealed-key round-trip signing.
	pass := []byte("auditor-seal-passphrase-2026")
	sealed, err := SealKeyPair(auditorKP, pass)
	if err != nil {
		t.Fatalf("SealKeyPair: %v", err)
	}
	unsealed, err := UnsealKeyPair(sealed, pass)
	if err != nil {
		t.Fatalf("UnsealKeyPair: %v", err)
	}
	bundle2, err := BuildExternalAuditBundle(node)
	if err != nil {
		t.Fatalf("BuildExternalAuditBundle 2: %v", err)
	}
	if err := SignExternalAuditBundle(&bundle2, &unsealed); err != nil {
		t.Fatalf("SignExternalAuditBundle sealed: %v", err)
	}
	if err := VerifyExternalAuditBundleWithAuditor(bundle2, auditorKP.Address); err != nil {
		t.Fatalf("VerifyExternalAuditBundleWithAuditor sealed: %v", err)
	}
}
