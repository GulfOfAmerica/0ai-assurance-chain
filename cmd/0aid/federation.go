package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

// v3.0.0: Cross-chain BFT light-client assurance proof and multi-chain federation CLI.

const lightClientUsage = "usage: 0aid light-client <proof|verify> [flags]\n" +
	"  0aid light-client proof --rpc http://127.0.0.1:26657 [--height <h>] [--tx-hash <h>] [--attestation-id <id>] [--service-id <id>] [--policy-id <id>] [--out <file>]\n" +
	"  0aid light-client verify <proof.json> [--chain-id <id>] [--trusted-validators <validators.json>]"

const federationUsage = "usage: 0aid federation <chains|proofs> [flags]\n" +
	"  0aid federation chains --rpc http://127.0.0.1:26657\n" +
	"  0aid federation proofs --rpc http://127.0.0.1:26657 [--chain-id <id>]"

func runLightClient(args []string) error {
	if len(args) == 0 {
		return errors.New(lightClientUsage)
	}
	switch args[0] {
	case "proof", "export":
		return runLightClientProof(args[1:])
	case "verify", "verify-crosschain":
		return runLightClientVerify(args[1:])
	default:
		return fmt.Errorf("unknown light-client command %q\n%s", args[0], lightClientUsage)
	}
}

func runFederation(args []string) error {
	if len(args) == 0 {
		return errors.New(federationUsage)
	}
	switch args[0] {
	case "chains":
		return runFederationChains(args[1:])
	case "proofs":
		return runFederationProofs(args[1:])
	default:
		return fmt.Errorf("unknown federation command %q\n%s", args[0], federationUsage)
	}
}

func runLightClientProof(args []string) error {
	fs := flag.NewFlagSet("light-client proof", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	height := fs.Int64("height", -1, "optional finalized block height (default: latest)")
	txHash := fs.String("tx-hash", "", "optional committed transaction hash to include Merkle proof")
	attestationID := fs.String("attestation-id", "", "optional attestation ID to prove")
	serviceID := fs.String("service-id", "", "optional service ID to prove")
	modelID := fs.String("model-id", "", "optional model/service ID alias to prove")
	policyID := fs.String("policy-id", "", "optional policy ID to prove")
	out := fs.String("out", "", "optional output file path to write JSON proof bundle")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	q := url.Values{}
	if *height >= 0 {
		q.Set("height", strconv.FormatInt(*height, 10))
	}
	if v := strings.TrimSpace(*txHash); v != "" {
		q.Set("tx_hash", v)
	}
	if v := strings.TrimSpace(*attestationID); v != "" {
		q.Set("attestation_id", v)
	}
	if v := strings.TrimSpace(*serviceID); v != "" {
		q.Set("service_id", v)
	} else if v := strings.TrimSpace(*modelID); v != "" {
		q.Set("model_id", v)
	}
	if v := strings.TrimSpace(*policyID); v != "" {
		q.Set("policy_id", v)
	}
	path := "/light-client/proof"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	body, status, err := proofGET(base, path)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("light-client proof: RPC returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	var proof chain.LightClientAssuranceProof
	if err := json.Unmarshal(body, &proof); err != nil {
		return fmt.Errorf("decode light-client proof: %w", err)
	}
	pretty, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		return err
	}
	pretty = append(pretty, '\n')
	if outPath := strings.TrimSpace(*out); outPath != "" {
		if err := os.WriteFile(filepath.Clean(outPath), pretty, 0o644); err != nil {
			return err
		}
		return printJSON(map[string]any{
			"written":        filepath.Clean(outPath),
			"proof_id":       proof.ProofID,
			"chain_id":       proof.ChainID,
			"height":         proof.Height,
			"subject_type":   proof.SubjectType,
			"subject_id":     proof.SubjectID,
			"subject_digest": proof.SubjectDigest,
		})
	}
	fmt.Print(string(pretty))
	return nil
}

func runLightClientVerify(args []string) error {
	fs := flag.NewFlagSet("light-client verify", flag.ContinueOnError)
	fileFlag := fs.String("file", "", "proof bundle JSON file path (or pass as positional argument)")
	chainID := fs.String("chain-id", "", "optional expected source chain_id")
	trustedValsPath := fs.String("trusted-validators", "", "optional JSON file of trusted peer validators")
	minQuorumBps := fs.Uint64("min-quorum-bps", 0, "optional minimum quorum in basis points (6667..10000)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	proofPath := strings.TrimSpace(*fileFlag)
	if proofPath == "" && fs.NArg() > 0 {
		proofPath = strings.TrimSpace(fs.Arg(0))
	}
	if proofPath == "" {
		return errors.New("light-client verify requires a proof file path (<proof.json> or --file <proof.json>)")
	}
	var proof chain.LightClientAssuranceProof
	if err := readJSONFile(proofPath, &proof); err != nil {
		return err
	}

	var trusted *chain.FederatedChain
	if strings.TrimSpace(*chainID) != "" || strings.TrimSpace(*trustedValsPath) != "" || *minQuorumBps > 0 {
		trusted = &chain.FederatedChain{
			ChainID:      strings.TrimSpace(*chainID),
			MinQuorumBps: *minQuorumBps,
		}
		if strings.TrimSpace(*trustedValsPath) != "" {
			vals, err := loadFederatedValidatorsFile(*trustedValsPath)
			if err != nil {
				return err
			}
			trusted.Validators = vals
		}
	}

	votedPower, quorumPower, err := chain.VerifyAssuranceProof(proof, trusted)
	if err != nil {
		_ = printJSON(map[string]any{
			"verified": false,
			"error":    err.Error(),
			"chain_id": proof.ChainID,
			"height":   proof.Height,
			"proof_id": proof.ProofID,
		})
		return fmt.Errorf("light-client proof verification failed: %w", err)
	}
	return printJSON(map[string]any{
		"verified":           true,
		"proof_id":           proof.ProofID,
		"chain_id":           proof.ChainID,
		"height":             proof.Height,
		"block_hash":         proof.BlockHash,
		"state_root":         proof.StateRoot,
		"subject_type":       proof.SubjectType,
		"subject_id":         proof.SubjectID,
		"subject_digest":     proof.SubjectDigest,
		"voted_power":        votedPower,
		"quorum_power":       quorumPower,
		"total_voting_power": proof.TotalVotingPower,
		"tx_proof_verified":  proof.TxProof != nil,
	})
}

func runFederationChains(args []string) error {
	fs := flag.NewFlagSet("federation chains", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	body, status, err := proofGET(base, "/federation/chains")
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("federation chains: RPC returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func runFederationProofs(args []string) error {
	fs := flag.NewFlagSet("federation proofs", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	chainID := fs.String("chain-id", "", "optional source chain_id filter")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	path := "/federation/proofs"
	if cid := strings.TrimSpace(*chainID); cid != "" {
		path += "?chain_id=" + url.QueryEscape(cid)
	}
	body, status, err := proofGET(base, path)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("federation proofs: RPC returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

// loadFederatedValidatorsFile reads a JSON validator set from any of:
//   - a raw JSON array of FederatedValidator,
//   - a GET /validators RPC response ({"validators": [...]}),
//   - a LightClientAssuranceProof bundle ({"validator_set": [...]}).
func loadFederatedValidatorsFile(path string) ([]chain.FederatedValidator, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var direct []chain.FederatedValidator
	if err := json.Unmarshal(raw, &direct); err == nil && len(direct) > 0 {
		return direct, nil
	}
	var wrapper struct {
		Validators   []chain.FederatedValidator `json:"validators"`
		ValidatorSet []chain.FederatedValidator `json:"validator_set"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("parse validators file %s: %w", path, err)
	}
	if len(wrapper.Validators) > 0 {
		return wrapper.Validators, nil
	}
	if len(wrapper.ValidatorSet) > 0 {
		return wrapper.ValidatorSet, nil
	}
	return nil, fmt.Errorf("no validators found in %s", path)
}
