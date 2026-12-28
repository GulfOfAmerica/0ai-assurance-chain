package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

// Milestone 9: transaction Merkle inclusion proof CLI with optional local light-client verification.

const proofUsage = "usage: 0aid proof tx --rpc http://127.0.0.1:26657 --hash <tx_hash> [--verify]"

const maxProofResponseBytes = 16 << 20

func runProof(args []string) error {
	if len(args) == 0 {
		return errors.New(proofUsage)
	}
	switch args[0] {
	case "tx":
		return runProofTx(args[1:])
	case "export":
		return runLightClientProof(args[1:])
	case "verify-crosschain":
		return runLightClientVerify(args[1:])
	default:
		return fmt.Errorf("unknown proof command %q\n%s", args[0], proofUsage)
	}
}

func proofGET(base, path string) ([]byte, int, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProofResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxProofResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("GET %s response exceeds %d bytes", path, maxProofResponseBytes)
	}
	return body, resp.StatusCode, nil
}

func runProofTx(args []string) error {
	fs := flag.NewFlagSet("proof tx", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	hash := fs.String("hash", "", "committed transaction hash")
	verify := fs.Bool("verify", false, "verify the Merkle path, header hash, and BFT commit locally")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	txHash := strings.TrimSpace(*hash)
	if txHash == "" {
		return errors.New("proof tx requires --hash <tx_hash>")
	}

	body, status, err := proofGET(base, "/proof/tx?hash="+url.QueryEscape(txHash))
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("proof tx: RPC returned HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	var bundle chain.TxProofBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return fmt.Errorf("decode proof bundle: %w", err)
	}
	if !strings.EqualFold(bundle.Proof.TxHash, txHash) {
		return fmt.Errorf("proof tx: RPC returned proof for %s, requested %s", bundle.Proof.TxHash, txHash)
	}

	out := map[string]any{
		"proof":               bundle.Proof,
		"header":              bundle.Header,
		"commit":              bundle.Commit,
		"quorum_voting_power": bundle.QuorumVotingPower,
		"verified":            bundle.Verified,
	}
	if *verify {
		vbody, vstatus, err := proofGET(base, "/validators")
		if err != nil {
			return err
		}
		if vstatus != http.StatusOK {
			return fmt.Errorf("proof tx: GET /validators returned HTTP %d: %s", vstatus, strings.TrimSpace(string(vbody)))
		}
		var vresp struct {
			Validators []chain.Validator `json:"validators"`
		}
		if err := json.Unmarshal(vbody, &vresp); err != nil {
			return fmt.Errorf("decode validators: %w", err)
		}
		if err := chain.VerifyLightClientProof(bundle, vresp.Validators); err != nil {
			out["light_client_verified"] = false
			out["light_client_error"] = err.Error()
			_ = printJSON(out)
			return fmt.Errorf("light-client verification failed: %w", err)
		}
		out["light_client_verified"] = true
		out["commit_verified"] = bundle.Commit != nil
	}
	return printJSON(out)
}
