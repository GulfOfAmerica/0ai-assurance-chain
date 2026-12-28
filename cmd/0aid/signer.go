package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runSigner(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid signer <serve> [flags]")
	}
	switch args[0] {
	case "serve":
		return runSignerServe(args[1:])
	default:
		return errors.New("usage: 0aid signer <serve> [flags]")
	}
}

func runSignerServe(args []string) error {
	fs := flag.NewFlagSet("signer serve", flag.ContinueOnError)
	socketPath := fs.String("socket", "", "Unix domain socket path to bind (0600)")
	keyFile := fs.String("key-file", "", "plaintext Ed25519 key JSON file path")
	keyAlias := fs.String("key", "", "alias for --key-file")
	sealedKey := fs.String("sealed-key", "", "AES-256-GCM sealed Ed25519 key JSON file path (unsealed in memory only)")
	passEnv := fs.String("passphrase-env", "", "environment variable holding --sealed-key decryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding --sealed-key decryption passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sock := strings.TrimSpace(*socketPath)
	if sock == "" {
		return errors.New("signer serve requires --socket <path>")
	}
	plain := strings.TrimSpace(*keyFile)
	if plain == "" {
		plain = strings.TrimSpace(*keyAlias)
	}
	kp, err := loadSigningKeyPair(plain, *sealedKey, *passEnv, *passFile)
	if err != nil {
		return err
	}
	srv, err := chain.NewSignerServer(sock, chain.NewLocalSigner(kp))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Serve(ctx, func(readyPath string) {
		fmt.Fprintf(os.Stderr, "0aid signer listening: socket=%s address=%s pub_key=%s backend=%s\n",
			readyPath, kp.Address, kp.PubKeyHex(), chain.SignerBackendExternalUnix)
	})
}

func runTxRotateValidatorKey(args []string) error {
	fs := flag.NewFlagSet("tx rotate-validator-key", flag.ContinueOnError)
	keyPath := fs.String("key", "", "current validator Ed25519 key file path")
	keyFile := fs.String("key-file", "", "alias for --key (current validator Ed25519 key file path)")
	sealedKeyPath := fs.String("sealed-key", "", "current validator AES-256-GCM sealed key file path (unsealed in memory)")
	passEnv := fs.String("passphrase-env", "", "environment variable holding --sealed-key decryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding --sealed-key decryption passphrase")

	newKeyPath := fs.String("new-key", "", "new validator Ed25519 key file path")
	newKeyFile := fs.String("new-key-file", "", "alias for --new-key (new validator Ed25519 key file path)")
	newSealedKeyPath := fs.String("new-sealed-key", "", "new validator AES-256-GCM sealed key file path (unsealed in memory)")
	newPassEnv := fs.String("new-passphrase-env", "", "environment variable holding --new-sealed-key passphrase (defaults to --passphrase-env)")
	newPassFile := fs.String("new-passphrase-file", "", "file path holding --new-sealed-key passphrase (defaults to --passphrase-file)")

	reason := fs.String("reason", "", "optional audit reason for key rotation")
	chainID := fs.String("chain-id", "", "chain ID (auto-detected when --rpc is set)")
	nonceFlag := fs.Int64("nonce", -1, "validator account nonce (-1 auto-fetches from --rpc)")
	fee := fs.Uint64("fee", 0, "transaction fee in base denom")
	priorityFee := fs.Uint64("priority-fee", 0, "optional priority fee tip/burn in base denom")
	rpc := fs.String("rpc", "", "node RPC base URL to submit tx")
	commit := fs.Bool("commit", false, "request immediate block commit on RPC submit")
	out := fs.String("out", "", "optional path to write signed tx json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	oldPlain := strings.TrimSpace(*keyPath)
	if oldPlain == "" {
		oldPlain = strings.TrimSpace(*keyFile)
	}
	oldKP, err := loadSigningKeyPair(oldPlain, *sealedKeyPath, *passEnv, *passFile)
	if err != nil {
		return fmt.Errorf("load current validator key: %w", err)
	}

	newPlain := strings.TrimSpace(*newKeyPath)
	if newPlain == "" {
		newPlain = strings.TrimSpace(*newKeyFile)
	}
	effNewPassEnv := strings.TrimSpace(*newPassEnv)
	effNewPassFile := strings.TrimSpace(*newPassFile)
	if effNewPassEnv == "" && effNewPassFile == "" {
		effNewPassEnv = strings.TrimSpace(*passEnv)
		effNewPassFile = strings.TrimSpace(*passFile)
	}
	newKP, err := loadSigningKeyPair(newPlain, *newSealedKeyPath, effNewPassEnv, effNewPassFile)
	if err != nil {
		return fmt.Errorf("load new validator key: %w", err)
	}

	cid := strings.TrimSpace(*chainID)
	var nonce uint64
	if strings.TrimSpace(*rpc) != "" {
		if cid == "" {
			var st chain.NodeStatus
			if err := rpcGetJSON(*rpc, "/status", &st); err != nil {
				return fmt.Errorf("fetch status for chain_id: %w", err)
			}
			cid = st.ChainID
		}
		if *nonceFlag < 0 {
			var acc chain.Account
			if err := rpcGetJSON(*rpc, "/account?address="+oldKP.Address, &acc); err != nil {
				return fmt.Errorf("fetch sender nonce: %w", err)
			}
			nonce = acc.Nonce
		} else {
			nonce = uint64(*nonceFlag)
		}
	} else {
		if cid == "" {
			cid = chain.DefaultChainID
		}
		if *nonceFlag > 0 {
			nonce = uint64(*nonceFlag)
		}
	}

	proofHex, err := chain.SignValidatorKeyRotationProof(cid, oldKP.Address, oldKP.PubKeyHex(), newKP, nonce)
	if err != nil {
		return fmt.Errorf("sign new_key_proof: %w", err)
	}
	payload := chain.RotateValidatorKeyPayload{
		NewPubKey:   newKP.PubKeyHex(),
		NewKeyProof: proofHex,
		Reason:      strings.TrimSpace(*reason),
	}
	rawPayload, err := chain.CanonicalJSON(payload)
	if err != nil {
		return fmt.Errorf("marshal rotate_validator_key payload: %w", err)
	}
	tx := chain.Transaction{
		ChainID:     cid,
		Type:        chain.TxRotateValidatorKey,
		Nonce:       nonce,
		Fee:         *fee,
		PriorityFee: *priorityFee,
		Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
		Payload:     rawPayload,
	}
	if err := tx.Sign(oldKP); err != nil {
		return fmt.Errorf("sign rotate_validator_key tx: %w", err)
	}

	if strings.TrimSpace(*out) != "" {
		clean := filepath.Clean(*out)
		raw, err := json.MarshalIndent(tx, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(clean, raw, 0o644); err != nil {
			return err
		}
	}
	if strings.TrimSpace(*rpc) != "" {
		path := "/tx"
		if *commit {
			path = "/tx?commit=true"
		}
		var resp map[string]any
		if err := rpcPostJSON(*rpc, path, tx, &resp); err != nil {
			return err
		}
		return printJSON(resp)
	}
	return printJSON(tx)
}
