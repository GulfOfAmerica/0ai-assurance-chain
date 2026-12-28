package main

import (
	"errors"
	"flag"
	"path/filepath"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runKeysDerive(args []string) error {
	fs := flag.NewFlagSet("keys derive", flag.ContinueOnError)
	seedFile := fs.String("seed-file", "", "path to file containing master seed bytes")
	seedEnv := fs.String("seed-env", "", "environment variable containing master seed")
	path := fs.String("path", "", "deterministic derivation path (e.g. m/0ai/val-1)")
	name := fs.String("name", "validator", "key label")
	out := fs.String("out", "", "optional path to write derived keypair JSON (0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*path) == "" {
		return errors.New("keys derive requires --path")
	}
	seed, err := chain.ReadSecretFromEnvOrFile(*seedEnv, *seedFile, "keys derive seed")
	if err != nil {
		return err
	}
	kp, err := chain.DeriveDeterministicKeyPair(seed, *path, *name)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*out) != "" {
		clean := filepath.Clean(*out)
		if err := chain.SaveKeyFile(clean, kp); err != nil {
			return err
		}
		return printJSON(map[string]any{
			"name":       kp.Name,
			"address":    kp.Address,
			"public_key": kp.PubKeyHex(),
			"path":       strings.TrimSpace(*path),
			"key_file":   clean,
		})
	}
	return printJSON(map[string]any{
		"name":       kp.Name,
		"address":    kp.Address,
		"public_key": kp.PubKeyHex(),
		"path":       strings.TrimSpace(*path),
	})
}

func runKeysSeal(args []string) error {
	fs := flag.NewFlagSet("keys seal", flag.ContinueOnError)
	inPath := fs.String("in", "", "input unsealed key JSON file")
	outPath := fs.String("out", "", "output sealed key JSON file (0600)")
	passEnv := fs.String("passphrase-env", "", "environment variable holding encryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding encryption passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*outPath) == "" {
		return errors.New("keys seal requires --in <key.json> --out <sealed.json>")
	}
	passphrase, err := chain.ReadSecretFromEnvOrFile(*passEnv, *passFile, "keys seal passphrase")
	if err != nil {
		return err
	}
	kp, err := chain.LoadKeyFile(*inPath)
	if err != nil {
		return err
	}
	sealed, err := chain.SealKeyPair(kp, passphrase)
	if err != nil {
		return err
	}
	cleanOut := filepath.Clean(*outPath)
	if err := chain.SaveSealedKeyFile(cleanOut, sealed); err != nil {
		return err
	}
	return printJSON(map[string]any{
		"sealed":      true,
		"version":     sealed.Version,
		"kdf":         sealed.KDF,
		"iterations":  sealed.Iterations,
		"cipher":      sealed.Cipher,
		"address":     sealed.Address,
		"pub_key":     sealed.PubKey,
		"sealed_file": cleanOut,
	})
}

func runKeysUnseal(args []string) error {
	fs := flag.NewFlagSet("keys unseal", flag.ContinueOnError)
	inPath := fs.String("in", "", "input sealed key JSON file")
	outPath := fs.String("out", "", "output unsealed key JSON file (0600)")
	passEnv := fs.String("passphrase-env", "", "environment variable holding decryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding decryption passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*outPath) == "" {
		return errors.New("keys unseal requires --in <sealed.json> --out <key.json>")
	}
	passphrase, err := chain.ReadSecretFromEnvOrFile(*passEnv, *passFile, "keys unseal passphrase")
	if err != nil {
		return err
	}
	sf, err := chain.LoadSealedKeyFile(*inPath)
	if err != nil {
		return err
	}
	kp, err := chain.UnsealKeyPair(sf, passphrase)
	if err != nil {
		return err
	}
	cleanOut := filepath.Clean(*outPath)
	if err := chain.SaveKeyFile(cleanOut, kp); err != nil {
		return err
	}
	return printJSON(map[string]any{
		"unsealed":   true,
		"name":       kp.Name,
		"address":    kp.Address,
		"public_key": kp.PubKeyHex(),
		"key_file":   cleanOut,
	})
}
