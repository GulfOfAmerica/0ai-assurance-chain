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

func runFees(args []string) error {
	fs := flag.NewFlagSet("fees", flag.ContinueOnError)
	rpcURL := fs.String("rpc", "http://127.0.0.1:26657", "node HTTP JSON-RPC base URL")
	asJSON := fs.Bool("json", true, "output fee market status as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(*rpcURL), "/") + "/fees"
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(endpoint)
	if err != nil {
		return fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read %s: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s failed (%d): %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var status chain.FeeMarketStatus
	if err := json.Unmarshal(body, &status); err != nil {
		return fmt.Errorf("decode /fees response: %w", err)
	}
	if *asJSON {
		return printJSON(status)
	}
	fmt.Printf("Chain: %s (height %d, denom %s)\n", status.ChainID, status.Height, status.BaseDenom)
	fmt.Printf("  min_base_fee:           %d %s\n", status.MinBaseFee, status.BaseDenom)
	fmt.Printf("  current_base_fee:       %d %s\n", status.CurrentBaseFee, status.BaseDenom)
	fmt.Printf("  suggested_priority_fee: %d %s\n", status.SuggestedPriorityFee, status.BaseDenom)
	fmt.Printf("  mempool_size:           %d\n", status.MempoolSize)
	fmt.Printf("  burn_bps / tip_bps:     %d / %d\n", status.BurnBps, status.ProposerTipBps)
	fmt.Printf("  burned_fees:            %d %s\n", status.BurnedFees, status.BaseDenom)
	return nil
}

func runTxReceipt(args []string) error {
	fs := flag.NewFlagSet("tx receipt", flag.ContinueOnError)
	rpcURL := fs.String("rpc", "http://127.0.0.1:26657", "node HTTP JSON-RPC base URL")
	asJSON := fs.Bool("json", true, "output transaction receipt as JSON")

	var hashArg string
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		hashArg = strings.TrimSpace(args[0])
		parseArgs = args[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		return err
	}
	if hashArg == "" && fs.NArg() > 0 {
		hashArg = strings.TrimSpace(fs.Arg(0))
	}
	if hashArg == "" {
		return errors.New("usage: 0aid tx receipt <tx-hash> --rpc <url> [--json]")
	}

	endpoint := strings.TrimRight(strings.TrimSpace(*rpcURL), "/") + "/txs/" + url.PathEscape(hashArg) + "/receipt"
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(endpoint)
	if err != nil {
		return fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read %s: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s failed (%d): %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var receipt chain.TxReceipt
	if err := json.Unmarshal(body, &receipt); err != nil {
		return fmt.Errorf("decode /txs/<hash>/receipt response: %w", err)
	}
	if *asJSON {
		return printJSON(receipt)
	}
	fmt.Printf("Tx Receipt: %s [%s]\n", receipt.TxHash, receipt.Status)
	fmt.Printf("  block:        #%d (%s) index=%d\n", receipt.BlockHeight, receipt.BlockHash, receipt.TxIndex)
	fmt.Printf("  type / from:  %s / %s (nonce %d)\n", receipt.Type, receipt.From, receipt.Nonce)
	fmt.Printf("  fees:         fee=%d priority_fee=%d burned=%d validator_tip=%d\n",
		receipt.Fee, receipt.PriorityFee, receipt.BurnedFee, receipt.ValidatorTip)
	fmt.Printf("  merkle_root:  %s (%d steps)\n", receipt.MerkleProof.TxMerkleRoot, len(receipt.MerkleProof.Steps))
	fmt.Printf("  events:       %d\n", len(receipt.Events))
	return nil
}
