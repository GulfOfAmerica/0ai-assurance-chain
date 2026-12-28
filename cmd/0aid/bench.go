package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

// Milestone 13: built-in throughput & latency benchmark.

// BenchReport is the structured JSON output of 0aid bench.
type BenchReport struct {
	TxsCommitted   int     `json:"txs_committed"`
	BlocksProduced int     `json:"blocks_produced"`
	BlockSize      int     `json:"block_size"`
	SignMs         float64 `json:"sign_ms"`
	CommitMs       float64 `json:"commit_ms"`
	VerifyMs       float64 `json:"verify_ms"`
	TotalMs        float64 `json:"total_ms"`
	TPS            float64 `json:"tps"`
	AvgBlockMs     float64 `json:"avg_block_ms"`
	Valid          bool    `json:"valid"`
}

func msSince(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}

func roundMs(v float64) float64 {
	return float64(int64(v*1000+0.5)) / 1000
}

func runBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	txs := fs.Int("txs", 100, "number of transfer transactions to sign and commit")
	blockSize := fs.Int("block-size", 25, "transactions committed per block")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *txs <= 0 {
		return errors.New("--txs must be > 0")
	}
	if *blockSize <= 0 {
		return errors.New("--block-size must be > 0")
	}
	report, err := runBenchmark(*txs, *blockSize)
	if err != nil {
		return err
	}
	return printJSON(report)
}

func runBenchmark(txs, blockSize int) (BenchReport, error) {
	totalStart := time.Now()
	report := BenchReport{BlockSize: blockSize}
	home, err := os.MkdirTemp("", "0aid-bench-*")
	if err != nil {
		return report, err
	}
	defer os.RemoveAll(home)

	validator, err := chain.GenerateKeyPair("bench-validator")
	if err != nil {
		return report, err
	}
	sender, err := chain.GenerateKeyPair("bench-sender")
	if err != nil {
		return report, err
	}
	recipient, err := chain.GenerateKeyPair("bench-recipient")
	if err != nil {
		return report, err
	}
	genesis, err := chain.BuildGenesisFromProject("", validator, "bench-validator", "0ai-bench-1", chain.DefaultInitialBalance)
	if err != nil {
		return report, err
	}
	genesis.Accounts = append(genesis.Accounts, chain.GenesisAccount{Address: sender.Address, Balance: chain.DefaultInitialBalance})
	if _, _, _, err := chain.InitStore(home, genesis, validator); err != nil {
		return report, err
	}
	node, err := chain.OpenNode(home)
	if err != nil {
		return report, err
	}

	// Sign all transactions up front.
	signStart := time.Now()
	signed := make([]chain.Transaction, 0, txs)
	for i := 0; i < txs; i++ {
		tx, err := chain.NewSignedTx(genesis.ChainID, chain.TxTypeTransfer, uint64(i), 1, chain.TransferPayload{
			To: recipient.Address, Amount: 1, Memo: fmt.Sprintf("bench-%d", i),
		}, sender)
		if err != nil {
			return report, fmt.Errorf("sign tx %d: %w", i, err)
		}
		signed = append(signed, tx)
	}
	report.SignMs = msSince(signStart)

	commitStart := time.Now()
	for start := 0; start < len(signed); start += blockSize {
		end := start + blockSize
		if end > len(signed) {
			end = len(signed)
		}
		for _, tx := range signed[start:end] {
			if _, err := node.SubmitTx(tx); err != nil {
				return report, fmt.Errorf("submit tx: %w", err)
			}
		}
		block, err := node.ProduceBlock(false)
		if err != nil {
			return report, fmt.Errorf("produce block: %w", err)
		}
		if block == nil {
			return report, errors.New("produce block returned no block")
		}
		if len(block.Transactions) != end-start {
			return report, fmt.Errorf("block %d included %d of %d transactions", block.Header.Height, len(block.Transactions), end-start)
		}
		report.BlocksProduced++
		report.TxsCommitted += len(block.Transactions)
	}
	report.CommitMs = msSince(commitStart)

	verifyStart := time.Now()
	vr, err := chain.VerifyChain(home)
	if err != nil {
		return report, fmt.Errorf("verify chain: %w", err)
	}
	report.VerifyMs = msSince(verifyStart)
	report.Valid = vr != nil && vr.Valid
	report.TotalMs = msSince(totalStart)
	if report.CommitMs > 0 {
		report.TPS = float64(report.TxsCommitted) / (report.CommitMs / 1000.0)
	}
	if report.BlocksProduced > 0 {
		report.AvgBlockMs = report.CommitMs / float64(report.BlocksProduced)
	}
	report.SignMs = roundMs(report.SignMs)
	report.CommitMs = roundMs(report.CommitMs)
	report.VerifyMs = roundMs(report.VerifyMs)
	report.TotalMs = roundMs(report.TotalMs)
	report.TPS = roundMs(report.TPS)
	report.AvgBlockMs = roundMs(report.AvgBlockMs)
	return report, nil
}
