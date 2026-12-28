package main

import (
	"encoding/json"
	"testing"
)

func TestBenchCLI(t *testing.T) {
	stdout, err := captureSecurityStdout(t, func() error {
		return run([]string{"bench", "--txs", "10", "--block-size", "5"})
	})
	if err != nil {
		t.Fatalf("bench: %v (%s)", err, stdout)
	}
	var rep BenchReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("decode bench report: %v (%s)", err, stdout)
	}
	if rep.TxsCommitted != 10 || rep.BlocksProduced != 2 || rep.BlockSize != 5 || !rep.Valid {
		t.Fatalf("unexpected bench report %+v", rep)
	}
	if rep.TotalMs <= 0 || rep.TPS <= 0 {
		t.Fatalf("bench timings must be positive: %+v", rep)
	}

	stdout, err = captureSecurityStdout(t, func() error {
		return run([]string{"bench", "--txs", "7", "--block-size", "3"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil || rep.TxsCommitted != 7 || rep.BlocksProduced != 3 || !rep.Valid {
		t.Fatalf("partial final batch: %v %+v", err, rep)
	}
	if err := run([]string{"bench", "--txs", "0"}); err == nil {
		t.Fatal("--txs 0 must error")
	}
	if err := run([]string{"bench", "--block-size", "-1"}); err == nil {
		t.Fatal("negative --block-size must error")
	}
}
