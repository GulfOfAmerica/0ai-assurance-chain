package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runP2P(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid p2p <peers> [flags]")
	}
	switch args[0] {
	case "peers":
		fs := flag.NewFlagSet("p2p peers", flag.ContinueOnError)
		rpcURL := fs.String("rpc", "http://127.0.0.1:26657", "node HTTP JSON-RPC base URL")
		asJSON := fs.Bool("json", true, "output peer book as JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		endpoint := strings.TrimRight(strings.TrimSpace(*rpcURL), "/") + "/p2p/peers"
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
		var book chain.PeerBookSnapshot
		if err := json.Unmarshal(body, &book); err != nil {
			return fmt.Errorf("decode /p2p/peers response: %w", err)
		}
		if *asJSON {
			return printJSON(book)
		}
		fmt.Printf("Self: %s (connected: %d, configured: %d, discovered: %d)\n",
			book.Self, book.ConnectedCount, len(book.ConfiguredPeers), len(book.DiscoveredPeers))
		for _, p := range book.Peers {
			status := "disconnected"
			if p.Connected {
				status = "connected"
			}
			fmt.Printf("  - %s [%s] %s height=%d last_seen=%s\n", p.P2PURL, p.Source, status, p.Height, p.LastSeen)
		}
		return nil
	default:
		return errors.New("usage: 0aid p2p <peers> [flags]")
	}
}
