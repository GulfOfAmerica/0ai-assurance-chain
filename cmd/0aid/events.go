package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

const eventsUsage = "usage: 0aid events watch --rpc http://127.0.0.1:26657 [--limit N]"

func runEvents(args []string) error {
	if len(args) == 0 {
		return errors.New(eventsUsage)
	}
	switch args[0] {
	case "watch":
		return runEventsWatch(args[1:])
	default:
		return fmt.Errorf("unknown events command %q\n%s", args[0], eventsUsage)
	}
}

func runEventsWatch(args []string) error {
	fs := flag.NewFlagSet("events watch", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
	limit := fs.Int("limit", 0, "stop after N events (0 streams until interrupted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit < 0 {
		return errors.New("--limit must be >= 0")
	}
	base := strings.TrimRight(strings.TrimSpace(*rpc), "/")
	if base == "" {
		return errors.New("--rpc is required")
	}
	req, err := http.NewRequest(http.MethodGet, base+"/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("connect events stream: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("events stream returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	reader := bufio.NewReader(resp.Body)
	eventType := "message"
	var dataLines []string
	seen := 0
	enc := json.NewEncoder(os.Stdout)
	flush := func() (bool, error) {
		if len(dataLines) == 0 {
			eventType = "message"
			return false, nil
		}
		data := strings.Join(dataLines, "\n")
		dataLines = nil
		var decoded any
		if err := json.Unmarshal([]byte(data), &decoded); err != nil {
			decoded = data
		}
		line := map[string]any{"event": eventType, "data": decoded}
		eventType = "message"
		if err := enc.Encode(line); err != nil {
			return false, err
		}
		seen++
		return *limit > 0 && seen >= *limit, nil
	}
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
				done, ferr := flush()
				if ferr != nil {
					return ferr
				}
				if done {
					return nil
				}
			case strings.HasPrefix(line, ":"):
				// comment / keepalive
			case strings.HasPrefix(line, "event:"):
				eventType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				dataLines = append(dataLines, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				_, ferr := flush()
				return ferr
			}
			return err
		}
	}
}
