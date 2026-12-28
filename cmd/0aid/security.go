package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

// Milestone 7: first-class defensive security-assurance CLI.

const (
	maxSARIFBytes = 64 << 20
	securityUsage = "usage: 0aid security <sarif-digest|posture|scopes|findings|scope-register|finding-submit|finding-update> [flags]"
)

// SARIFDigestSummary is the hash-only summary of a SARIF 2.1.0 report.
// It deliberately omits result messages, code snippets, and locations.
type SARIFDigestSummary struct {
	ReportDigest   string         `json:"report_digest"`
	ToolName       string         `json:"tool_name"`
	Runs           int            `json:"runs"`
	ResultCount    int            `json:"result_count"`
	SeverityCounts map[string]int `json:"severity_counts"`
}

type sarifLog struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name string `json:"name"`
		} `json:"driver"`
	} `json:"tool"`
	Results []struct {
		Level  string `json:"level"`
		RuleID string `json:"ruleId"`
	} `json:"results"`
	Invocations []json.RawMessage `json:"invocations"`
}

// ComputeSARIFDigest parses SARIF 2.1.0 JSON and returns its SHA-256 digest plus aggregate counts.
func ComputeSARIFDigest(raw []byte) (SARIFDigestSummary, error) {
	sum := sha256.Sum256(raw)
	out := SARIFDigestSummary{
		ReportDigest:   hex.EncodeToString(sum[:]),
		SeverityCounts: map[string]int{"error": 0, "warning": 0, "note": 0, "none": 0},
	}
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return SARIFDigestSummary{}, fmt.Errorf("parse SARIF json: %w", err)
	}
	if v := strings.TrimSpace(doc.Version); v != "2.1.0" {
		return SARIFDigestSummary{}, fmt.Errorf("unsupported SARIF version %q (want 2.1.0)", doc.Version)
	}
	if doc.Runs == nil {
		return SARIFDigestSummary{}, errors.New("SARIF log is missing the runs array")
	}
	out.Runs = len(doc.Runs)
	tools := make([]string, 0, len(doc.Runs))
	seen := map[string]bool{}
	for _, run := range doc.Runs {
		name := strings.TrimSpace(run.Tool.Driver.Name)
		if name != "" && !seen[name] {
			seen[name] = true
			tools = append(tools, name)
		}
		for _, res := range run.Results {
			out.ResultCount++
			level := strings.ToLower(strings.TrimSpace(res.Level))
			if level == "" {
				// SARIF 2.1.0 default result level is "warning".
				level = "warning"
			}
			if _, ok := out.SeverityCounts[level]; !ok {
				return SARIFDigestSummary{}, fmt.Errorf("invalid SARIF result level %q", res.Level)
			}
			out.SeverityCounts[level]++
		}
	}
	out.ToolName = strings.Join(tools, ",")
	return out, nil
}

func runSecurity(args []string) error {
	if len(args) == 0 {
		return errors.New(securityUsage)
	}
	switch args[0] {
	case "sarif-digest":
		fs := flag.NewFlagSet("security sarif-digest", flag.ContinueOnError)
		file := fs.String("file", "", "path to a SARIF 2.1.0 report")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*file) == "" {
			return errors.New("security sarif-digest requires --file")
		}
		f, err := os.Open(filepath.Clean(*file))
		if err != nil {
			return err
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxSARIFBytes+1))
		if err != nil {
			return err
		}
		if len(raw) > maxSARIFBytes {
			return fmt.Errorf("SARIF file exceeds %d bytes", maxSARIFBytes)
		}
		summary, err := ComputeSARIFDigest(raw)
		if err != nil {
			return err
		}
		return printJSON(summary)
	case "posture":
		fs := flag.NewFlagSet("security posture", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var posture chain.SecurityPosture
		if err := rpcGetJSON(*rpc, "/security/posture", &posture); err != nil {
			return err
		}
		return printJSON(posture)
	case "scopes":
		fs := flag.NewFlagSet("security scopes", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		service := fs.String("service", "", "filter by service ID")
		status := fs.String("status", "", "filter by scope status")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		q := url.Values{}
		if s := strings.TrimSpace(*service); s != "" {
			q.Set("service_id", s)
		}
		if s := strings.TrimSpace(*status); s != "" {
			q.Set("status", s)
		}
		return securityGetPrint(*rpc, "/security/scopes", q)
	case "findings":
		fs := flag.NewFlagSet("security findings", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		scope := fs.String("scope", "", "filter by scope ID")
		severity := fs.String("severity", "", "filter by severity")
		status := fs.String("status", "", "filter by finding status")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		q := url.Values{}
		if s := strings.TrimSpace(*scope); s != "" {
			q.Set("scope_id", s)
		}
		if s := strings.TrimSpace(*severity); s != "" {
			q.Set("severity", strings.ToLower(s))
		}
		if s := strings.TrimSpace(*status); s != "" {
			q.Set("status", strings.ToLower(s))
		}
		return securityGetPrint(*rpc, "/security/findings", q)
	case "scope-register", "finding-submit", "finding-update":
		return runSecurityTx(args[0], args[1:])
	default:
		return errors.New(securityUsage)
	}
}

func securityGetPrint(rpc, path string, q url.Values) error {
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var resp map[string]any
	if err := rpcGetJSON(rpc, path, &resp); err != nil {
		return err
	}
	return printJSON(resp)
}

func runSecurityTx(sub string, args []string) error {
	fs := flag.NewFlagSet("security "+sub, flag.ContinueOnError)
	rpc := fs.String("rpc", "", "node RPC base URL to submit tx")
	keyPath := fs.String("key", "", "sender Ed25519 key file path")
	sealedKeyPath := fs.String("sealed-key", "", "sender AES-256-GCM sealed Ed25519 key file path (unsealed in memory)")
	passEnv := fs.String("passphrase-env", "", "environment variable holding --sealed-key decryption passphrase")
	passFile := fs.String("passphrase-file", "", "file path holding --sealed-key decryption passphrase")
	chainID := fs.String("chain-id", "", "chain ID (auto-detected from --rpc)")
	nonceFlag := fs.Int64("nonce", -1, "sender account nonce (-1 auto-fetches from --rpc)")
	fee := fs.Uint64("fee", 0, "transaction fee in base denom")
	priorityFee := fs.Uint64("priority-fee", 0, "optional priority fee tip/burn in base denom")
	produce := fs.Bool("produce", false, "request immediate block commit on RPC submit")
	commit := fs.Bool("commit", false, "alias for --produce")
	out := fs.String("out", "", "optional path to write signed tx json")

	var (
		scopeID      = fs.String("scope-id", "", "security scope ID")
		serviceID    = fs.String("service-id", "", "governed service ID")
		title        = fs.String("title", "", "title")
		targets      = fs.String("targets", "", "comma-separated authorized targets")
		outOfScope   = fs.String("out-of-scope", "", "comma-separated out-of-scope entries")
		rulesDigest  = fs.String("rules-digest", "", "SHA-256 digest of the scope rules")
		maxBounty    = fs.Uint64("max-bounty", 0, "maximum bounty in u0aig")
		findingID    = fs.String("finding-id", "", "security finding ID")
		severity     = fs.String("severity", "", "finding severity (critical|high|medium|low|info)")
		reportDigest = fs.String("report-digest", "", "SHA-256 digest of the off-chain report")
		cwe          = fs.String("cwe", "", "optional CWE identifier")
		cve          = fs.String("cve", "", "optional CVE identifier")
		summary      = fs.String("summary", "", "optional short non-sensitive summary")
		status       = fs.String("status", "", "new finding status (triaged|patched|verified|disputed)")
		patchVersion = fs.String("patch-version", "", "optional patch release version")
		bounty       = fs.Uint64("bounty", 0, "optional bounty payout in u0aig")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	kp, err := loadSigningKeyPair(*keyPath, *sealedKeyPath, *passEnv, *passFile)
	if err != nil {
		return fmt.Errorf("security %s: %w", sub, err)
	}

	var resolvedNonce uint64
	if *nonceFlag >= 0 {
		resolvedNonce = uint64(*nonceFlag)
	} else if strings.TrimSpace(*rpc) != "" {
		var acc chain.Account
		if err := rpcGetJSON(*rpc, "/account?address="+url.QueryEscape(kp.Address), &acc); err != nil {
			return fmt.Errorf("fetch sender nonce from rpc: %w", err)
		}
		resolvedNonce = acc.Nonce
	}
	resolvedChainID := strings.TrimSpace(*chainID)
	if resolvedChainID == "" {
		if strings.TrimSpace(*rpc) != "" {
			var st chain.NodeStatus
			if err := rpcGetJSON(*rpc, "/status", &st); err != nil {
				return fmt.Errorf("fetch chain_id from rpc: %w", err)
			}
			resolvedChainID = st.ChainID
		} else {
			resolvedChainID = chain.DefaultChainID
		}
	}

	var txType string
	var payload any
	switch sub {
	case "scope-register":
		txType = chain.TxTypeRegisterScope
		payload = chain.RegisterScopePayload{
			ScopeID:           *scopeID,
			ServiceID:         *serviceID,
			Title:             *title,
			AuthorizedTargets: splitCSV(*targets),
			OutOfScope:        splitCSV(*outOfScope),
			RulesDigest:       *rulesDigest,
			MaxBountyU0AIG:    *maxBounty,
		}
	case "finding-submit":
		txType = chain.TxTypeSubmitFinding
		payload = chain.SubmitFindingPayload{
			FindingID:    *findingID,
			ScopeID:      *scopeID,
			Severity:     *severity,
			Title:        *title,
			CWE:          *cwe,
			CVE:          *cve,
			ReportDigest: *reportDigest,
			Summary:      *summary,
		}
	case "finding-update":
		txType = chain.TxTypeUpdateFindingStatus
		payload = chain.UpdateFindingStatusPayload{
			FindingID:           *findingID,
			Status:              *status,
			PatchReleaseVersion: *patchVersion,
			BountyU0AIG:         *bounty,
		}
	}

	tx, err := chain.NewSignedTxWithPriorityFee(resolvedChainID, txType, resolvedNonce, *fee, *priorityFee, payload, kp)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*out) != "" {
		raw, err := json.MarshalIndent(tx, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Clean(*out), raw, 0o644); err != nil {
			return err
		}
	}
	if strings.TrimSpace(*rpc) != "" {
		endpoint := "/tx"
		if *produce || *commit {
			endpoint = "/tx?commit=true"
		}
		var resp map[string]any
		if err := rpcPostJSON(*rpc, endpoint, tx, &resp); err != nil {
			return err
		}
		return printJSON(resp)
	}
	return printJSON(tx)
}
