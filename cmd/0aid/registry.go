package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strings"

	"github.com/0ai-Cyberviser/0ai-assurance-network/internal/chain"
)

func runRegistry(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid registry <list|show> [flags]")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("registry list", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var resp map[string]any
		if err := rpcGetJSON(strings.TrimSpace(*rpc), "/registry/summary", &resp); err != nil {
			return err
		}
		return printJSON(resp)

	case "show":
		fs := flag.NewFlagSet("registry show", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		serviceID := fs.String("service-id", "", "service ID to inspect")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		svcID := strings.TrimSpace(*serviceID)
		if svcID == "" {
			return errors.New("registry show requires --service-id")
		}
		base := strings.TrimSpace(*rpc)
		var summaryResp struct {
			Services []chain.ServiceSummary `json:"services"`
		}
		if err := rpcGetJSON(base, "/registry/summary", &summaryResp); err != nil {
			return err
		}
		var matched *chain.ServiceSummary
		for i := range summaryResp.Services {
			if summaryResp.Services[i].ServiceID == svcID {
				matched = &summaryResp.Services[i]
				break
			}
		}
		if matched == nil {
			return fmt.Errorf("service %q not found", svcID)
		}
		var relResp struct {
			Releases []chain.ReleaseRecord `json:"releases"`
		}
		if err := rpcGetJSON(base, "/registry/releases", &relResp); err != nil {
			return err
		}
		svcReleases := make([]chain.ReleaseRecord, 0)
		for _, r := range relResp.Releases {
			if r.ServiceID == svcID {
				svcReleases = append(svcReleases, r)
			}
		}
		var eval chain.PolicyEvaluation
		if err := rpcGetJSON(base, "/policies/evaluate?service_id="+url.QueryEscape(svcID), &eval); err != nil {
			return err
		}
		return printJSON(map[string]any{
			"summary":           matched,
			"releases":          svcReleases,
			"policy_evaluation": eval,
		})

	default:
		return errors.New("usage: 0aid registry <list|show> [flags]")
	}
}

func runAttestation(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: 0aid attestation <list|verify> [flags]")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("attestation list", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		serviceID := fs.String("service-id", "", "optional filter by service ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var resp struct {
			Attestations []chain.Attestation `json:"attestations"`
		}
		if err := rpcGetJSON(strings.TrimSpace(*rpc), "/attestations", &resp); err != nil {
			return err
		}
		filter := strings.TrimSpace(*serviceID)
		if filter == "" {
			return printJSON(map[string]any{"attestations": resp.Attestations})
		}
		filtered := make([]chain.Attestation, 0)
		for _, a := range resp.Attestations {
			if a.ServiceID == filter {
				filtered = append(filtered, a)
			}
		}
		return printJSON(map[string]any{"service_id": filter, "attestations": filtered})

	case "verify":
		fs := flag.NewFlagSet("attestation verify", flag.ContinueOnError)
		rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC base URL")
		id := fs.String("id", "", "attestation ID to verify")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		attID := strings.TrimSpace(*id)
		if attID == "" {
			return errors.New("attestation verify requires --id")
		}
		base := strings.TrimSpace(*rpc)
		var resp struct {
			Attestations []chain.Attestation `json:"attestations"`
		}
		if err := rpcGetJSON(base, "/attestations", &resp); err != nil {
			return err
		}
		var found *chain.Attestation
		for i := range resp.Attestations {
			if resp.Attestations[i].ID == attID {
				found = &resp.Attestations[i]
				break
			}
		}
		if found == nil {
			return fmt.Errorf("attestation %q not found", attID)
		}
		var status struct {
			Height uint64 `json:"height"`
		}
		if err := rpcGetJSON(base, "/status", &status); err != nil {
			return err
		}
		issues := make([]string, 0)
		if err := chain.ValidateAddress(found.Auditor); err != nil {
			issues = append(issues, "invalid auditor address: "+err.Error())
		}
		if strings.TrimSpace(found.ArtifactDigest) == "" {
			issues = append(issues, "missing artifact_digest")
		}
		if found.Verdict != chain.VerdictPass && found.Verdict != chain.VerdictFail && found.Verdict != chain.VerdictConditional {
			issues = append(issues, fmt.Sprintf("invalid verdict %q", found.Verdict))
		}
		if found.Status == chain.AttestationStatusRevoked {
			issues = append(issues, "attestation has been revoked")
		}
		verified := len(issues) == 0 && found.Status == chain.AttestationStatusFinalized && found.Verdict == chain.VerdictPass
		out := map[string]any{
			"verified":               verified,
			"id":                     found.ID,
			"service_id":             found.ServiceID,
			"release_version":        found.ReleaseVersion,
			"artifact_digest":        found.ArtifactDigest,
			"auditor":                found.Auditor,
			"verdict":                found.Verdict,
			"status":                 found.Status,
			"appeal_deadline_height": found.AppealDeadlineHeight,
			"current_height":         status.Height,
			"issues":                 issues,
		}
		if err := printJSON(out); err != nil {
			return err
		}
		if len(issues) > 0 {
			return fmt.Errorf("attestation %s verification issues: %s", found.ID, strings.Join(issues, "; "))
		}
		return nil

	default:
		return errors.New("usage: 0aid attestation <list|verify> [flags]")
	}
}
