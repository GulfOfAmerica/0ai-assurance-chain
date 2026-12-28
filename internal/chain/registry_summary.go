package chain

import (
	"net/http"
	"sort"
)

// AttestationStats summarizes attestation verdicts and appeals for a service.
type AttestationStats struct {
	Total    int `json:"total"`
	Passed   int `json:"passed"`
	Failed   int `json:"failed"`
	Appealed int `json:"appealed"`
}

// ServiceSummary joins a registered service with its releases, attestations, open CVD findings,
// and live compliance policy evaluation.
type ServiceSummary struct {
	ServiceID        string            `json:"service_id"`
	Name             string            `json:"name"`
	Status           string            `json:"status"`
	RepoURL          string            `json:"repo_url,omitempty"`
	ReleasesCount    int               `json:"releases_count"`
	LatestRelease    string            `json:"latest_release,omitempty"`
	Attestations     AttestationStats  `json:"attestations"`
	OpenFindings     int               `json:"open_findings"`
	Compliant        bool              `json:"compliant"`
	PolicyViolations []PolicyViolation `json:"policy_violations"`
}

// BuildRegistrySummary constructs a deterministic summary for every registered service in s.
func BuildRegistrySummary(s *ChainState) []ServiceSummary {
	if s == nil || len(s.Services) == 0 {
		return []ServiceSummary{}
	}

	serviceIDs := make([]string, 0, len(s.Services))
	for id := range s.Services {
		serviceIDs = append(serviceIDs, id)
	}
	sort.Strings(serviceIDs)

	out := make([]ServiceSummary, 0, len(serviceIDs))
	for _, id := range serviceIDs {
		svc := s.Services[id]
		if svc == nil {
			continue
		}

		var releasesCount int
		var latestRel *ReleaseRecord
		for _, rel := range s.Releases {
			if rel == nil || rel.ServiceID != svc.ServiceID {
				continue
			}
			releasesCount++
			if latestRel == nil ||
				rel.ProposedHeight > latestRel.ProposedHeight ||
				(rel.ProposedHeight == latestRel.ProposedHeight && rel.Version > latestRel.Version) {
				latestRel = rel
			}
		}

		var attStats AttestationStats
		for _, att := range s.Attestations {
			if att == nil || att.ServiceID != svc.ServiceID {
				continue
			}
			attStats.Total++
			if att.Verdict == VerdictPass {
				attStats.Passed++
			}
			if att.Verdict == VerdictFail {
				attStats.Failed++
			}
			if att.Status == AttestationStatusAppealed {
				attStats.Appealed++
			}
		}

		openFindings := 0
		for _, f := range s.SecurityFindings {
			if f.ServiceID == svc.ServiceID && findingIsOpen(f.Status) {
				openFindings++
			}
		}

		eval := s.EvaluateServicePolicy(svc.ServiceID)
		violations := eval.Violations
		if violations == nil {
			violations = []PolicyViolation{}
		}

		latestVersion := ""
		if latestRel != nil {
			latestVersion = latestRel.Version
		}

		out = append(out, ServiceSummary{
			ServiceID:        svc.ServiceID,
			Name:             svc.Name,
			Status:           svc.Status,
			RepoURL:          svc.RepoURL,
			ReleasesCount:    releasesCount,
			LatestRelease:    latestVersion,
			Attestations:     attStats,
			OpenFindings:     openFindings,
			Compliant:        eval.Compliant,
			PolicyViolations: violations,
		})
	}
	return out
}

func (n *Node) registerRegistrySummaryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/registry/summary", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		st := n.StateSnapshot()
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"services": BuildRegistrySummary(st),
		})
	})
}
