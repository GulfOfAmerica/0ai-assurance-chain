package chain

import (
	"fmt"
	"net/http"
	"strings"
)

// Governance upgrade action types and UpgradePlan lifecycle statuses.
const (
	GovActionScheduleUpgrade = "schedule_upgrade"
	GovActionCancelUpgrade   = "cancel_upgrade"

	UpgradeStatusScheduled = "scheduled"
	UpgradeStatusExecuted  = "executed"
	UpgradeStatusCanceled  = "canceled"
)

// UpgradePlan describes a governance-scheduled coordinated software upgrade.
type UpgradePlan struct {
	Name              string `json:"name"`
	TargetVersion     string `json:"target_version"`
	UpgradeHeight     uint64 `json:"upgrade_height"`
	Info              string `json:"info,omitempty"`
	Checksum          string `json:"checksum,omitempty"`
	ProposalID        uint64 `json:"proposal_id,omitempty"`
	ScheduledAtHeight uint64 `json:"scheduled_at_height"`
	ExecutedAtHeight  uint64 `json:"executed_at_height,omitempty"`
	Status            string `json:"status"`
}

// UpgradeHaltError is returned when the chain has reached a scheduled upgrade_height
// and the running binary version does not match the plan's target_version.
type UpgradeHaltError struct {
	Plan           UpgradePlan
	CurrentHeight  uint64
	CurrentVersion string
}

func (e *UpgradeHaltError) Error() string {
	ver := strings.TrimSpace(e.CurrentVersion)
	if ver == "" {
		ver = "unknown"
	}
	return fmt.Sprintf("upgrade halt required at height %d: plan %q requires version %s (running %s)",
		e.CurrentHeight, e.Plan.Name, e.Plan.TargetVersion, ver)
}

// UpgradePlanResponse is returned by GET /upgrade/plan.
type UpgradePlanResponse struct {
	ChainID         string        `json:"chain_id"`
	CurrentHeight   uint64        `json:"current_height"`
	CurrentVersion  string        `json:"current_version"`
	HaltRequired    bool          `json:"halt_required"`
	BlocksRemaining uint64        `json:"blocks_remaining"`
	ActivePlan      *UpgradePlan  `json:"active_plan,omitempty"`
	History         []UpgradePlan `json:"history"`
}

func cloneUpgradePlan(p *UpgradePlan) *UpgradePlan {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

// normalizeSemver trims whitespace, lowercases, and strips a single leading "v" prefix.
func normalizeSemver(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	s = strings.TrimPrefix(s, "v")
	return s
}

func versionsMatch(running, target string) bool {
	r := normalizeSemver(running)
	t := normalizeSemver(target)
	return r != "" && t != "" && r == t
}

// CompleteActiveUpgrade transitions a scheduled ActiveUpgradePlan to "executed"
// once the chain has reached plan.UpgradeHeight (prevHeight >= plan.UpgradeHeight).
// It is deterministic across block production, proposal evaluation, block commit,
// and offline chain verification. Returns the completed plan if a transition occurred.
func (s *ChainState) CompleteActiveUpgrade(prevHeight uint64) *UpgradePlan {
	if s == nil || s.ActiveUpgradePlan == nil {
		return nil
	}
	plan := s.ActiveUpgradePlan
	if plan.Status != UpgradeStatusScheduled || prevHeight < plan.UpgradeHeight {
		return nil
	}
	completed := *plan
	completed.Status = UpgradeStatusExecuted
	completed.ExecutedAtHeight = prevHeight
	s.UpgradeHistory = append(s.UpgradeHistory, completed)
	s.ActiveUpgradePlan = nil
	return &completed
}

// SetSoftwareVersion overrides the running software version for this Node instance
// (primarily for deterministic upgrade-halt / post-upgrade-resume testing).
// Pass an empty string to revert to GetBuildInfo().
func (n *Node) SetSoftwareVersion(version string) {
	n.mu.Lock()
	n.softwareVersion = strings.TrimSpace(version)
	n.mu.Unlock()
}

// SoftwareVersion returns the node's effective running software version.
func (n *Node) SoftwareVersion() string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.softwareVersionLocked()
}

func (n *Node) softwareVersionLocked() string {
	if strings.TrimSpace(n.softwareVersion) != "" {
		return strings.TrimSpace(n.softwareVersion)
	}
	ver, _ := GetBuildInfo()
	return strings.TrimSpace(ver)
}

// UpgradeHaltRequired reports whether the node must halt block production because
// the chain has reached ActiveUpgradePlan.UpgradeHeight on a non-matching binary version.
func (n *Node) UpgradeHaltRequired() (bool, *UpgradePlan) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.upgradeHaltRequiredLocked()
}

func (n *Node) upgradeHaltRequiredLocked() (bool, *UpgradePlan) {
	if n.state == nil || n.state.ActiveUpgradePlan == nil {
		return false, nil
	}
	plan := n.state.ActiveUpgradePlan
	if plan.Status != UpgradeStatusScheduled || n.state.Height < plan.UpgradeHeight {
		return false, nil
	}
	if versionsMatch(n.softwareVersionLocked(), plan.TargetVersion) {
		return false, nil
	}
	return true, cloneUpgradePlan(plan)
}

// emitUpgradeHaltOnce publishes EventUpgradeHalt at most once per upgrade halt height.
func (n *Node) emitUpgradeHaltOnce(plan UpgradePlan, currentHeight uint64, currentVersion string) {
	n.mu.Lock()
	if n.upgradeHaltEmittedHeight == plan.UpgradeHeight {
		n.mu.Unlock()
		return
	}
	n.upgradeHaltEmittedHeight = plan.UpgradeHeight
	n.mu.Unlock()

	n.publishEvent(EventUpgradeHalt, map[string]any{
		"name":            plan.Name,
		"target_version":  plan.TargetVersion,
		"upgrade_height":  plan.UpgradeHeight,
		"current_height":  currentHeight,
		"current_version": currentVersion,
		"proposal_id":     plan.ProposalID,
	})
}

// UpgradePlanStatus returns the live upgrade plan status snapshot for GET /upgrade/plan.
func (n *Node) UpgradePlanStatus() UpgradePlanResponse {
	n.mu.RLock()
	defer n.mu.RUnlock()

	curVer := n.softwareVersionLocked()
	haltRequired, _ := n.upgradeHaltRequiredLocked()
	active := cloneUpgradePlan(n.state.ActiveUpgradePlan)

	var remaining uint64
	if active != nil && active.Status == UpgradeStatusScheduled && active.UpgradeHeight > n.state.Height {
		remaining = active.UpgradeHeight - n.state.Height
	}

	history := make([]UpgradePlan, len(n.state.UpgradeHistory))
	copy(history, n.state.UpgradeHistory)

	return UpgradePlanResponse{
		ChainID:         n.state.ChainID,
		CurrentHeight:   n.state.Height,
		CurrentVersion:  curVer,
		HaltRequired:    haltRequired,
		BlocksRemaining: remaining,
		ActivePlan:      active,
		History:         history,
	}
}

func (n *Node) registerUpgradeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/upgrade/plan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeRPCJSON(w, http.StatusOK, n.UpgradePlanStatus())
	})
}
