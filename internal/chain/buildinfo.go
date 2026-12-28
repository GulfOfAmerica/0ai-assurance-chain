package chain

import (
	"strings"
	"sync"
)

var (
	buildInfoMu  sync.RWMutex
	buildVersion string
	buildCommit  string
)

// SetBuildInfo records the binary's release version and git commit stamp for /status and Explorer.
func SetBuildInfo(version, commit string) {
	buildInfoMu.Lock()
	buildVersion = strings.TrimSpace(version)
	buildCommit = strings.TrimSpace(commit)
	buildInfoMu.Unlock()
}

// GetBuildInfo returns the configured release version and git commit stamp.
func GetBuildInfo() (version string, commit string) {
	buildInfoMu.RLock()
	version = buildVersion
	commit = buildCommit
	buildInfoMu.RUnlock()
	return version, commit
}
