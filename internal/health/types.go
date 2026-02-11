package health

import "time"

// Classification represents the health status of a dependency.
type Classification string

const (
	ClassArchived Classification = "ARCHIVED"
	ClassStale    Classification = "STALE"
	ClassWarning  Classification = "WARNING"
	ClassHealthy  Classification = "HEALTHY"
	ClassUnknown  Classification = "UNKNOWN"
)

// ClassificationOrder returns a numeric value for sorting (higher = more concerning).
func ClassificationOrder(c Classification) int {
	switch c {
	case ClassArchived:
		return 4
	case ClassStale:
		return 3
	case ClassWarning:
		return 2
	case ClassUnknown:
		return 1
	case ClassHealthy:
		return 0
	default:
		return -1
	}
}

// RepoHost represents the hosting platform for a repository.
type RepoHost string

const (
	HostGitHub  RepoHost = "github"
	HostGitLab  RepoHost = "gitlab"
	HostUnknown RepoHost = "unknown"
)

// RepoInfo holds the resolved repository information for a Go module.
type RepoInfo struct {
	// Host is the hosting platform (github, gitlab, unknown).
	Host RepoHost

	// URL is the full repository URL.
	URL string

	// Owner is the repository owner/organization.
	Owner string

	// Repo is the repository name.
	Repo string
}

// ModuleVersionInfo holds version and timing information from the Go module proxy.
type ModuleVersionInfo struct {
	// LatestVersion is the latest available version.
	LatestVersion string

	// LatestTime is when the latest version was published.
	LatestTime time.Time

	// CurrentVersion is the version currently in use.
	CurrentVersion string

	// OriginURL is the VCS URL from the proxy's Origin field.
	OriginURL string
}

// RepoHealthSignals holds health-related data fetched from a repository host.
type RepoHealthSignals struct {
	// Archived indicates whether the repository is archived/read-only.
	Archived bool

	// LastPush is the time of the last push to the repository.
	LastPush time.Time

	// LastActivity is the most recent activity timestamp.
	LastActivity time.Time

	// Stars is the star/favorite count.
	Stars int

	// OpenIssues is the number of open issues.
	OpenIssues int

	// Forks is the fork count.
	Forks int

	// Available indicates whether we could fetch this data at all.
	Available bool
}

// DependencyHealth holds the complete health assessment for a single dependency.
type DependencyHealth struct {
	// ModulePath is the Go module path.
	ModulePath string

	// Version is the currently installed version.
	Version string

	// Direct indicates whether this is a direct dependency.
	Direct bool

	// Classification is the health classification.
	Classification Classification

	// Reason explains why the dependency received this classification.
	Reason string

	// NewerMajorVersion is set when a newer major version of the module exists.
	// For example, if the module uses /v68 but /v71 is available, this is "v71.0.0".
	NewerMajorVersion string

	// Repo holds the resolved repository information.
	Repo *RepoInfo

	// VersionInfo holds version/timing data from the Go module proxy.
	VersionInfo *ModuleVersionInfo

	// RepoHealth holds signals from the repository host.
	RepoHealth *RepoHealthSignals
}
