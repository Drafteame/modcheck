package report

import (
	"github.com/Drafteame/vulnerability-check-go/internal/health"
	"github.com/Drafteame/vulnerability-check-go/internal/vuln"
)

// Report holds all data needed to render the final output.
type Report struct {
	// ModulePath is the Go module being analyzed.
	ModulePath string

	// GoVersion is the Go version from go.mod.
	GoVersion string

	// DirectDepsCount is the number of direct dependencies.
	DirectDepsCount int

	// IndirectDepsCount is the number of indirect dependencies.
	IndirectDepsCount int

	// ScannedDepsCount is the total number of dependencies scanned.
	ScannedDepsCount int

	// ThirdPartyVulns are vulnerabilities in third-party dependencies.
	ThirdPartyVulns []vuln.Vulnerability

	// StdlibVulns are vulnerabilities in the Go standard library.
	StdlibVulns []vuln.Vulnerability

	// UnmaintainedDeps are dependencies classified as ARCHIVED, STALE, or WARNING.
	UnmaintainedDeps []health.DependencyHealth

	// NoteDeps are dependencies classified as HEALTHY but with actionable notes
	// (e.g., old tag with active repo, newer major version available).
	NoteDeps []health.DependencyHealth

	// HealthyDeps are dependencies classified as HEALTHY with no notes.
	HealthyDeps []health.DependencyHealth

	// UnknownDeps are dependencies where health could not be determined.
	UnknownDeps []health.DependencyHealth

	// Duration is how long the analysis took.
	Duration string
}

// VulnCounts returns counts by severity level.
func (r *Report) VulnCounts() map[vuln.Severity]int {
	counts := make(map[vuln.Severity]int)
	for _, v := range r.ThirdPartyVulns {
		counts[v.Severity]++
	}
	for _, v := range r.StdlibVulns {
		counts[v.Severity]++
	}
	return counts
}

// HealthCounts returns counts by classification.
func (r *Report) HealthCounts() map[health.Classification]int {
	counts := make(map[health.Classification]int)
	for _, d := range r.UnmaintainedDeps {
		counts[d.Classification]++
	}
	counts[health.ClassHealthy] = len(r.HealthyDeps) + len(r.NoteDeps)
	counts[health.ClassUnknown] = len(r.UnknownDeps)
	return counts
}

// HasIssues returns true if any vulnerabilities or unmaintained dependencies were found.
func (r *Report) HasIssues() bool {
	return len(r.ThirdPartyVulns) > 0 || len(r.UnmaintainedDeps) > 0
}
