package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/Drafteame/modcheck/internal/health"
	"github.com/Drafteame/modcheck/internal/vuln"
)

// JSONRenderer renders reports as structured JSON.
type JSONRenderer struct {
	w       io.Writer
	verbose bool
}

// JSONRendererOption configures a JSONRenderer.
type JSONRendererOption func(*JSONRenderer)

// WithJSONVerbose includes healthy dependencies in the output.
func WithJSONVerbose(verbose bool) JSONRendererOption {
	return func(r *JSONRenderer) {
		r.verbose = verbose
	}
}

// NewJSONRenderer creates a new JSON report renderer.
func NewJSONRenderer(w io.Writer, opts ...JSONRendererOption) *JSONRenderer {
	r := &JSONRenderer{w: w}

	for _, opt := range opts {
		opt(r)
	}

	return r
}

// Render outputs the report as JSON to the writer.
func (r *JSONRenderer) Render(report *Report) {
	out := r.buildOutput(report)

	enc := json.NewEncoder(r.w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func (r *JSONRenderer) buildOutput(rpt *Report) jsonReport {
	out := jsonReport{
		Module:    rpt.ModulePath,
		GoVersion: rpt.GoVersion,
		Dependencies: jsonDependencyCounts{
			Direct:   rpt.DirectDepsCount,
			Indirect: rpt.IndirectDepsCount,
			Scanned:  rpt.ScannedDepsCount,
		},
		Duration:       rpt.Duration,
		HasIssues:      rpt.HasIssues(),
		Vulnerabilites: mapVulns(rpt.ThirdPartyVulns),
		StdlibVulns:    mapVulns(rpt.StdlibVulns),
		Unmaintained:   mapHealthEntries(rpt.UnmaintainedDeps),
		Notes:          mapHealthEntries(rpt.NoteDeps),
		Summary:        buildSummary(rpt),
	}

	if r.verbose {
		out.Healthy = mapHealthEntries(rpt.HealthyDeps)
	}

	return out
}

// --- JSON output structs ---

type jsonReport struct {
	Module         string               `json:"module"`
	GoVersion      string               `json:"go_version"`
	Dependencies   jsonDependencyCounts `json:"dependencies"`
	Duration       string               `json:"duration"`
	HasIssues      bool                 `json:"has_issues"`
	Vulnerabilites []jsonVulnerability  `json:"vulnerabilities"`
	StdlibVulns    []jsonVulnerability  `json:"stdlib_vulnerabilities,omitempty"`
	Unmaintained   []jsonHealthEntry    `json:"unmaintained,omitempty"`
	Notes          []jsonHealthEntry    `json:"notes,omitempty"`
	Healthy        []jsonHealthEntry    `json:"healthy,omitempty"`
	Summary        jsonSummary          `json:"summary"`
}

type jsonDependencyCounts struct {
	Direct   int `json:"direct"`
	Indirect int `json:"indirect"`
	Scanned  int `json:"scanned"`
}

type jsonVulnerability struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases,omitempty"`
	Severity         string   `json:"severity"`
	CVSSScore        float64  `json:"cvss_score,omitempty"`
	Module           string   `json:"module"`
	Package          string   `json:"package,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	Summary          string   `json:"summary,omitempty"`
	IsStdlib         bool     `json:"is_stdlib"`
	Source           string   `json:"source,omitempty"`
}

type jsonHealthEntry struct {
	Module            string  `json:"module"`
	Version           string  `json:"version"`
	Classification    string  `json:"classification"`
	Reason            string  `json:"reason,omitempty"`
	IsArchived        bool    `json:"is_archived,omitempty"`
	LastRelease       *string `json:"last_release,omitempty"`
	LastCommit        *string `json:"last_commit,omitempty"`
	LatestVersion     string  `json:"latest_version,omitempty"`
	NewerMajorVersion string  `json:"newer_major_version,omitempty"`
}

type jsonSummary struct {
	Vulnerabilities jsonVulnSummary   `json:"vulnerabilities"`
	Health          jsonHealthSummary `json:"health"`
}

type jsonVulnSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

type jsonHealthSummary struct {
	Archived int `json:"archived"`
	Stale    int `json:"stale"`
	Warning  int `json:"warning"`
	Healthy  int `json:"healthy"`
}

// --- mapping helpers ---

func mapVulns(vulns []vuln.Vulnerability) []jsonVulnerability {
	result := make([]jsonVulnerability, 0, len(vulns))
	for _, v := range vulns {
		result = append(result, jsonVulnerability{
			ID:               v.ID,
			Aliases:          v.Aliases,
			Severity:         string(v.Severity),
			CVSSScore:        v.CVSSScore,
			Module:           v.AffectedModule,
			Package:          v.AffectedPackage,
			InstalledVersion: v.InstalledVersion,
			FixedVersion:     v.FixedVersion,
			Summary:          v.Summary,
			IsStdlib:         v.IsStdlib,
			Source:           v.Source,
		})
	}
	return result
}

func mapHealthEntries(deps []health.DependencyHealth) []jsonHealthEntry {
	result := make([]jsonHealthEntry, 0, len(deps))
	for _, d := range deps {
		entry := jsonHealthEntry{
			Module:            d.ModulePath,
			Version:           d.Version,
			Classification:    string(d.Classification),
			Reason:            d.Reason,
			NewerMajorVersion: d.NewerMajorVersion,
		}

		if d.VersionInfo != nil {
			entry.LatestVersion = d.VersionInfo.LatestVersion

			if !d.VersionInfo.LatestTime.IsZero() {
				t := d.VersionInfo.LatestTime.Format(time.RFC3339)
				entry.LastRelease = &t
			}
		}

		if d.RepoHealth != nil {
			entry.IsArchived = d.RepoHealth.Archived

			if !d.RepoHealth.LastPush.IsZero() {
				t := d.RepoHealth.LastPush.Format(time.RFC3339)
				entry.LastCommit = &t
			}
		}

		result = append(result, entry)
	}
	return result
}

func buildSummary(rpt *Report) jsonSummary {
	vulnCounts := rpt.VulnCounts()
	healthCounts := rpt.HealthCounts()

	return jsonSummary{
		Vulnerabilities: jsonVulnSummary{
			Critical: vulnCounts[vuln.SeverityCritical],
			High:     vulnCounts[vuln.SeverityHigh],
			Medium:   vulnCounts[vuln.SeverityMedium],
			Low:      vulnCounts[vuln.SeverityLow],
			Unknown:  vulnCounts[vuln.SeverityUnknown],
		},
		Health: jsonHealthSummary{
			Archived: healthCounts[health.ClassArchived],
			Stale:    healthCounts[health.ClassStale],
			Warning:  healthCounts[health.ClassWarning],
			Healthy:  healthCounts[health.ClassHealthy],
		},
	}
}
