package report_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Drafteame/modcheck/internal/health"
	"github.com/Drafteame/modcheck/internal/report"
	"github.com/Drafteame/modcheck/internal/vuln"
)

func TestJSONReport_ValidJSON(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	rpt := &report.Report{
		ModulePath:        "github.com/example/mod",
		GoVersion:         "1.25",
		DirectDepsCount:   5,
		IndirectDepsCount: 10,
		ScannedDepsCount:  5,
		Duration:          "1.2s",
	}

	renderer.Render(rpt)

	var result map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v\noutput: %s", err, buf.String())
	}

	if result["module"] != "github.com/example/mod" {
		t.Errorf("module = %v, want %q", result["module"], "github.com/example/mod")
	}

	if result["go_version"] != "1.25" {
		t.Errorf("go_version = %v, want %q", result["go_version"], "1.25")
	}
}

func TestJSONReport_Vulnerabilities(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  3,
		ScannedDepsCount: 3,
		Duration:         "500ms",
		ThirdPartyVulns: []vuln.Vulnerability{
			{
				ID:               "GO-2024-0001",
				Aliases:          []string{"CVE-2024-9999"},
				Severity:         vuln.SeverityHigh,
				CVSSScore:        7.5,
				AffectedModule:   "github.com/foo/bar",
				AffectedPackage:  "github.com/foo/bar/baz",
				InstalledVersion: "v1.2.0",
				FixedVersion:     "v1.3.0",
				Summary:          "Remote code execution",
				Source:           "osv",
			},
		},
	}

	renderer.Render(rpt)

	var result struct {
		Vulnerabilities []struct {
			ID               string   `json:"id"`
			Aliases          []string `json:"aliases"`
			Severity         string   `json:"severity"`
			CVSSScore        float64  `json:"cvss_score"`
			Module           string   `json:"module"`
			Package          string   `json:"package"`
			InstalledVersion string   `json:"installed_version"`
			FixedVersion     string   `json:"fixed_version"`
			Summary          string   `json:"summary"`
		} `json:"vulnerabilities"`
		HasIssues bool `json:"has_issues"`
	}

	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulnerabilities count = %d, want 1", len(result.Vulnerabilities))
	}

	v := result.Vulnerabilities[0]
	if v.ID != "GO-2024-0001" {
		t.Errorf("id = %q, want %q", v.ID, "GO-2024-0001")
	}
	if v.Severity != "HIGH" {
		t.Errorf("severity = %q, want %q", v.Severity, "HIGH")
	}
	if v.CVSSScore != 7.5 {
		t.Errorf("cvss_score = %v, want 7.5", v.CVSSScore)
	}
	if v.FixedVersion != "v1.3.0" {
		t.Errorf("fixed_version = %q, want %q", v.FixedVersion, "v1.3.0")
	}
	if !result.HasIssues {
		t.Error("has_issues should be true when there are vulnerabilities")
	}
}

func TestJSONReport_Unmaintained(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	lastRelease := time.Date(2021, 6, 1, 0, 0, 0, 0, time.UTC)
	lastPush := time.Date(2022, 1, 15, 0, 0, 0, 0, time.UTC)

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  1,
		ScannedDepsCount: 1,
		Duration:         "800ms",
		UnmaintainedDeps: []health.DependencyHealth{
			{
				ModulePath:     "github.com/old/dep",
				Version:        "v1.0.0",
				Classification: health.ClassStale,
				Reason:         "No releases in 3y",
				VersionInfo: &health.ModuleVersionInfo{
					LatestVersion: "v1.0.0",
					LatestTime:    lastRelease,
				},
				RepoHealth: &health.RepoHealthSignals{
					Archived:  false,
					LastPush:  lastPush,
					Available: true,
				},
			},
		},
	}

	renderer.Render(rpt)

	var result struct {
		Unmaintained []struct {
			Module         string  `json:"module"`
			Version        string  `json:"version"`
			Classification string  `json:"classification"`
			Reason         string  `json:"reason"`
			IsArchived     bool    `json:"is_archived"`
			LastRelease    *string `json:"last_release"`
			LastCommit     *string `json:"last_commit"`
			LatestVersion  string  `json:"latest_version"`
		} `json:"unmaintained"`
	}

	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if len(result.Unmaintained) != 1 {
		t.Fatalf("unmaintained count = %d, want 1", len(result.Unmaintained))
	}

	u := result.Unmaintained[0]
	if u.Module != "github.com/old/dep" {
		t.Errorf("module = %q, want %q", u.Module, "github.com/old/dep")
	}
	if u.Classification != "STALE" {
		t.Errorf("classification = %q, want %q", u.Classification, "STALE")
	}
	if u.LastRelease == nil {
		t.Fatal("last_release should not be nil")
	}
	if !strings.Contains(*u.LastRelease, "2021-06-01") {
		t.Errorf("last_release = %q, want to contain 2021-06-01", *u.LastRelease)
	}
	if u.LastCommit == nil {
		t.Fatal("last_commit should not be nil")
	}
	if !strings.Contains(*u.LastCommit, "2022-01-15") {
		t.Errorf("last_commit = %q, want to contain 2022-01-15", *u.LastCommit)
	}
	if u.IsArchived {
		t.Error("is_archived should be false")
	}
}

func TestJSONReport_Archived(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  1,
		ScannedDepsCount: 1,
		Duration:         "500ms",
		UnmaintainedDeps: []health.DependencyHealth{
			{
				ModulePath:     "github.com/archived/dep",
				Version:        "v2.0.0",
				Classification: health.ClassArchived,
				Reason:         "Repository is archived",
				RepoHealth: &health.RepoHealthSignals{
					Archived:  true,
					Available: true,
				},
			},
		},
	}

	renderer.Render(rpt)

	var result struct {
		Unmaintained []struct {
			IsArchived bool `json:"is_archived"`
		} `json:"unmaintained"`
	}

	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if !result.Unmaintained[0].IsArchived {
		t.Error("is_archived should be true for archived deps")
	}
}

func TestJSONReport_EmptyReport(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  5,
		ScannedDepsCount: 5,
		Duration:         "300ms",
	}

	renderer.Render(rpt)

	var result struct {
		HasIssues       bool                     `json:"has_issues"`
		Vulnerabilities []map[string]interface{} `json:"vulnerabilities"`
	}

	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if result.HasIssues {
		t.Error("has_issues should be false for empty report")
	}
	if len(result.Vulnerabilities) != 0 {
		t.Errorf("vulnerabilities count = %d, want 0", len(result.Vulnerabilities))
	}
}

func TestJSONReport_VerboseShowsHealthy(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf, report.WithJSONVerbose(true))

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  2,
		ScannedDepsCount: 2,
		Duration:         "400ms",
		HealthyDeps: []health.DependencyHealth{
			{
				ModulePath:     "github.com/good/dep",
				Version:        "v1.5.0",
				Classification: health.ClassHealthy,
			},
			{
				ModulePath:     "github.com/also/good",
				Version:        "v3.0.0",
				Classification: health.ClassHealthy,
			},
		},
	}

	renderer.Render(rpt)

	var result struct {
		Healthy []struct {
			Module  string `json:"module"`
			Version string `json:"version"`
		} `json:"healthy"`
	}

	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if len(result.Healthy) != 2 {
		t.Fatalf("healthy count = %d, want 2", len(result.Healthy))
	}
}

func TestJSONReport_NotVerboseOmitsHealthy(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  1,
		ScannedDepsCount: 1,
		Duration:         "400ms",
		HealthyDeps: []health.DependencyHealth{
			{
				ModulePath:     "github.com/good/dep",
				Version:        "v1.5.0",
				Classification: health.ClassHealthy,
			},
		},
	}

	renderer.Render(rpt)

	// When not verbose, "healthy" key should not be present at all
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if _, exists := raw["healthy"]; exists {
		t.Error("healthy key should be omitted when not verbose")
	}
}

func TestJSONReport_Summary(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  5,
		ScannedDepsCount: 5,
		Duration:         "1.0s",
		ThirdPartyVulns: []vuln.Vulnerability{
			{ID: "GO-1", Severity: vuln.SeverityCritical, AffectedModule: "a"},
			{ID: "GO-2", Severity: vuln.SeverityHigh, AffectedModule: "b"},
			{ID: "GO-3", Severity: vuln.SeverityHigh, AffectedModule: "c"},
		},
		UnmaintainedDeps: []health.DependencyHealth{
			{ModulePath: "x", Classification: health.ClassStale},
		},
		HealthyDeps: []health.DependencyHealth{
			{ModulePath: "y", Classification: health.ClassHealthy},
			{ModulePath: "z", Classification: health.ClassHealthy},
		},
	}

	renderer.Render(rpt)

	var result struct {
		Summary struct {
			Vulnerabilities struct {
				Critical int `json:"critical"`
				High     int `json:"high"`
				Medium   int `json:"medium"`
				Low      int `json:"low"`
				Unknown  int `json:"unknown"`
			} `json:"vulnerabilities"`
			Health struct {
				Archived int `json:"archived"`
				Stale    int `json:"stale"`
				Warning  int `json:"warning"`
				Healthy  int `json:"healthy"`
			} `json:"health"`
		} `json:"summary"`
	}

	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if result.Summary.Vulnerabilities.Critical != 1 {
		t.Errorf("critical = %d, want 1", result.Summary.Vulnerabilities.Critical)
	}
	if result.Summary.Vulnerabilities.High != 2 {
		t.Errorf("high = %d, want 2", result.Summary.Vulnerabilities.High)
	}
	if result.Summary.Health.Stale != 1 {
		t.Errorf("stale = %d, want 1", result.Summary.Health.Stale)
	}
	if result.Summary.Health.Healthy != 2 {
		t.Errorf("healthy = %d, want 2", result.Summary.Health.Healthy)
	}
}

func TestJSONReport_Notes(t *testing.T) {
	var buf bytes.Buffer
	renderer := report.NewJSONRenderer(&buf)

	rpt := &report.Report{
		ModulePath:       "github.com/example/mod",
		GoVersion:        "1.25",
		DirectDepsCount:  1,
		ScannedDepsCount: 1,
		Duration:         "500ms",
		NoteDeps: []health.DependencyHealth{
			{
				ModulePath:        "github.com/active/dep",
				Version:           "v2.0.0",
				Classification:    health.ClassHealthy,
				Reason:            "Old tag but repo active",
				NewerMajorVersion: "v3.0.0",
			},
		},
	}

	renderer.Render(rpt)

	var result struct {
		Notes []struct {
			Module            string `json:"module"`
			NewerMajorVersion string `json:"newer_major_version"`
			Reason            string `json:"reason"`
		} `json:"notes"`
	}

	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if len(result.Notes) != 1 {
		t.Fatalf("notes count = %d, want 1", len(result.Notes))
	}

	if result.Notes[0].NewerMajorVersion != "v3.0.0" {
		t.Errorf("newer_major_version = %q, want %q", result.Notes[0].NewerMajorVersion, "v3.0.0")
	}
}
