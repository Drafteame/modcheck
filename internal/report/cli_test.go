package report_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Drafteame/vulnerability-check-go/internal/health"
	"github.com/Drafteame/vulnerability-check-go/internal/report"
	"github.com/Drafteame/vulnerability-check-go/internal/vuln"
)

func TestReport_VulnsSection(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf, report.WithNoColor(true))

	r := &report.Report{
		ModulePath:       "github.com/example/test",
		GoVersion:        "1.25",
		DirectDepsCount:  5,
		ScannedDepsCount: 5,
		Duration:         "1.2s",
		ThirdPartyVulns: []vuln.Vulnerability{
			{
				ID:               "CVE-2024-0001",
				Summary:          "Critical issue",
				Severity:         vuln.SeverityCritical,
				AffectedModule:   "github.com/foo/bar",
				InstalledVersion: "v1.0.0",
				FixedVersion:     "v1.1.0",
			},
			{
				ID:               "CVE-2024-0002",
				Summary:          "High severity issue",
				Severity:         vuln.SeverityHigh,
				AffectedModule:   "github.com/baz/qux",
				InstalledVersion: "v2.0.0",
				FixedVersion:     "v2.1.0",
			},
			{
				ID:               "CVE-2024-0003",
				Summary:          "Medium severity issue",
				Severity:         vuln.SeverityMedium,
				AffectedModule:   "github.com/abc/def",
				InstalledVersion: "v0.5.0",
			},
		},
	}

	renderer.Render(r)
	output := buf.String()

	// Verify section header exists
	if !strings.Contains(output, "VULNERABILITIES") {
		t.Error("expected VULNERABILITIES section header")
	}

	// Verify all three vulns are present
	if !strings.Contains(output, "CRITICAL") {
		t.Error("expected CRITICAL severity label")
	}
	if !strings.Contains(output, "HIGH") {
		t.Error("expected HIGH severity label")
	}
	if !strings.Contains(output, "MEDIUM") {
		t.Error("expected MEDIUM severity label")
	}

	// Verify order (CRITICAL before HIGH before MEDIUM)
	critIdx := strings.Index(output, "CRITICAL")
	highIdx := strings.Index(output, "HIGH")
	medIdx := strings.Index(output, "MEDIUM")
	if critIdx > highIdx || highIdx > medIdx {
		t.Error("expected severity order: CRITICAL > HIGH > MEDIUM")
	}
}

func TestReport_UnmaintainedSection(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf, report.WithNoColor(true))

	r := &report.Report{
		ModulePath:       "github.com/example/test",
		GoVersion:        "1.25",
		DirectDepsCount:  5,
		ScannedDepsCount: 5,
		Duration:         "1.0s",
		UnmaintainedDeps: []health.DependencyHealth{
			{
				ModulePath:     "github.com/old/archived",
				Classification: health.ClassArchived,
				Reason:         "Repository is archived on github",
			},
			{
				ModulePath:     "github.com/old/stale",
				Classification: health.ClassStale,
				Reason:         "No releases in 3 years",
			},
			{
				ModulePath:     "github.com/old/warning",
				Classification: health.ClassWarning,
				Reason:         "No releases in 14 months",
			},
		},
	}

	renderer.Render(r)
	output := buf.String()

	if !strings.Contains(output, "UNMAINTAINED") {
		t.Error("expected UNMAINTAINED section header")
	}

	if !strings.Contains(output, "ARCHIVED") {
		t.Error("expected ARCHIVED label")
	}
	if !strings.Contains(output, "STALE") {
		t.Error("expected STALE label")
	}
	if !strings.Contains(output, "WARNING") {
		t.Error("expected WARNING label")
	}

	// Verify order (ARCHIVED before STALE before WARNING)
	archIdx := strings.Index(output, "ARCHIVED")
	staleIdx := strings.Index(output, "STALE")
	warnIdx := strings.Index(output, "WARNING")
	if archIdx > staleIdx || staleIdx > warnIdx {
		t.Error("expected order: ARCHIVED > STALE > WARNING")
	}
}

func TestReport_StdlibSeparation(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf, report.WithNoColor(true))

	r := &report.Report{
		ModulePath:       "github.com/example/test",
		GoVersion:        "1.25",
		DirectDepsCount:  5,
		ScannedDepsCount: 5,
		Duration:         "0.5s",
		ThirdPartyVulns: []vuln.Vulnerability{
			{
				ID:       "CVE-2024-0001",
				Summary:  "Third party vuln",
				Severity: vuln.SeverityHigh,
			},
		},
		StdlibVulns: []vuln.Vulnerability{
			{
				ID:       "GO-2025-0001",
				Summary:  "Stdlib vuln",
				Severity: vuln.SeverityMedium,
				IsStdlib: true,
			},
		},
	}

	renderer.Render(r)
	output := buf.String()

	// Verify stdlib section appears after vulnerabilities
	vulnIdx := strings.Index(output, "VULNERABILITIES")
	stdlibIdx := strings.Index(output, "STDLIB NOTES")

	if vulnIdx < 0 {
		t.Error("expected VULNERABILITIES section")
	}
	if stdlibIdx < 0 {
		t.Error("expected STDLIB NOTES section")
	}
	if vulnIdx > stdlibIdx {
		t.Error("expected VULNERABILITIES before STDLIB NOTES")
	}

	// Verify the explanatory note
	if !strings.Contains(output, "Go standard library") {
		t.Error("expected stdlib explanation note")
	}
}

func TestReport_EmptyReport(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf, report.WithNoColor(true))

	r := &report.Report{
		ModulePath:       "github.com/example/clean",
		GoVersion:        "1.25",
		DirectDepsCount:  10,
		ScannedDepsCount: 10,
		Duration:         "0.3s",
		HealthyDeps: []health.DependencyHealth{
			{ModulePath: "github.com/good/dep", Classification: health.ClassHealthy},
		},
	}

	renderer.Render(r)
	output := buf.String()

	// Should NOT contain vulnerability or unmaintained sections
	if strings.Contains(output, "VULNERABILITIES") {
		t.Error("should not show VULNERABILITIES section when there are none")
	}
	if strings.Contains(output, "UNMAINTAINED") {
		t.Error("should not show UNMAINTAINED section when there are none")
	}

	// Should show the positive summary
	if !strings.Contains(output, "none found") || !strings.Contains(output, "All dependencies look good") {
		t.Error("expected 'all good' message for clean report")
	}
}

func TestReport_NoColor(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf, report.WithNoColor(true))

	r := &report.Report{
		ModulePath:       "github.com/example/test",
		GoVersion:        "1.25",
		DirectDepsCount:  1,
		ScannedDepsCount: 1,
		Duration:         "0.1s",
		ThirdPartyVulns: []vuln.Vulnerability{
			{ID: "CVE-2024-0001", Severity: vuln.SeverityCritical, AffectedModule: "github.com/foo/bar"},
		},
	}

	renderer.Render(r)
	output := buf.String()

	// Should not contain ANSI escape codes
	if strings.Contains(output, "\033[") {
		t.Error("expected no ANSI escape codes with --no-color")
	}
}

func TestReport_Verbose(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf,
		report.WithNoColor(true),
		report.WithVerbose(true),
	)

	r := &report.Report{
		ModulePath:       "github.com/example/test",
		GoVersion:        "1.25",
		DirectDepsCount:  3,
		ScannedDepsCount: 3,
		Duration:         "0.5s",
		HealthyDeps: []health.DependencyHealth{
			{ModulePath: "github.com/good/dep1", Version: "v1.0.0", Classification: health.ClassHealthy},
			{ModulePath: "github.com/good/dep2", Version: "v2.0.0", Classification: health.ClassHealthy},
		},
	}

	renderer.Render(r)
	output := buf.String()

	if !strings.Contains(output, "HEALTHY") {
		t.Error("expected HEALTHY section with --verbose")
	}
	if !strings.Contains(output, "github.com/good/dep1") {
		t.Error("expected healthy deps listed with --verbose")
	}
}

func TestReport_HasIssues(t *testing.T) {
	// Report with issues
	r1 := &report.Report{
		ThirdPartyVulns: []vuln.Vulnerability{{ID: "CVE-1"}},
	}
	if !r1.HasIssues() {
		t.Error("expected HasIssues=true with vulnerabilities")
	}

	r2 := &report.Report{
		UnmaintainedDeps: []health.DependencyHealth{{Classification: health.ClassArchived}},
	}
	if !r2.HasIssues() {
		t.Error("expected HasIssues=true with unmaintained deps")
	}

	// Clean report
	r3 := &report.Report{}
	if r3.HasIssues() {
		t.Error("expected HasIssues=false with no issues")
	}
}

func TestReport_NotesSection(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf, report.WithNoColor(true))

	r := &report.Report{
		ModulePath:       "github.com/example/test",
		GoVersion:        "1.25",
		DirectDepsCount:  3,
		ScannedDepsCount: 3,
		Duration:         "1.0s",
		NoteDeps: []health.DependencyHealth{
			{
				ModulePath:     "golang.org/x/vuln",
				Version:        "v1.1.3",
				Classification: health.ClassHealthy,
				Reason:         "Latest tag 13 months old (repo active, last push 7 days ago)",
			},
			{
				ModulePath:        "github.com/google/go-github/v68",
				Version:           "v68.0.0",
				Classification:    health.ClassHealthy,
				NewerMajorVersion: "v71.0.0",
			},
		},
	}

	renderer.Render(r)
	output := buf.String()

	// Section header should appear
	if !strings.Contains(output, "NOTES") {
		t.Error("expected NOTES section header")
	}

	// Should show repo activity note
	if !strings.Contains(output, "repo active") {
		t.Error("expected 'repo active' note for golang.org/x/vuln")
	}

	// Should show newer major version
	if !strings.Contains(output, "v71.0.0") {
		t.Error("expected newer major version v71.0.0")
	}
	if !strings.Contains(output, "Newer major version available") {
		t.Error("expected 'Newer major version available' text")
	}

	// Notes deps count in summary
	if !strings.Contains(output, "2 dependencies with actionable notes") {
		t.Error("expected notes count in summary")
	}

	// Notes section should NOT trigger HasIssues
	if r.HasIssues() {
		t.Error("expected HasIssues=false when only notes exist (no unmaintained or vulns)")
	}
}

func TestReport_NotesSection_Empty(t *testing.T) {
	buf := new(bytes.Buffer)
	renderer := report.NewCLIRenderer(buf, report.WithNoColor(true))

	r := &report.Report{
		ModulePath:       "github.com/example/clean",
		GoVersion:        "1.25",
		DirectDepsCount:  3,
		ScannedDepsCount: 3,
		Duration:         "0.5s",
		HealthyDeps: []health.DependencyHealth{
			{ModulePath: "github.com/good/dep", Classification: health.ClassHealthy},
		},
	}

	renderer.Render(r)
	output := buf.String()

	// Should NOT show NOTES section when there are no note deps
	// Be careful: "STDLIB NOTES" contains "NOTES", so check more specifically
	if strings.Contains(output, "── NOTES ─") {
		t.Error("should not show NOTES section when there are no notes")
	}
}

func TestReport_NotesDepsCountAsHealthy(t *testing.T) {
	r := &report.Report{
		HealthyDeps: []health.DependencyHealth{
			{ModulePath: "github.com/good/dep1", Classification: health.ClassHealthy},
		},
		NoteDeps: []health.DependencyHealth{
			{ModulePath: "golang.org/x/vuln", Classification: health.ClassHealthy, Reason: "some note"},
		},
	}

	counts := r.HealthCounts()
	if counts[health.ClassHealthy] != 2 {
		t.Errorf("healthy count = %d, want 2 (1 healthy + 1 note dep)", counts[health.ClassHealthy])
	}
}
