package vuln_test

import (
	"testing"

	"github.com/Drafteame/vulnerability-check-go/internal/vuln"
)

func TestSeverityFromCVSS(t *testing.T) {
	tests := []struct {
		score float64
		want  vuln.Severity
	}{
		{10.0, vuln.SeverityCritical},
		{9.0, vuln.SeverityCritical},
		{8.5, vuln.SeverityHigh},
		{7.0, vuln.SeverityHigh},
		{6.9, vuln.SeverityMedium},
		{4.0, vuln.SeverityMedium},
		{3.9, vuln.SeverityLow},
		{0.1, vuln.SeverityLow},
		{0, vuln.SeverityUnknown},
	}

	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			got := vuln.SeverityFromCVSS(tt.score)
			if got != tt.want {
				t.Errorf("SeverityFromCVSS(%f) = %q, want %q", tt.score, got, tt.want)
			}
		})
	}
}

func TestSeverityOrder(t *testing.T) {
	// Verify ordering is correct: CRITICAL > HIGH > MEDIUM > LOW > UNKNOWN
	if vuln.SeverityOrder(vuln.SeverityCritical) <= vuln.SeverityOrder(vuln.SeverityHigh) {
		t.Error("CRITICAL should rank higher than HIGH")
	}
	if vuln.SeverityOrder(vuln.SeverityHigh) <= vuln.SeverityOrder(vuln.SeverityMedium) {
		t.Error("HIGH should rank higher than MEDIUM")
	}
	if vuln.SeverityOrder(vuln.SeverityMedium) <= vuln.SeverityOrder(vuln.SeverityLow) {
		t.Error("MEDIUM should rank higher than LOW")
	}
	if vuln.SeverityOrder(vuln.SeverityLow) <= vuln.SeverityOrder(vuln.SeverityUnknown) {
		t.Error("LOW should rank higher than UNKNOWN")
	}
}

func TestScanResult_StdlibVulns(t *testing.T) {
	result := &vuln.ScanResult{
		Vulnerabilities: []vuln.Vulnerability{
			{ID: "GO-1", IsStdlib: true},
			{ID: "GO-2", IsStdlib: false},
			{ID: "GO-3", IsStdlib: true},
		},
	}

	stdlib := result.StdlibVulns()
	if len(stdlib) != 2 {
		t.Errorf("StdlibVulns count = %d, want 2", len(stdlib))
	}
}

func TestScanResult_ThirdPartyVulns(t *testing.T) {
	result := &vuln.ScanResult{
		Vulnerabilities: []vuln.Vulnerability{
			{ID: "GO-1", IsStdlib: true},
			{ID: "GO-2", IsStdlib: false},
			{ID: "GO-3", IsStdlib: false},
		},
	}

	thirdParty := result.ThirdPartyVulns()
	if len(thirdParty) != 2 {
		t.Errorf("ThirdPartyVulns count = %d, want 2", len(thirdParty))
	}
}

func TestMergeResults(t *testing.T) {
	r1 := &vuln.ScanResult{
		ScannedDeps: 10,
		Source:      "osv.dev",
		Vulnerabilities: []vuln.Vulnerability{
			{
				ID:       "GO-2024-0001",
				Summary:  "Test vuln",
				Severity: vuln.SeverityHigh,
				Source:   "osv.dev",
			},
		},
	}

	r2 := &vuln.ScanResult{
		ScannedDeps: 10,
		Source:      "govulncheck",
		Vulnerabilities: []vuln.Vulnerability{
			{
				ID:               "GO-2024-0001", // same ID
				Summary:          "",             // less detail
				Severity:         vuln.SeverityUnknown,
				FixedVersion:     "0.5.0",
				InstalledVersion: "v0.4.0",
				Source:           "govulncheck",
			},
			{
				ID:       "GO-2024-0002", // new
				Summary:  "Another vuln",
				Severity: vuln.SeverityMedium,
				Source:   "govulncheck",
			},
		},
	}

	merged := vuln.MergeResults(r1, r2)

	if len(merged.Vulnerabilities) != 2 {
		t.Fatalf("merged vulns count = %d, want 2", len(merged.Vulnerabilities))
	}

	// First vuln should have merged data from both sources
	v0 := merged.Vulnerabilities[0]
	if v0.Summary != "Test vuln" {
		t.Errorf("merged summary = %q, want %q", v0.Summary, "Test vuln")
	}
	if v0.Severity != vuln.SeverityHigh {
		t.Errorf("merged severity = %q, want %q", v0.Severity, vuln.SeverityHigh)
	}
	if v0.FixedVersion != "0.5.0" {
		t.Errorf("merged fixed version = %q, want %q", v0.FixedVersion, "0.5.0")
	}
}

func TestMergeResults_NilInputs(t *testing.T) {
	merged := vuln.MergeResults(nil, nil)
	if len(merged.Vulnerabilities) != 0 {
		t.Errorf("merged vulns count = %d, want 0", len(merged.Vulnerabilities))
	}
}
