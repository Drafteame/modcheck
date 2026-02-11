package vuln

import "github.com/Drafteame/vulnerability-check-go/internal/gomod"

// Severity represents the severity level of a vulnerability.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityUnknown  Severity = "UNKNOWN"
)

// Vulnerability represents a known security vulnerability affecting a dependency.
type Vulnerability struct {
	// ID is the primary identifier (e.g., "GO-2024-1234" or "GHSA-xxxx-xxxx-xxxx").
	ID string

	// Aliases are alternative identifiers (e.g., CVE-2024-XXXXX, GHSA-xxxx).
	Aliases []string

	// Summary is a short human-readable description.
	Summary string

	// Details is the full vulnerability description (may be empty).
	Details string

	// Severity is the classified severity level.
	Severity Severity

	// CVSSScore is the CVSS score if available (0 means not available).
	CVSSScore float64

	// AffectedModule is the Go module path that is affected.
	AffectedModule string

	// AffectedPackage is the specific Go package within the module (if known).
	AffectedPackage string

	// InstalledVersion is the version currently in use.
	InstalledVersion string

	// FixedVersion is the version that fixes the vulnerability (empty if no fix).
	FixedVersion string

	// IsStdlib indicates whether this vulnerability affects the Go standard library.
	IsStdlib bool

	// References are URLs with more information.
	References []string

	// Source indicates which scanner found this vulnerability.
	Source string
}

// ScanResult holds the complete output of a vulnerability scan.
type ScanResult struct {
	// Vulnerabilities is the list of all found vulnerabilities.
	Vulnerabilities []Vulnerability

	// ScannedDeps is the number of dependencies that were scanned.
	ScannedDeps int

	// Source identifies the scanner that produced this result.
	Source string
}

// StdlibVulns returns only vulnerabilities affecting the Go standard library.
func (r *ScanResult) StdlibVulns() []Vulnerability {
	var stdlib []Vulnerability
	for _, v := range r.Vulnerabilities {
		if v.IsStdlib {
			stdlib = append(stdlib, v)
		}
	}
	return stdlib
}

// ThirdPartyVulns returns only vulnerabilities affecting third-party dependencies.
func (r *ScanResult) ThirdPartyVulns() []Vulnerability {
	var thirdParty []Vulnerability
	for _, v := range r.Vulnerabilities {
		if !v.IsStdlib {
			thirdParty = append(thirdParty, v)
		}
	}
	return thirdParty
}

// Scanner defines the interface for vulnerability scanners.
type Scanner interface {
	// Scan checks the given dependencies for known vulnerabilities.
	Scan(deps []gomod.Dependency) (*ScanResult, error)
}

// SeverityFromCVSS maps a CVSS v3 score to a severity level.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

// SeverityOrder returns a numeric value for sorting severities (higher = more severe).
func SeverityOrder(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}
