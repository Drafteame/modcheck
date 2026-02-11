package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"golang.org/x/vuln/scan"

	"github.com/Drafteame/modcheck/internal/gomod"
)

// GovulncheckScanner wraps govulncheck for call-graph-aware vulnerability analysis.
// This requires the full project source code to be available.
type GovulncheckScanner struct {
	// projectDir is the root directory of the Go project to scan.
	projectDir string
}

// NewGovulncheckScanner creates a new govulncheck scanner.
// projectDir must point to a directory containing a go.mod and Go source files.
func NewGovulncheckScanner(projectDir string) *GovulncheckScanner {
	return &GovulncheckScanner{
		projectDir: projectDir,
	}
}

// Scan runs govulncheck on the project and returns vulnerabilities.
// The deps parameter is used to match findings to the dependency list
// but govulncheck scans the full project independently.
func (g *GovulncheckScanner) Scan(deps []gomod.Dependency) (*ScanResult, error) {
	return g.ScanWithContext(context.Background(), deps)
}

// ScanWithContext runs govulncheck with a cancellable context.
func (g *GovulncheckScanner) ScanWithContext(ctx context.Context, deps []gomod.Dependency) (*ScanResult, error) {
	var stdout, stderr bytes.Buffer

	cmd := scan.Command(ctx, "-json", "-scan=module", "-C", g.projectDir)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting govulncheck: %w", err)
	}

	// govulncheck returns non-zero when vulnerabilities are found,
	// which is not an error for our purposes.
	_ = cmd.Wait()

	if stdout.Len() == 0 {
		// If no stdout at all, something went wrong
		if stderr.Len() > 0 {
			return nil, fmt.Errorf("govulncheck error: %s", stderr.String())
		}
		return &ScanResult{
			ScannedDeps: len(deps),
			Source:      "govulncheck",
		}, nil
	}

	vulns, err := parseGovulncheckOutput(stdout.Bytes(), deps)
	if err != nil {
		return nil, fmt.Errorf("parsing govulncheck output: %w", err)
	}

	return &ScanResult{
		Vulnerabilities: vulns,
		ScannedDeps:     len(deps),
		Source:          "govulncheck",
	}, nil
}

// --- govulncheck JSON output types ---

// govulncheckMessage represents a single JSON line from govulncheck output.
// govulncheck outputs newline-delimited JSON with different message types.
type govulncheckMessage struct {
	OSV     *govulncheckOSV     `json:"osv,omitempty"`
	Finding *govulncheckFinding `json:"finding,omitempty"`
}

type govulncheckOSV struct {
	ID       string                `json:"id"`
	Summary  string                `json:"summary"`
	Aliases  []string              `json:"aliases"`
	Affected []govulncheckAffected `json:"affected"`
}

type govulncheckAffected struct {
	Package govulncheckPackage `json:"package"`
	Ranges  []govulncheckRange `json:"ranges"`
}

type govulncheckPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type govulncheckRange struct {
	Type   string             `json:"type"`
	Events []govulncheckEvent `json:"events"`
}

type govulncheckEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type govulncheckFinding struct {
	OSV          string             `json:"osv"`
	FixedVersion string             `json:"fixed_version,omitempty"`
	Trace        []govulncheckTrace `json:"trace"`
}

type govulncheckTrace struct {
	Module  string `json:"module,omitempty"`
	Version string `json:"version,omitempty"`
	Package string `json:"package,omitempty"`
}

// parseGovulncheckOutput parses the NDJSON output from govulncheck.
func parseGovulncheckOutput(data []byte, deps []gomod.Dependency) ([]Vulnerability, error) {
	// Build a map for quick dep lookup
	depMap := make(map[string]gomod.Dependency)
	for _, d := range deps {
		depMap[d.Path] = d
	}

	// Parse all messages
	osvMap := make(map[string]*govulncheckOSV)
	findingMap := make(map[string]*govulncheckFinding)

	decoder := json.NewDecoder(bytes.NewReader(data))
	for decoder.More() {
		var msg govulncheckMessage
		if err := decoder.Decode(&msg); err != nil {
			// Skip malformed lines
			continue
		}

		if msg.OSV != nil {
			osvMap[msg.OSV.ID] = msg.OSV
		}
		if msg.Finding != nil {
			// Keep the last finding per OSV ID (it has the most specific trace)
			findingMap[msg.Finding.OSV] = msg.Finding
		}
	}

	// Build vulnerabilities from findings + OSV data
	var vulns []Vulnerability
	seen := make(map[string]bool)

	for osvID, finding := range findingMap {
		if seen[osvID] {
			continue
		}
		seen[osvID] = true

		v := buildVulnFromFinding(osvID, finding, osvMap[osvID], depMap)
		vulns = append(vulns, v)
	}

	return vulns, nil
}

// buildVulnFromFinding constructs a Vulnerability from a govulncheck finding and optional OSV data.
func buildVulnFromFinding(osvID string, finding *govulncheckFinding, osv *govulncheckOSV, depMap map[string]gomod.Dependency) Vulnerability {
	v := Vulnerability{
		ID:     osvID,
		Source: "govulncheck",
	}

	if osv != nil {
		v.Summary = osv.Summary
		v.Aliases = osv.Aliases

		if len(osv.Affected) > 0 {
			v.AffectedModule = osv.Affected[0].Package.Name
			v.AffectedPackage = osv.Affected[0].Package.Name
		}
	}

	if len(finding.Trace) > 0 {
		trace := finding.Trace[0]
		if trace.Module != "" {
			v.AffectedModule = trace.Module
		}
		if trace.Version != "" {
			v.InstalledVersion = trace.Version
		}
		if trace.Package != "" {
			v.AffectedPackage = trace.Package
		}
	}

	if finding.FixedVersion != "" {
		v.FixedVersion = finding.FixedVersion
	}

	v.IsStdlib = gomod.IsStdlib(v.AffectedModule)
	v.Severity = SeverityUnknown

	if v.InstalledVersion == "" {
		if dep, ok := depMap[v.AffectedModule]; ok {
			v.InstalledVersion = dep.Version
		}
	}

	return v
}

// MergeResults combines results from multiple scanners, deduplicating by vulnerability ID.
// When the same vulnerability is found by multiple scanners, the entry with more detail wins.
func MergeResults(results ...*ScanResult) *ScanResult {
	merged := &ScanResult{
		Source: "merged",
	}

	seen := make(map[string]int) // vuln ID -> index in merged.Vulnerabilities

	for _, result := range results {
		if result == nil {
			continue
		}
		merged.ScannedDeps = max(merged.ScannedDeps, result.ScannedDeps)

		for _, v := range result.Vulnerabilities {
			if idx, exists := seen[v.ID]; exists {
				// Merge: prefer the entry with more information
				existing := &merged.Vulnerabilities[idx]
				mergeVuln(existing, &v)
			} else {
				seen[v.ID] = len(merged.Vulnerabilities)
				merged.Vulnerabilities = append(merged.Vulnerabilities, v)
			}
		}
	}

	return merged
}

// mergeVuln fills in missing fields from src into dst.
func mergeVuln(dst, src *Vulnerability) {
	if dst.Summary == "" && src.Summary != "" {
		dst.Summary = src.Summary
	}
	if dst.Severity == SeverityUnknown && src.Severity != SeverityUnknown {
		dst.Severity = src.Severity
	}
	if dst.CVSSScore == 0 && src.CVSSScore > 0 {
		dst.CVSSScore = src.CVSSScore
	}
	if dst.FixedVersion == "" && src.FixedVersion != "" {
		dst.FixedVersion = src.FixedVersion
	}
	if dst.Details == "" && src.Details != "" {
		dst.Details = src.Details
	}
	if len(dst.Aliases) == 0 && len(src.Aliases) > 0 {
		dst.Aliases = src.Aliases
	}
	if len(dst.References) == 0 && len(src.References) > 0 {
		dst.References = src.References
	}

	// Append source info
	if src.Source != "" && !strings.Contains(dst.Source, src.Source) {
		dst.Source = dst.Source + ", " + src.Source
	}
}
