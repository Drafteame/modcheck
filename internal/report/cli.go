package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Drafteame/vulnerability-check-go/internal/health"
	"github.com/Drafteame/vulnerability-check-go/internal/vuln"
)

// CLIRenderer renders reports to the terminal.
type CLIRenderer struct {
	w       io.Writer
	noColor bool
	verbose bool
}

// CLIRendererOption configures a CLIRenderer.
type CLIRendererOption func(*CLIRenderer)

// WithNoColor disables colored output.
func WithNoColor(noColor bool) CLIRendererOption {
	return func(r *CLIRenderer) {
		r.noColor = noColor
	}
}

// WithVerbose enables verbose output (shows healthy deps).
func WithVerbose(verbose bool) CLIRendererOption {
	return func(r *CLIRenderer) {
		r.verbose = verbose
	}
}

// NewCLIRenderer creates a new terminal report renderer.
func NewCLIRenderer(w io.Writer, opts ...CLIRendererOption) *CLIRenderer {
	r := &CLIRenderer{w: w}

	for _, opt := range opts {
		opt(r)
	}

	return r
}

// Render outputs the report to the writer.
func (r *CLIRenderer) Render(report *Report) {
	r.renderHeader(report)
	r.renderVulnerabilities(report)
	r.renderUnmaintained(report)
	r.renderNotes(report)
	r.renderStdlibNotes(report)

	if r.verbose {
		r.renderHealthy(report)
	}

	r.renderSummary(report)
}

func (r *CLIRenderer) renderHeader(report *Report) {
	titleStyle := r.style().Bold(true)

	fmt.Fprintln(r.w)
	fmt.Fprintln(r.w, titleStyle.Render("  modcheck — dependency health & vulnerability report"))
	fmt.Fprintln(r.w)
	fmt.Fprintf(r.w, "  Module: %s\n", report.ModulePath)
	fmt.Fprintf(r.w, "  Go: %s | Direct: %d | Indirect: %d\n",
		report.GoVersion,
		report.DirectDepsCount,
		report.IndirectDepsCount,
	)
	fmt.Fprintln(r.w)
}

func (r *CLIRenderer) renderVulnerabilities(report *Report) {
	if len(report.ThirdPartyVulns) == 0 {
		return
	}

	// Sort by severity (most severe first)
	vulns := make([]vuln.Vulnerability, len(report.ThirdPartyVulns))
	copy(vulns, report.ThirdPartyVulns)
	sort.Slice(vulns, func(i, j int) bool {
		return vuln.SeverityOrder(vulns[i].Severity) > vuln.SeverityOrder(vulns[j].Severity)
	})

	sectionStyle := r.style().Bold(true)
	fmt.Fprintln(r.w, sectionStyle.Render("  ── VULNERABILITIES ──────────────────────────────────────────"))
	fmt.Fprintln(r.w)

	for _, v := range vulns {
		r.renderVuln(v)
	}
}

func (r *CLIRenderer) renderVuln(v vuln.Vulnerability) {
	sevLabel := r.severityLabel(v.Severity)

	// Primary ID display
	displayID := v.ID
	for _, alias := range v.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			displayID = alias
			break
		}
	}

	moduleDisplay := v.AffectedModule
	if v.InstalledVersion != "" {
		moduleDisplay += " " + v.InstalledVersion
	}

	fmt.Fprintf(r.w, "  %-10s %s %s\n", sevLabel, moduleDisplay, displayID)
	if v.Summary != "" {
		fmt.Fprintf(r.w, "            %s\n", v.Summary)
	}
	if v.FixedVersion != "" {
		fmt.Fprintf(r.w, "            Fixed in: %s\n", v.FixedVersion)
	}
	fmt.Fprintln(r.w)
}

func (r *CLIRenderer) renderUnmaintained(report *Report) {
	if len(report.UnmaintainedDeps) == 0 {
		return
	}

	// Sort by classification severity (ARCHIVED > STALE > WARNING)
	deps := make([]health.DependencyHealth, len(report.UnmaintainedDeps))
	copy(deps, report.UnmaintainedDeps)
	sort.Slice(deps, func(i, j int) bool {
		return health.ClassificationOrder(deps[i].Classification) > health.ClassificationOrder(deps[j].Classification)
	})

	sectionStyle := r.style().Bold(true)
	fmt.Fprintln(r.w, sectionStyle.Render("  ── UNMAINTAINED DEPENDENCIES ────────────────────────────────"))
	fmt.Fprintln(r.w)

	for _, dep := range deps {
		r.renderUnmaintainedDep(dep)
	}
}

func (r *CLIRenderer) renderUnmaintainedDep(dep health.DependencyHealth) {
	classLabel := r.classificationLabel(dep.Classification)

	fmt.Fprintf(r.w, "  %-10s %s\n", classLabel, dep.ModulePath)
	if dep.Reason != "" {
		fmt.Fprintf(r.w, "            %s\n", dep.Reason)
	}

	// Show additional context
	if dep.VersionInfo != nil {
		if dep.VersionInfo.LatestVersion != "" && dep.VersionInfo.LatestVersion != dep.Version {
			fmt.Fprintf(r.w, "            Using: %s | Latest: %s\n", dep.Version, dep.VersionInfo.LatestVersion)
		}
	}

	if dep.NewerMajorVersion != "" {
		fmt.Fprintf(r.w, "            Newer major version available: %s\n", dep.NewerMajorVersion)
	}

	fmt.Fprintln(r.w)
}

func (r *CLIRenderer) renderNotes(report *Report) {
	if len(report.NoteDeps) == 0 {
		return
	}

	sectionStyle := r.style().Bold(true)
	fmt.Fprintln(r.w, sectionStyle.Render("  ── NOTES ────────────────────────────────────────────────────"))
	fmt.Fprintln(r.w)

	for _, dep := range report.NoteDeps {
		noteLabel := r.noteLabel()
		fmt.Fprintf(r.w, "  %-10s %s\n", noteLabel, dep.ModulePath)

		if dep.Reason != "" {
			fmt.Fprintf(r.w, "            %s\n", dep.Reason)
		}

		if dep.NewerMajorVersion != "" {
			fmt.Fprintf(r.w, "            Newer major version available: %s\n", dep.NewerMajorVersion)
		}

		fmt.Fprintln(r.w)
	}
}

func (r *CLIRenderer) renderStdlibNotes(report *Report) {
	if len(report.StdlibVulns) == 0 {
		return
	}

	sectionStyle := r.style().Bold(true)
	fmt.Fprintln(r.w, sectionStyle.Render("  ── STDLIB NOTES ─────────────────────────────────────────────"))
	fmt.Fprintln(r.w)
	fmt.Fprintln(r.w, "  Note: The following affect the Go standard library. Upgrade")
	fmt.Fprintln(r.w, "  your Go toolchain to resolve these.")
	fmt.Fprintln(r.w)

	for _, v := range report.StdlibVulns {
		r.renderVuln(v)
	}
}

func (r *CLIRenderer) renderHealthy(report *Report) {
	if len(report.HealthyDeps) == 0 {
		return
	}

	sectionStyle := r.style().Bold(true)
	fmt.Fprintf(r.w, "%s\n", sectionStyle.Render("  ── HEALTHY DEPENDENCIES ─────────────────────────────────────"))
	fmt.Fprintln(r.w)

	for _, dep := range report.HealthyDeps {
		fmt.Fprintf(r.w, "  OK        %s %s\n", dep.ModulePath, dep.Version)
	}
	fmt.Fprintln(r.w)
}

func (r *CLIRenderer) renderSummary(report *Report) {
	sectionStyle := r.style().Bold(true)
	fmt.Fprintln(r.w, sectionStyle.Render("  ── SUMMARY ──────────────────────────────────────────────────"))
	fmt.Fprintln(r.w)

	// Vulnerability counts
	vulnCounts := report.VulnCounts()
	if len(report.ThirdPartyVulns) > 0 || len(report.StdlibVulns) > 0 {
		parts := []string{}
		if c := vulnCounts[vuln.SeverityCritical]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d critical", c))
		}
		if c := vulnCounts[vuln.SeverityHigh]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d high", c))
		}
		if c := vulnCounts[vuln.SeverityMedium]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d medium", c))
		}
		if c := vulnCounts[vuln.SeverityLow]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d low", c))
		}
		if c := vulnCounts[vuln.SeverityUnknown]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d unknown", c))
		}

		if len(parts) > 0 {
			fmt.Fprintf(r.w, "  Vulnerabilities:  %s\n", strings.Join(parts, ", "))
		}
	} else {
		fmt.Fprintln(r.w, "  Vulnerabilities:  none found")
	}

	// Health counts
	healthCounts := report.HealthCounts()
	if len(report.UnmaintainedDeps) > 0 {
		parts := []string{}
		if c := healthCounts[health.ClassArchived]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d archived", c))
		}
		if c := healthCounts[health.ClassStale]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d stale", c))
		}
		if c := healthCounts[health.ClassWarning]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d warnings", c))
		}
		parts = append(parts, fmt.Sprintf("%d healthy", healthCounts[health.ClassHealthy]))
		fmt.Fprintf(r.w, "  Unmaintained:     %s\n", strings.Join(parts, ", "))
	} else {
		fmt.Fprintf(r.w, "  Unmaintained:     none found (%d healthy)\n", healthCounts[health.ClassHealthy])
	}

	if len(report.NoteDeps) > 0 {
		fmt.Fprintf(r.w, "  Notes:            %d dependencies with actionable notes\n", len(report.NoteDeps))
	}

	fmt.Fprintln(r.w)

	fmt.Fprintf(r.w, "  %d dependencies checked in %s\n", report.ScannedDepsCount, report.Duration)

	if !report.HasIssues() {
		fmt.Fprintln(r.w)
		fmt.Fprintln(r.w, "  All dependencies look good!")
	}

	fmt.Fprintln(r.w)
}

// --- Style helpers ---

func (r *CLIRenderer) style() lipgloss.Style {
	if r.noColor {
		return lipgloss.NewStyle()
	}
	return lipgloss.NewStyle()
}

func (r *CLIRenderer) severityLabel(s vuln.Severity) string {
	if r.noColor {
		return string(s)
	}

	var style lipgloss.Style
	switch s {
	case vuln.SeverityCritical:
		style = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196")) // red
	case vuln.SeverityHigh:
		style = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("208")) // orange
	case vuln.SeverityMedium:
		style = lipgloss.NewStyle().Foreground(lipgloss.Color("220")) // yellow
	case vuln.SeverityLow:
		style = lipgloss.NewStyle().Foreground(lipgloss.Color("39")) // blue
	default:
		style = lipgloss.NewStyle().Foreground(lipgloss.Color("245")) // gray
	}

	return style.Render(string(s))
}

func (r *CLIRenderer) noteLabel() string {
	if r.noColor {
		return "NOTE"
	}
	style := lipgloss.NewStyle().Foreground(lipgloss.Color("39")) // blue
	return style.Render("NOTE")
}

func (r *CLIRenderer) classificationLabel(c health.Classification) string {
	if r.noColor {
		return string(c)
	}

	var style lipgloss.Style
	switch c {
	case health.ClassArchived:
		style = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196")) // red
	case health.ClassStale:
		style = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("208")) // orange
	case health.ClassWarning:
		style = lipgloss.NewStyle().Foreground(lipgloss.Color("220")) // yellow
	default:
		style = lipgloss.NewStyle().Foreground(lipgloss.Color("245")) // gray
	}

	return style.Render(string(c))
}
