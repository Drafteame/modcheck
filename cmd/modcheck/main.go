package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/Drafteame/vulnerability-check-go/internal/config"
	"github.com/Drafteame/vulnerability-check-go/internal/gomod"
	"github.com/Drafteame/vulnerability-check-go/internal/health"
	"github.com/Drafteame/vulnerability-check-go/internal/report"
	"github.com/Drafteame/vulnerability-check-go/internal/vuln"
)

// version is set at build time via ldflags.
var version = "dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	var (
		indirect       bool
		deep           bool
		noColor        bool
		verbose        bool
		configPath     string
		staleThreshold string
	)

	cmd := &cobra.Command{
		Use:   "modcheck [path]",
		Short: "Check Go dependencies for vulnerabilities and maintenance health",
		Long: `modcheck analyzes your Go project's dependencies for known vulnerabilities
and evaluates their maintenance health by checking for archived repositories,
stale releases, and community activity.

By default, it reads the go.mod file in the current directory. You can pass
a path to a go.mod file or a directory containing one.`,
		Args:    cobra.MaximumNArgs(1),
		Version: version,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) > 0 {
				path = args[0]
			}

			opts := runOptions{
				indirect:       indirect,
				deep:           deep,
				noColor:        noColor,
				verbose:        verbose,
				configPath:     configPath,
				staleThreshold: staleThreshold,
			}

			return run(cmd, path, opts)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.Flags().BoolVar(&indirect, "indirect", false, "Include indirect (transitive) dependencies")
	cmd.Flags().BoolVar(&deep, "deep", false, "Run govulncheck for call-graph analysis (requires project source)")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "Disable colored output")
	cmd.Flags().BoolVar(&verbose, "verbose", false, "Show healthy dependencies")
	cmd.Flags().StringVar(&configPath, "config", ".modcheck.yml", "Path to config file")
	cmd.Flags().StringVar(&staleThreshold, "stale-threshold", "", "Duration to consider a dep stale (e.g., 2y, 6m)")

	return cmd
}

type runOptions struct {
	indirect       bool
	deep           bool
	noColor        bool
	verbose        bool
	configPath     string
	staleThreshold string
}

func run(cmd *cobra.Command, path string, opts runOptions) error {
	start := time.Now()
	ctx := context.Background()
	w := cmd.OutOrStdout()

	// Load config
	cfg, err := config.LoadFromFile(opts.configPath)
	if err != nil {
		fmt.Fprintf(w, "Warning: could not load config: %v\n", err)
		cfg = config.DefaultConfig()
	}

	// CLI flags override config
	if opts.indirect {
		cfg.Indirect = true
	}
	if opts.staleThreshold != "" {
		cfg.StaleThreshold = opts.staleThreshold
	}

	// Parse go.mod
	modInfo, err := gomod.Parse(path)
	if err != nil {
		return fmt.Errorf("failed to parse go.mod: %w", err)
	}

	// Select dependencies
	allDeps := modInfo.Dependencies
	deps := allDeps
	if !cfg.Indirect {
		deps = modInfo.DirectDeps()
	}

	// Filter ignored deps
	var filteredDeps []gomod.Dependency
	for _, d := range deps {
		if !cfg.IsIgnored(d.Path) {
			filteredDeps = append(filteredDeps, d)
		}
	}
	deps = filteredDeps

	// Parse thresholds
	staleThreshold, err := cfg.ParseStaleThreshold()
	if err != nil {
		return fmt.Errorf("invalid stale threshold: %w", err)
	}
	warningThreshold, err := cfg.ParseWarningThreshold()
	if err != nil {
		return fmt.Errorf("invalid warning threshold: %w", err)
	}

	// Run vulnerability scan and health analysis concurrently
	type vulnResult struct {
		result *vuln.ScanResult
		err    error
	}
	type healthResult struct {
		results []health.DependencyHealth
		err     error
	}

	vulnCh := make(chan vulnResult, 1)
	healthCh := make(chan healthResult, 1)

	// Vulnerability scanning
	go func() {
		scanner := vuln.NewOSVScanner()
		result, err := scanner.ScanWithContext(ctx, deps)
		vulnCh <- vulnResult{result: result, err: err}
	}()

	// Health analysis
	go func() {
		analyzer := health.NewAnalyzer(
			health.WithAnalyzerConfig(health.AnalyzerConfig{
				StaleThreshold:   staleThreshold,
				WarningThreshold: warningThreshold,
				MaxConcurrent:    10,
				IncludeIndirect:  cfg.Indirect,
			}),
		)
		results, err := analyzer.Analyze(ctx, deps)
		healthCh <- healthResult{results: results, err: err}
	}()

	// Collect results
	vr := <-vulnCh
	hr := <-healthCh

	if vr.err != nil {
		fmt.Fprintf(w, "Warning: vulnerability scan failed: %v\n", vr.err)
	}
	if hr.err != nil {
		fmt.Fprintf(w, "Warning: health analysis failed: %v\n", hr.err)
	}

	// Optional deep scan
	var deepResult *vuln.ScanResult
	if opts.deep {
		gvScanner := vuln.NewGovulncheckScanner(path)
		deepResult, err = gvScanner.ScanWithContext(ctx, deps)
		if err != nil {
			fmt.Fprintf(w, "Warning: govulncheck scan failed: %v\n", err)
		}
	}

	// Merge vulnerability results
	scanResult := vuln.MergeResults(vr.result, deepResult)

	// Build report
	r := buildReport(modInfo, scanResult, hr.results, time.Since(start))

	// Render
	renderer := report.NewCLIRenderer(w,
		report.WithNoColor(opts.noColor),
		report.WithVerbose(opts.verbose),
	)
	renderer.Render(r)

	// Exit code
	if r.HasIssues() {
		os.Exit(1)
	}

	return nil
}

func buildReport(
	modInfo *gomod.ModuleInfo,
	scanResult *vuln.ScanResult,
	healthResults []health.DependencyHealth,
	duration time.Duration,
) *report.Report {
	r := &report.Report{
		ModulePath:        modInfo.ModulePath,
		GoVersion:         modInfo.GoVersion,
		DirectDepsCount:   len(modInfo.DirectDeps()),
		IndirectDepsCount: len(modInfo.IndirectDeps()),
		Duration:          formatDuration(duration),
	}

	// Separate vulnerabilities
	if scanResult != nil {
		r.ScannedDepsCount = scanResult.ScannedDeps
		r.ThirdPartyVulns = scanResult.ThirdPartyVulns()
		r.StdlibVulns = scanResult.StdlibVulns()

		// Sort vulns by severity
		sort.Slice(r.ThirdPartyVulns, func(i, j int) bool {
			return vuln.SeverityOrder(r.ThirdPartyVulns[i].Severity) >
				vuln.SeverityOrder(r.ThirdPartyVulns[j].Severity)
		})
	}

	// Classify health results
	for _, h := range healthResults {
		switch h.Classification {
		case health.ClassArchived, health.ClassStale, health.ClassWarning:
			r.UnmaintainedDeps = append(r.UnmaintainedDeps, h)
		case health.ClassHealthy:
			// Healthy deps with notes (old tag but active repo, newer major version)
			// go to a separate section so they're always visible
			if h.Reason != "" || h.NewerMajorVersion != "" {
				r.NoteDeps = append(r.NoteDeps, h)
			} else {
				r.HealthyDeps = append(r.HealthyDeps, h)
			}
		default:
			r.UnknownDeps = append(r.UnknownDeps, h)
		}
	}

	// Use dep count from health results if vuln count not available
	if r.ScannedDepsCount == 0 {
		r.ScannedDepsCount = len(healthResults)
	}

	return r
}

func formatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}
