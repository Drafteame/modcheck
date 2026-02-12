package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/Drafteame/modcheck/internal/config"
	"github.com/Drafteame/modcheck/internal/gomod"
	"github.com/Drafteame/modcheck/internal/health"
	"github.com/Drafteame/modcheck/internal/report"
	"github.com/Drafteame/modcheck/internal/vuln"
)

// version is set at build time via ldflags.
var version = "dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}
}

// renderer is the interface consumed by run() to render reports.
type renderer interface {
	Render(r *report.Report)
}

func newRootCmd() *cobra.Command {
	var (
		indirect       bool
		deep           bool
		noColor        bool
		verbose        bool
		output         string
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
				output:         output,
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
	cmd.Flags().StringVar(&output, "output", "console", "Output format: console or json")
	cmd.Flags().StringVar(&configPath, "config", ".modcheck.yml", "Path to config file")
	cmd.Flags().StringVar(&staleThreshold, "stale-threshold", "", "Duration to consider a dep stale (e.g., 2y, 6m)")

	return cmd
}

type runOptions struct {
	indirect       bool
	deep           bool
	noColor        bool
	verbose        bool
	output         string
	configPath     string
	staleThreshold string
}

func run(cmd *cobra.Command, path string, opts runOptions) error {
	start := time.Now()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	w := cmd.OutOrStdout()

	cfg := loadConfig(w, opts)

	modInfo, err := gomod.Parse(path)
	if err != nil {
		return fmt.Errorf("failed to parse go.mod: %w", err)
	}

	deps, err := selectDeps(modInfo, cfg)
	if err != nil {
		return err
	}

	scanResult, healthResults := runScans(ctx, w, path, deps, cfg, opts)

	r := buildReport(modInfo, scanResult, healthResults, time.Since(start))

	var rdr renderer
	switch opts.output {
	case "json":
		rdr = report.NewJSONRenderer(w, report.WithJSONVerbose(opts.verbose))
	default:
		rdr = report.NewCLIRenderer(w,
			report.WithNoColor(opts.noColor),
			report.WithVerbose(opts.verbose),
		)
	}
	rdr.Render(r)

	return nil
}

// loadConfig reads configuration from file and applies CLI flag overrides.
func loadConfig(w io.Writer, opts runOptions) config.Config {
	cfg, err := config.LoadFromFile(opts.configPath)
	if err != nil {
		_, _ = fmt.Fprintf(w, "Warning: could not load config: %v\n", err)
		cfg = config.DefaultConfig()
	}

	if opts.indirect {
		cfg.Indirect = true
	}
	if opts.staleThreshold != "" {
		cfg.StaleThreshold = opts.staleThreshold
	}

	return cfg
}

// selectDeps selects and filters dependencies based on configuration.
func selectDeps(modInfo *gomod.ModuleInfo, cfg config.Config) ([]gomod.Dependency, error) {
	deps := modInfo.Dependencies
	if !cfg.Indirect {
		deps = modInfo.DirectDeps()
	}

	var filtered []gomod.Dependency
	for _, d := range deps {
		if !cfg.IsIgnored(d.Path) {
			filtered = append(filtered, d)
		}
	}

	return filtered, nil
}

// runScans runs vulnerability scanning and health analysis concurrently,
// then optionally runs a deep govulncheck scan.
func runScans(ctx context.Context, w io.Writer, path string, deps []gomod.Dependency, cfg config.Config, opts runOptions) (*vuln.ScanResult, []health.DependencyHealth) {
	staleThreshold, err := cfg.ParseStaleThreshold()
	if err != nil {
		_, _ = fmt.Fprintf(w, "Warning: invalid stale threshold: %v\n", err)
	}
	warningThreshold, err := cfg.ParseWarningThreshold()
	if err != nil {
		_, _ = fmt.Fprintf(w, "Warning: invalid warning threshold: %v\n", err)
	}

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

	go func() {
		scanner := vuln.NewOSVScanner()
		result, scanErr := scanner.ScanWithContext(ctx, deps)
		vulnCh <- vulnResult{result: result, err: scanErr}
	}()

	go func() {
		analyzer := health.NewAnalyzer(
			health.WithAnalyzerConfig(health.AnalyzerConfig{
				StaleThreshold:   staleThreshold,
				WarningThreshold: warningThreshold,
				MaxConcurrent:    10,
				IncludeIndirect:  cfg.Indirect,
			}),
		)
		results, analyzeErr := analyzer.Analyze(ctx, deps)
		healthCh <- healthResult{results: results, err: analyzeErr}
	}()

	vr := <-vulnCh
	hr := <-healthCh

	if vr.err != nil {
		_, _ = fmt.Fprintf(w, "Warning: vulnerability scan failed: %v\n", vr.err)
	}
	if hr.err != nil {
		_, _ = fmt.Fprintf(w, "Warning: health analysis failed: %v\n", hr.err)
	}

	// Optional deep scan
	var deepResult *vuln.ScanResult
	if opts.deep {
		gvScanner := vuln.NewGovulncheckScanner(path)
		deepResult, err = gvScanner.ScanWithContext(ctx, deps)
		if err != nil {
			_, _ = fmt.Fprintf(w, "Warning: govulncheck scan failed: %v\n", err)
		}
	}

	return vuln.MergeResults(vr.result, deepResult), hr.results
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
