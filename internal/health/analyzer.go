package health

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Drafteame/vulnerability-check-go/internal/cache"
	"github.com/Drafteame/vulnerability-check-go/internal/gomod"
)

const (
	// maxMajorVersionProbes is the maximum number of major versions to probe forward.
	maxMajorVersionProbes = 5
)

// AnalyzerConfig holds configuration for the health analyzer.
type AnalyzerConfig struct {
	// StaleThreshold is the duration after which a dependency with no new release is considered stale.
	StaleThreshold time.Duration

	// WarningThreshold is the duration after which a dependency with no new release triggers a warning.
	WarningThreshold time.Duration

	// MaxConcurrent is the maximum number of concurrent API requests.
	MaxConcurrent int

	// IncludeIndirect controls whether indirect dependencies are analyzed.
	IncludeIndirect bool
}

// DefaultConfig returns the default analyzer configuration.
func DefaultConfig() AnalyzerConfig {
	return AnalyzerConfig{
		StaleThreshold:   2 * 365 * 24 * time.Hour, // 2 years
		WarningThreshold: 365 * 24 * time.Hour,     // 1 year
		MaxConcurrent:    10,
	}
}

// Analyzer performs health analysis on Go dependencies.
type Analyzer struct {
	config   AnalyzerConfig
	proxy    *ProxyClient
	resolver *Resolver
	github   *GitHubClient
	gitlab   *GitLabClient
	cache    *cache.FileCache
}

// AnalyzerOption configures an Analyzer.
type AnalyzerOption func(*Analyzer)

// WithAnalyzerConfig sets the analyzer configuration.
func WithAnalyzerConfig(cfg AnalyzerConfig) AnalyzerOption {
	return func(a *Analyzer) {
		a.config = cfg
	}
}

// WithProxyClient sets the Go module proxy client.
func WithProxyClient(p *ProxyClient) AnalyzerOption {
	return func(a *Analyzer) {
		a.proxy = p
	}
}

// WithResolver sets the module path resolver.
func WithResolver(r *Resolver) AnalyzerOption {
	return func(a *Analyzer) {
		a.resolver = r
	}
}

// WithGitHub sets the GitHub client.
func WithGitHub(g *GitHubClient) AnalyzerOption {
	return func(a *Analyzer) {
		a.github = g
	}
}

// WithGitLab sets the GitLab client.
func WithGitLab(g *GitLabClient) AnalyzerOption {
	return func(a *Analyzer) {
		a.gitlab = g
	}
}

// WithCache sets the file cache.
func WithFileCache(c *cache.FileCache) AnalyzerOption {
	return func(a *Analyzer) {
		a.cache = c
	}
}

// NewAnalyzer creates a new health analyzer with the given options.
func NewAnalyzer(opts ...AnalyzerOption) *Analyzer {
	a := &Analyzer{
		config: DefaultConfig(),
	}

	for _, opt := range opts {
		opt(a)
	}

	// Initialize defaults if not provided
	if a.proxy == nil {
		a.proxy = NewProxyClient()
	}
	if a.resolver == nil {
		a.resolver = NewResolver()
	}
	if a.github == nil {
		a.github = NewGitHubClient()
	}

	return a
}

// Analyze performs health analysis on the given dependencies.
func (a *Analyzer) Analyze(ctx context.Context, deps []gomod.Dependency) ([]DependencyHealth, error) {
	type result struct {
		index  int
		health DependencyHealth
		err    error
	}

	sem := make(chan struct{}, a.config.MaxConcurrent)
	results := make(chan result, len(deps))

	var wg sync.WaitGroup
	for i, dep := range deps {
		wg.Add(1)
		go func(idx int, d gomod.Dependency) {
			defer wg.Done()

			sem <- struct{}{}
			defer func() { <-sem }()

			h, err := a.analyzeDep(ctx, d)
			results <- result{index: idx, health: h, err: err}
		}(i, dep)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	healths := make([]DependencyHealth, len(deps))
	var errs []string

	for r := range results {
		if r.err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", deps[r.index].Path, r.err))
			// Still set what we can
			healths[r.index] = r.health
		} else {
			healths[r.index] = r.health
		}
	}

	return healths, nil
}

// analyzeDep performs health analysis on a single dependency.
func (a *Analyzer) analyzeDep(ctx context.Context, dep gomod.Dependency) (DependencyHealth, error) {
	h := DependencyHealth{
		ModulePath:     dep.Path,
		Version:        dep.Version,
		Direct:         dep.Direct,
		Classification: ClassUnknown,
	}

	// Skip stdlib modules
	if gomod.IsStdlib(dep.Path) {
		h.Classification = ClassHealthy
		h.Reason = "Standard library"
		return h, nil
	}

	// Step 1: Get module info from proxy
	versionInfo, err := a.proxy.GetModuleInfo(ctx, dep.Path, dep.Version)
	if err != nil {
		// Non-fatal — we can still try repo resolution
		h.Reason = fmt.Sprintf("Could not fetch proxy data: %v", err)
	} else {
		h.VersionInfo = versionInfo
	}

	// Step 2: Resolve repository
	var originURL string
	if versionInfo != nil {
		originURL = versionInfo.OriginURL
	}

	repoInfo, err := a.resolver.Resolve(ctx, dep.Path, originURL)
	if err != nil {
		h.Reason = fmt.Sprintf("Could not resolve repository: %v", err)
	}
	h.Repo = repoInfo

	// Step 3: Fetch repo health signals
	if repoInfo != nil {
		switch repoInfo.Host {
		case HostGitHub:
			signals, err := a.github.GetRepoHealth(ctx, repoInfo.Owner, repoInfo.Repo)
			if err == nil {
				h.RepoHealth = signals
			}
		case HostGitLab:
			if a.gitlab != nil {
				signals, err := a.gitlab.GetRepoHealth(ctx, repoInfo.Owner, repoInfo.Repo)
				if err == nil {
					h.RepoHealth = signals
				}
			}
		}
	}

	// Step 4: Probe for newer major versions
	if basePath, major, ok := extractMajorVersion(dep.Path); ok {
		if newerVersion := a.probeNewerMajorVersion(ctx, basePath, major); newerVersion != "" {
			h.NewerMajorVersion = newerVersion
		}
	}

	// Step 5: Classify
	h.Classification, h.Reason = a.classify(h)

	return h, nil
}

// classify determines the health classification based on all available signals.
// It uses a two-factor approach: tag age is the primary signal, but recent
// repository activity (pushes/commits) can upgrade a STALE/WARNING to HEALTHY
// when the project is actively maintained despite infrequent releases.
func (a *Analyzer) classify(h DependencyHealth) (Classification, string) {
	now := time.Now()

	// Check for archived repository (highest priority)
	if h.RepoHealth != nil && h.RepoHealth.Available && h.RepoHealth.Archived {
		return ClassArchived, "Repository is archived on " + string(h.Repo.Host)
	}

	// Check release staleness with repo activity override.
	// Use the smaller of WarningThreshold and StaleThreshold as the entry gate,
	// since users may configure StaleThreshold < WarningThreshold.
	if h.VersionInfo != nil && !h.VersionInfo.LatestTime.IsZero() {
		tagAge := now.Sub(h.VersionInfo.LatestTime)
		minThreshold := a.config.WarningThreshold
		if a.config.StaleThreshold < minThreshold {
			minThreshold = a.config.StaleThreshold
		}

		if tagAge > minThreshold {
			// Two-factor check: if repo has recent pushes, the project is
			// actively maintained even if tags are old (common for golang.org/x/* repos)
			if isRepoActiveFor(h, a.config.WarningThreshold) {
				pushAge := now.Sub(h.RepoHealth.LastPush)
				reason := fmt.Sprintf("Latest tag %s old (repo active, last push %s ago)",
					formatDuration(tagAge), formatDuration(pushAge))
				return ClassHealthy, reason
			}

			// No repo activity data or repo is also inactive — classify by tag age
			if tagAge > a.config.StaleThreshold {
				reason := fmt.Sprintf("No releases in %s", formatDuration(tagAge))
				if h.RepoHealth != nil && h.RepoHealth.Available && !h.RepoHealth.LastPush.IsZero() {
					pushAge := now.Sub(h.RepoHealth.LastPush)
					reason += fmt.Sprintf(" | Last push: %s ago", formatDuration(pushAge))
				}
				return ClassStale, reason
			}

			reason := fmt.Sprintf("No releases in %s", formatDuration(tagAge))
			if h.RepoHealth != nil && h.RepoHealth.Available && h.RepoHealth.OpenIssues > 50 {
				reason += fmt.Sprintf(" | %d open issues", h.RepoHealth.OpenIssues)
			}
			return ClassWarning, reason
		}
	}

	// If we have repo health but no version info, use push date
	if h.RepoHealth != nil && h.RepoHealth.Available && h.VersionInfo == nil {
		if !h.RepoHealth.LastPush.IsZero() {
			pushAge := now.Sub(h.RepoHealth.LastPush)
			if pushAge > a.config.StaleThreshold {
				return ClassStale, fmt.Sprintf("No activity in %s", formatDuration(pushAge))
			}
			if pushAge > a.config.WarningThreshold {
				return ClassWarning, fmt.Sprintf("Low activity | Last push: %s ago", formatDuration(pushAge))
			}
		}
	}

	// If no data at all
	if h.VersionInfo == nil && (h.RepoHealth == nil || !h.RepoHealth.Available) {
		return ClassUnknown, "Could not fetch health data"
	}

	return ClassHealthy, ""
}

// isRepoActiveFor checks whether the repo has recent push activity.
func isRepoActiveFor(h DependencyHealth, warningThreshold time.Duration) bool {
	if h.RepoHealth == nil || !h.RepoHealth.Available || h.RepoHealth.LastPush.IsZero() {
		return false
	}
	pushAge := time.Since(h.RepoHealth.LastPush)
	return pushAge <= warningThreshold
}

// formatDuration formats a duration into a human-readable string.
func formatDuration(d time.Duration) string {
	days := int(d.Hours() / 24)

	if days < 30 {
		return fmt.Sprintf("%d days", days)
	}

	months := days / 30
	if months < 12 {
		return fmt.Sprintf("%d months", months)
	}

	years := months / 12
	remainingMonths := months % 12
	if remainingMonths == 0 {
		return fmt.Sprintf("%d years", years)
	}
	return fmt.Sprintf("%d years, %d months", years, remainingMonths)
}

// extractMajorVersion extracts the base module path and major version number
// from a module path with a major version suffix.
// For example: "github.com/google/go-github/v68" -> ("github.com/google/go-github", 68, true)
// For paths without a version suffix: "github.com/spf13/cobra" -> ("", 0, false)
func extractMajorVersion(modulePath string) (basePath string, major int, ok bool) {
	lastSlash := strings.LastIndex(modulePath, "/")
	if lastSlash < 0 {
		return "", 0, false
	}

	suffix := modulePath[lastSlash+1:]
	if len(suffix) < 2 || suffix[0] != 'v' {
		return "", 0, false
	}

	n, err := strconv.Atoi(suffix[1:])
	if err != nil || n < 2 {
		return "", 0, false
	}

	return modulePath[:lastSlash], n, true
}

// buildMajorVersionPath constructs a module path with a major version suffix.
func buildMajorVersionPath(basePath string, major int) string {
	return fmt.Sprintf("%s/v%d", basePath, major)
}

// probeNewerMajorVersion checks the proxy for newer major versions of a module.
// It probes forward from the current major version up to maxMajorVersionProbes ahead.
// Returns the latest version string found (e.g., "v71.0.0") or empty if none exists.
func (a *Analyzer) probeNewerMajorVersion(ctx context.Context, basePath string, currentMajor int) string {
	var latestVersion string

	for i := 1; i <= maxMajorVersionProbes; i++ {
		nextMajor := currentMajor + i
		nextPath := buildMajorVersionPath(basePath, nextMajor)

		version, exists := a.proxy.CheckModuleExists(ctx, nextPath)
		if !exists {
			break
		}

		latestVersion = version
	}

	return latestVersion
}
