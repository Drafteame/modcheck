package health

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Drafteame/vulnerability-check-go/internal/cache"
	"github.com/Drafteame/vulnerability-check-go/internal/gomod"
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

	// Step 4: Classify
	h.Classification, h.Reason = a.classify(h)

	return h, nil
}

// classify determines the health classification based on all available signals.
func (a *Analyzer) classify(h DependencyHealth) (Classification, string) {
	now := time.Now()

	// Check for archived repository (highest priority)
	if h.RepoHealth != nil && h.RepoHealth.Available && h.RepoHealth.Archived {
		return ClassArchived, "Repository is archived on " + string(h.Repo.Host)
	}

	// Check release staleness
	if h.VersionInfo != nil && !h.VersionInfo.LatestTime.IsZero() {
		age := now.Sub(h.VersionInfo.LatestTime)

		if age > a.config.StaleThreshold {
			reason := fmt.Sprintf("No releases in %s", formatDuration(age))

			// Add repo activity info if available
			if h.RepoHealth != nil && h.RepoHealth.Available && !h.RepoHealth.LastPush.IsZero() {
				pushAge := now.Sub(h.RepoHealth.LastPush)
				reason += fmt.Sprintf(" | Last push: %s ago", formatDuration(pushAge))
			}

			return ClassStale, reason
		}

		if age > a.config.WarningThreshold {
			reason := fmt.Sprintf("No releases in %s", formatDuration(age))

			// Add open issues info if available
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
