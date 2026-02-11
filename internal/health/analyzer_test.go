package health_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Drafteame/modcheck/internal/gomod"
	"github.com/Drafteame/modcheck/internal/health"
)

// newTestAnalyzer creates an analyzer with a mock proxy server.
func newTestAnalyzer(t *testing.T, proxyHandler http.Handler, config health.AnalyzerConfig) *health.Analyzer {
	t.Helper()

	proxyServer := httptest.NewServer(proxyHandler)
	t.Cleanup(proxyServer.Close)

	proxy := health.NewProxyClient(
		health.WithProxyBaseURL(proxyServer.URL),
		health.WithProxyHTTPClient(proxyServer.Client()),
	)

	// Create a GitHub client with a mock server that returns "not found"
	// so we test classification based on proxy data alone
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(ghServer.Close)

	return health.NewAnalyzer(
		health.WithAnalyzerConfig(config),
		health.WithProxyClient(proxy),
	)
}

func makeProxyHandler(latestVersion string, publishTime time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Handle /@latest requests
		if strings.HasSuffix(r.URL.Path, "/@latest") {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Version": latestVersion,
				"Time":    publishTime.Format(time.RFC3339),
			})
			return
		}
		http.NotFound(w, r)
	})
}

func TestAnalyzer_Archived(t *testing.T) {
	// For archived test, we need a GitHub mock that returns archived=true
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"archived":   true,
			"pushed_at":  "2022-01-01T00:00:00Z",
			"updated_at": "2022-01-01T00:00:00Z",
		})
	}))
	defer ghServer.Close()

	proxyServer := httptest.NewServer(makeProxyHandler("v1.5.0", time.Now().Add(-3*365*24*time.Hour)))
	defer proxyServer.Close()

	// Create a custom GitHub client pointing to mock
	ghClient := health.NewTestGitHubClient(ghServer.URL, ghServer.Client())

	analyzer := health.NewAnalyzer(
		health.WithAnalyzerConfig(health.DefaultConfig()),
		health.WithProxyClient(health.NewProxyClient(
			health.WithProxyBaseURL(proxyServer.URL),
			health.WithProxyHTTPClient(proxyServer.Client()),
		)),
		health.WithGitHub(ghClient),
	)

	deps := []gomod.Dependency{
		{Path: "github.com/mitchellh/mapstructure", Version: "v1.5.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("results count = %d, want 1", len(results))
	}

	if results[0].Classification != health.ClassArchived {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassArchived)
	}
}

func TestAnalyzer_Stale(t *testing.T) {
	// Last release 3 years ago
	handler := makeProxyHandler("v1.0.0", time.Now().Add(-3*365*24*time.Hour))
	analyzer := newTestAnalyzer(t, handler, health.DefaultConfig())

	deps := []gomod.Dependency{
		{Path: "github.com/example/stale", Version: "v1.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].Classification != health.ClassStale {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassStale)
	}
}

func TestAnalyzer_Warning(t *testing.T) {
	// Last release 14 months ago (within warning threshold but not stale)
	handler := makeProxyHandler("v1.0.0", time.Now().Add(-14*30*24*time.Hour))
	analyzer := newTestAnalyzer(t, handler, health.DefaultConfig())

	deps := []gomod.Dependency{
		{Path: "github.com/example/warning", Version: "v1.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].Classification != health.ClassWarning {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassWarning)
	}
}

func TestAnalyzer_Healthy(t *testing.T) {
	// Last release 2 months ago
	handler := makeProxyHandler("v1.0.0", time.Now().Add(-2*30*24*time.Hour))
	analyzer := newTestAnalyzer(t, handler, health.DefaultConfig())

	deps := []gomod.Dependency{
		{Path: "github.com/example/healthy", Version: "v1.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].Classification != health.ClassHealthy {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassHealthy)
	}
}

func TestAnalyzer_CustomThreshold(t *testing.T) {
	// Last release 8 months ago
	handler := makeProxyHandler("v1.0.0", time.Now().Add(-8*30*24*time.Hour))

	config := health.DefaultConfig()
	config.StaleThreshold = 6 * 30 * 24 * time.Hour // 6 months

	analyzer := newTestAnalyzer(t, handler, config)

	deps := []gomod.Dependency{
		{Path: "github.com/example/custom", Version: "v1.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].Classification != health.ClassStale {
		t.Errorf("classification = %q, want %q (with 6-month threshold)", results[0].Classification, health.ClassStale)
	}
}

func TestAnalyzer_NoData(t *testing.T) {
	// Server that returns 404 for everything
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	analyzer := newTestAnalyzer(t, handler, health.DefaultConfig())

	deps := []gomod.Dependency{
		{Path: "example.com/unknown/module", Version: "v1.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// With no data available, should be UNKNOWN
	if results[0].Classification != health.ClassUnknown {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassUnknown)
	}
}

func TestAnalyzer_ConcurrentDeps(t *testing.T) {
	handler := makeProxyHandler("v1.0.0", time.Now().Add(-1*30*24*time.Hour))
	analyzer := newTestAnalyzer(t, handler, health.DefaultConfig())

	// Create many deps to test concurrency
	deps := make([]gomod.Dependency, 20)
	for i := range deps {
		deps[i] = gomod.Dependency{
			Path:    "github.com/example/dep" + string(rune('a'+i)),
			Version: "v1.0.0",
			Direct:  true,
		}
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(results) != 20 {
		t.Errorf("results count = %d, want 20", len(results))
	}
}

func TestAnalyzer_TagOldButRepoActive(t *testing.T) {
	// Tag is 14 months old (would normally be WARNING), but repo was pushed 1 week ago.
	// Two-factor logic should classify this as HEALTHY with a note.
	proxyServer := httptest.NewServer(makeProxyHandler("v1.1.4", time.Now().Add(-14*30*24*time.Hour)))
	defer proxyServer.Close()

	// GitHub mock returns recent push activity
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"archived":   false,
			"pushed_at":  time.Now().Add(-7 * 24 * time.Hour).Format(time.RFC3339),
			"updated_at": time.Now().Add(-7 * 24 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer ghServer.Close()

	ghClient := health.NewTestGitHubClient(ghServer.URL, ghServer.Client())

	analyzer := health.NewAnalyzer(
		health.WithAnalyzerConfig(health.DefaultConfig()),
		health.WithProxyClient(health.NewProxyClient(
			health.WithProxyBaseURL(proxyServer.URL),
			health.WithProxyHTTPClient(proxyServer.Client()),
		)),
		health.WithGitHub(ghClient),
	)

	deps := []gomod.Dependency{
		{Path: "github.com/golang/vuln", Version: "v1.1.3", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].Classification != health.ClassHealthy {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassHealthy)
	}

	// Should have a reason explaining the tag age and repo activity
	if !strings.Contains(results[0].Reason, "repo active") {
		t.Errorf("reason = %q, want it to contain 'repo active'", results[0].Reason)
	}
}

func TestAnalyzer_TagOldRepoAlsoOld(t *testing.T) {
	// Tag is 14 months old AND repo was pushed 2 years ago.
	// Should still be WARNING since repo is not active.
	proxyServer := httptest.NewServer(makeProxyHandler("v1.0.0", time.Now().Add(-14*30*24*time.Hour)))
	defer proxyServer.Close()

	// GitHub mock returns old push activity
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"archived":   false,
			"pushed_at":  time.Now().Add(-2 * 365 * 24 * time.Hour).Format(time.RFC3339),
			"updated_at": time.Now().Add(-2 * 365 * 24 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer ghServer.Close()

	ghClient := health.NewTestGitHubClient(ghServer.URL, ghServer.Client())

	analyzer := health.NewAnalyzer(
		health.WithAnalyzerConfig(health.DefaultConfig()),
		health.WithProxyClient(health.NewProxyClient(
			health.WithProxyBaseURL(proxyServer.URL),
			health.WithProxyHTTPClient(proxyServer.Client()),
		)),
		health.WithGitHub(ghClient),
	)

	deps := []gomod.Dependency{
		{Path: "github.com/example/inactive", Version: "v1.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].Classification != health.ClassWarning {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassWarning)
	}
}

func TestAnalyzer_TagStaleRepoActive(t *testing.T) {
	// Tag is 3 years old (STALE threshold), but repo was pushed 1 week ago.
	// Two-factor logic should classify this as HEALTHY with a note.
	proxyServer := httptest.NewServer(makeProxyHandler("v3.0.1", time.Now().Add(-3*365*24*time.Hour)))
	defer proxyServer.Close()

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"archived":   false,
			"pushed_at":  time.Now().Add(-7 * 24 * time.Hour).Format(time.RFC3339),
			"updated_at": time.Now().Add(-7 * 24 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer ghServer.Close()

	ghClient := health.NewTestGitHubClient(ghServer.URL, ghServer.Client())

	analyzer := health.NewAnalyzer(
		health.WithAnalyzerConfig(health.DefaultConfig()),
		health.WithProxyClient(health.NewProxyClient(
			health.WithProxyBaseURL(proxyServer.URL),
			health.WithProxyHTTPClient(proxyServer.Client()),
		)),
		health.WithGitHub(ghClient),
	)

	deps := []gomod.Dependency{
		{Path: "github.com/example/stale-tag-active-repo", Version: "v3.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].Classification != health.ClassHealthy {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassHealthy)
	}

	if !strings.Contains(results[0].Reason, "repo active") {
		t.Errorf("reason = %q, want it to contain 'repo active'", results[0].Reason)
	}
}

func TestAnalyzer_NewerMajorVersion(t *testing.T) {
	// Module uses /v68, but /v69 and /v70 exist on the proxy.
	// Should detect v70 as the newer major version.
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/v68/@latest"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Version": "v68.0.0",
				"Time":    time.Now().Add(-3 * 30 * 24 * time.Hour).Format(time.RFC3339),
			})
		case strings.HasSuffix(r.URL.Path, "/v69/@latest"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Version": "v69.2.0",
				"Time":    time.Now().Add(-2 * 30 * 24 * time.Hour).Format(time.RFC3339),
			})
		case strings.HasSuffix(r.URL.Path, "/v70/@latest"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"Version": "v70.0.0",
				"Time":    time.Now().Add(-1 * 30 * 24 * time.Hour).Format(time.RFC3339),
			})
		default:
			http.NotFound(w, r)
		}
	})

	analyzer := newTestAnalyzer(t, proxyHandler, health.DefaultConfig())

	deps := []gomod.Dependency{
		{Path: "github.com/google/go-github/v68", Version: "v68.0.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].NewerMajorVersion != "v70.0.0" {
		t.Errorf("newer major version = %q, want %q", results[0].NewerMajorVersion, "v70.0.0")
	}

	// Should be HEALTHY since v68.0.0 was released 3 months ago (within threshold)
	if results[0].Classification != health.ClassHealthy {
		t.Errorf("classification = %q, want %q", results[0].Classification, health.ClassHealthy)
	}
}

func TestAnalyzer_NoMajorVersionSuffix(t *testing.T) {
	// Module without a /vN suffix should not have NewerMajorVersion set
	handler := makeProxyHandler("v1.0.0", time.Now().Add(-2*30*24*time.Hour))
	analyzer := newTestAnalyzer(t, handler, health.DefaultConfig())

	deps := []gomod.Dependency{
		{Path: "github.com/spf13/cobra", Version: "v1.8.0", Direct: true},
	}

	results, err := analyzer.Analyze(context.Background(), deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if results[0].NewerMajorVersion != "" {
		t.Errorf("newer major version = %q, want empty", results[0].NewerMajorVersion)
	}
}
