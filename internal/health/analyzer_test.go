package health_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Drafteame/vulnerability-check-go/internal/gomod"
	"github.com/Drafteame/vulnerability-check-go/internal/health"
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
		// Handle any /@v/list request
		if len(r.URL.Path) > 0 {
			if r.URL.Path[len(r.URL.Path)-4:] == "list" {
				w.Write([]byte(latestVersion + "\n"))
				return
			}
			if r.URL.Path[len(r.URL.Path)-4:] == "info" {
				json.NewEncoder(w).Encode(map[string]interface{}{
					"Version": latestVersion,
					"Time":    publishTime.Format(time.RFC3339),
				})
				return
			}
		}
		http.NotFound(w, r)
	})
}

func TestAnalyzer_Archived(t *testing.T) {
	// For archived test, we need a GitHub mock that returns archived=true
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{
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
