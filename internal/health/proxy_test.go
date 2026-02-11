package health_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Drafteame/modcheck/internal/health"
)

func TestProxy_EscapeModulePath(t *testing.T) {
	// We test this indirectly by checking what URL the proxy client requests
	tests := []struct {
		modulePath  string
		wantURLPart string
	}{
		{"github.com/spf13/cobra", "github.com/spf13/cobra"},
		{"github.com/Azure/go-autorest", "github.com/!azure/go-autorest"},
		{"github.com/DataDog/dd-trace-go", "github.com/!data!dog/dd-trace-go"},
		{"golang.org/x/text", "golang.org/x/text"},
	}

	for _, tt := range tests {
		t.Run(tt.modulePath, func(t *testing.T) {
			var requestedURL string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestedURL = r.URL.Path
				expectedLatest := fmt.Sprintf("/%s/@latest", tt.wantURLPart)
				if requestedURL == expectedLatest {
					_, _ = fmt.Fprintf(w, `{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}`)
					return
				}
				http.NotFound(w, r)
			}))
			defer server.Close()

			client := health.NewProxyClient(
				health.WithProxyBaseURL(server.URL),
				health.WithProxyHTTPClient(server.Client()),
			)

			_, err := client.GetModuleInfo(context.Background(), tt.modulePath, "v1.0.0")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// Verify the correct escaped path was requested
			if !strings.Contains(requestedURL, tt.wantURLPart) {
				t.Errorf("requested URL %q does not contain expected escaped path %q", requestedURL, tt.wantURLPart)
			}
		})
	}
}

func TestProxy_LatestEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/github.com/foo/bar/@latest" {
			_, _ = fmt.Fprintf(w, `{
				"Version": "v1.2.0",
				"Time": "2024-06-15T10:30:00Z",
				"Origin": {
					"VCS": "git",
					"URL": "https://github.com/foo/bar",
					"Hash": "abc123",
					"Ref": "refs/tags/v1.2.0"
				}
			}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	client := health.NewProxyClient(
		health.WithProxyBaseURL(server.URL),
		health.WithProxyHTTPClient(server.Client()),
	)

	info, err := client.GetModuleInfo(context.Background(), "github.com/foo/bar", "v1.0.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.LatestVersion != "v1.2.0" {
		t.Errorf("latest version = %q, want %q", info.LatestVersion, "v1.2.0")
	}

	if info.LatestTime.IsZero() {
		t.Error("latest time should not be zero")
	}

	if info.OriginURL != "https://github.com/foo/bar" {
		t.Errorf("origin URL = %q, want %q", info.OriginURL, "https://github.com/foo/bar")
	}

	if info.CurrentVersion != "v1.0.0" {
		t.Errorf("current version = %q, want %q", info.CurrentVersion, "v1.0.0")
	}
}

func TestProxy_LatestEndpointNoOrigin(t *testing.T) {
	// Some modules may not have an Origin field
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/golang.org/x/text/@latest" {
			_, _ = fmt.Fprintf(w, `{"Version":"v0.14.0","Time":"2024-03-01T00:00:00Z"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	client := health.NewProxyClient(
		health.WithProxyBaseURL(server.URL),
		health.WithProxyHTTPClient(server.Client()),
	)

	info, err := client.GetModuleInfo(context.Background(), "golang.org/x/text", "v0.13.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.LatestVersion != "v0.14.0" {
		t.Errorf("latest version = %q, want %q", info.LatestVersion, "v0.14.0")
	}

	if info.OriginURL != "" {
		t.Errorf("origin URL = %q, want empty", info.OriginURL)
	}
}

func TestProxy_LatestEndpointFailure(t *testing.T) {
	// Server that returns 404 for everything
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()

	client := health.NewProxyClient(
		health.WithProxyBaseURL(server.URL),
		health.WithProxyHTTPClient(server.Client()),
	)

	_, err := client.GetModuleInfo(context.Background(), "github.com/nonexistent/mod", "v1.0.0")
	if err == nil {
		t.Fatal("expected error when /@latest returns 404, got nil")
	}
}

func TestProxy_CheckModuleExists(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/github.com/google/go-github/v71/@latest":
			_, _ = fmt.Fprintf(w, `{"Version":"v71.0.0","Time":"2025-04-07T00:00:00Z"}`)
		case "/github.com/google/go-github/v70/@latest":
			_, _ = fmt.Fprintf(w, `{"Version":"v70.0.0","Time":"2025-03-17T00:00:00Z"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := health.NewProxyClient(
		health.WithProxyBaseURL(server.URL),
		health.WithProxyHTTPClient(server.Client()),
	)

	// Existing module
	version, ok := client.CheckModuleExists(context.Background(), "github.com/google/go-github/v71")
	if !ok {
		t.Fatal("expected v71 to exist")
	}
	if version != "v71.0.0" {
		t.Errorf("version = %q, want %q", version, "v71.0.0")
	}

	// Non-existing module
	_, ok = client.CheckModuleExists(context.Background(), "github.com/google/go-github/v99")
	if ok {
		t.Fatal("expected v99 to not exist")
	}
}

func TestProxy_CheckModuleExistsNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()

	client := health.NewProxyClient(
		health.WithProxyBaseURL(server.URL),
		health.WithProxyHTTPClient(server.Client()),
	)

	_, ok := client.CheckModuleExists(context.Background(), "github.com/nonexistent/mod/v2")
	if ok {
		t.Fatal("expected module to not exist")
	}
}
