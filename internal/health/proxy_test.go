package health_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Drafteame/vulnerability-check-go/internal/health"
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
				// Return minimal valid responses
				if requestedURL == fmt.Sprintf("/%s/@v/list", tt.wantURLPart) {
					fmt.Fprintln(w, "v1.0.0")
					return
				}
				if requestedURL == fmt.Sprintf("/%s/@v/v1.0.0.info", tt.wantURLPart) {
					fmt.Fprintf(w, `{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}`)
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
		})
	}
}

func TestProxy_ParseVersionInfo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/github.com/foo/bar/@v/list":
			fmt.Fprintln(w, "v1.0.0\nv1.1.0\nv1.2.0")
		case "/github.com/foo/bar/@v/v1.2.0.info":
			fmt.Fprintf(w, `{
				"Version": "v1.2.0",
				"Time": "2024-06-15T10:30:00Z",
				"Origin": {
					"VCS": "git",
					"URL": "https://github.com/foo/bar",
					"Hash": "abc123",
					"Ref": "refs/tags/v1.2.0"
				}
			}`)
		default:
			http.NotFound(w, r)
		}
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

func TestProxy_ParseVersionList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/github.com/test/mod/@v/list":
			fmt.Fprintln(w, "v0.1.0\nv0.2.0\nv1.0.0\nv1.1.0")
		case "/github.com/test/mod/@v/v1.1.0.info":
			fmt.Fprintf(w, `{"Version":"v1.1.0","Time":"2024-01-01T00:00:00Z"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := health.NewProxyClient(
		health.WithProxyBaseURL(server.URL),
		health.WithProxyHTTPClient(server.Client()),
	)

	info, err := client.GetModuleInfo(context.Background(), "github.com/test/mod", "v0.2.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(info.AllVersions) != 4 {
		t.Errorf("all versions count = %d, want 4", len(info.AllVersions))
	}

	if info.LatestVersion != "v1.1.0" {
		t.Errorf("latest version = %q, want %q", info.LatestVersion, "v1.1.0")
	}
}
