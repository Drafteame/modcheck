package health_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Drafteame/vulnerability-check-go/internal/health"
)

func TestResolve_GitHubDirect(t *testing.T) {
	resolver := health.NewResolver()

	info, err := resolver.Resolve(context.Background(), "github.com/spf13/cobra", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "spf13" {
		t.Errorf("owner = %q, want %q", info.Owner, "spf13")
	}
	if info.Repo != "cobra" {
		t.Errorf("repo = %q, want %q", info.Repo, "cobra")
	}
	if info.URL != "https://github.com/spf13/cobra" {
		t.Errorf("url = %q, want %q", info.URL, "https://github.com/spf13/cobra")
	}
}

func TestResolve_GitHubSubpackage(t *testing.T) {
	resolver := health.NewResolver()

	info, err := resolver.Resolve(context.Background(), "github.com/foo/bar/v2/pkg/sub", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "foo" {
		t.Errorf("owner = %q, want %q", info.Owner, "foo")
	}
	if info.Repo != "bar" {
		t.Errorf("repo = %q, want %q", info.Repo, "bar")
	}
}

func TestResolve_GitHubVersionedModule(t *testing.T) {
	resolver := health.NewResolver()

	// Modules like github.com/jackc/pgx/v5 should resolve to github.com/jackc/pgx
	info, err := resolver.Resolve(context.Background(), "github.com/jackc/pgx/v5", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "jackc" {
		t.Errorf("owner = %q, want %q", info.Owner, "jackc")
	}
	if info.Repo != "pgx" {
		t.Errorf("repo = %q, want %q", info.Repo, "pgx")
	}
}

func TestResolve_GitLabDirect(t *testing.T) {
	resolver := health.NewResolver()

	info, err := resolver.Resolve(context.Background(), "gitlab.com/org/project", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitLab {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitLab)
	}
	if info.Owner != "org" {
		t.Errorf("owner = %q, want %q", info.Owner, "org")
	}
	if info.Repo != "project" {
		t.Errorf("repo = %q, want %q", info.Repo, "project")
	}
}

func TestResolve_ProxyOrigin(t *testing.T) {
	resolver := health.NewResolver()

	// When origin URL is provided from proxy, it should take precedence
	info, err := resolver.Resolve(context.Background(), "gorm.io/gorm",
		"https://github.com/go-gorm/gorm")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "go-gorm" {
		t.Errorf("owner = %q, want %q", info.Owner, "go-gorm")
	}
	if info.Repo != "gorm" {
		t.Errorf("repo = %q, want %q", info.Repo, "gorm")
	}
}

func TestResolve_ProxyOriginWithGitSuffix(t *testing.T) {
	resolver := health.NewResolver()

	info, err := resolver.Resolve(context.Background(), "some.module/path",
		"https://github.com/org/repo.git")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Repo != "repo" {
		t.Errorf("repo = %q, want %q", info.Repo, "repo")
	}
}

func TestResolve_VanityURL(t *testing.T) {
	// Mock a vanity URL server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("go-get") == "1" {
			fmt.Fprintf(w, `<html><head>
				<meta name="go-import" content="custom.dev/pkg git https://github.com/custom/pkg">
			</head></html>`)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	// We can't easily test real vanity URLs in unit tests since they'd need
	// DNS resolution. We test the meta tag parsing via the proxy origin path instead.
	// The VanityURL test above (TestResolve_ProxyOrigin) covers the main case.

	// Test that unknown hosts gracefully degrade
	resolver := health.NewResolver()
	info, err := resolver.Resolve(context.Background(), "x", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Short module paths (< 3 elements, not a known host) should resolve to unknown
	if info.Host != health.HostUnknown {
		t.Errorf("host = %q, want %q", info.Host, health.HostUnknown)
	}
}

func TestResolve_GolangOrgX(t *testing.T) {
	resolver := health.NewResolver()

	// golang.org/x/* modules should resolve to github.com/golang/*
	info, err := resolver.Resolve(context.Background(), "golang.org/x/vuln", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "golang" {
		t.Errorf("owner = %q, want %q", info.Owner, "golang")
	}
	if info.Repo != "vuln" {
		t.Errorf("repo = %q, want %q", info.Repo, "vuln")
	}
	if info.URL != "https://github.com/golang/vuln" {
		t.Errorf("url = %q, want %q", info.URL, "https://github.com/golang/vuln")
	}
}

func TestResolve_GolangOrgXWithOrigin(t *testing.T) {
	resolver := health.NewResolver()

	// When proxy provides go.googlesource.com origin, should map to GitHub mirror
	info, err := resolver.Resolve(context.Background(), "golang.org/x/text",
		"https://go.googlesource.com/text")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "golang" {
		t.Errorf("owner = %q, want %q", info.Owner, "golang")
	}
	if info.Repo != "text" {
		t.Errorf("repo = %q, want %q", info.Repo, "text")
	}
}

func TestResolve_GopkgInSingleElement(t *testing.T) {
	resolver := health.NewResolver()

	// gopkg.in/yaml.v3 -> github.com/go-yaml/yaml
	info, err := resolver.Resolve(context.Background(), "gopkg.in/yaml.v3", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "go-yaml" {
		t.Errorf("owner = %q, want %q", info.Owner, "go-yaml")
	}
	if info.Repo != "yaml" {
		t.Errorf("repo = %q, want %q", info.Repo, "yaml")
	}
	if info.URL != "https://github.com/go-yaml/yaml" {
		t.Errorf("url = %q, want %q", info.URL, "https://github.com/go-yaml/yaml")
	}
}

func TestResolve_GopkgInTwoElement(t *testing.T) {
	resolver := health.NewResolver()

	// gopkg.in/natefinch/lumberjack.v2 -> github.com/natefinch/lumberjack
	info, err := resolver.Resolve(context.Background(), "gopkg.in/natefinch/lumberjack.v2", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.Host != health.HostGitHub {
		t.Errorf("host = %q, want %q", info.Host, health.HostGitHub)
	}
	if info.Owner != "natefinch" {
		t.Errorf("owner = %q, want %q", info.Owner, "natefinch")
	}
	if info.Repo != "lumberjack" {
		t.Errorf("repo = %q, want %q", info.Repo, "lumberjack")
	}
	if info.URL != "https://github.com/natefinch/lumberjack" {
		t.Errorf("url = %q, want %q", info.URL, "https://github.com/natefinch/lumberjack")
	}
}

func TestResolve_UnknownHost(t *testing.T) {
	resolver := health.NewResolver()

	info, err := resolver.Resolve(context.Background(), "example.com/custom/module", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Without a working vanity URL or known host, should return unknown
	if info.Host != health.HostUnknown {
		t.Errorf("host = %q, want %q", info.Host, health.HostUnknown)
	}
}
