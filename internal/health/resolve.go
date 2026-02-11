package health

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Resolver resolves Go module paths to repository information.
type Resolver struct {
	client *http.Client
}

// ResolverOption configures a Resolver.
type ResolverOption func(*Resolver)

// WithResolverHTTPClient sets a custom HTTP client for the resolver.
func WithResolverHTTPClient(c *http.Client) ResolverOption {
	return func(r *Resolver) {
		r.client = c
	}
}

// NewResolver creates a new module path resolver.
func NewResolver(opts ...ResolverOption) *Resolver {
	r := &Resolver{
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}

	for _, opt := range opts {
		opt(r)
	}

	return r
}

// Resolve determines the repository hosting information for a Go module.
// It tries multiple strategies in order:
// 1. If originURL is provided (from proxy), parse it directly.
// 2. Try well-known host patterns (github.com, gitlab.com).
// 3. Fall back to the go-import meta tag resolution.
func (r *Resolver) Resolve(ctx context.Context, modulePath string, originURL string) (*RepoInfo, error) {
	// Strategy 1: Parse the origin URL from the proxy
	if originURL != "" {
		if info := parseRepoURL(originURL); info != nil {
			return info, nil
		}
	}

	// Strategy 2: Well-known host patterns
	if info := resolveWellKnownHost(modulePath); info != nil {
		return info, nil
	}

	// Strategy 3: go-import meta tag
	info, err := r.resolveGoImportMeta(ctx, modulePath)
	if err != nil {
		// Return unknown rather than error — we can still do partial analysis
		return &RepoInfo{
			Host: HostUnknown,
			URL:  "",
		}, nil
	}

	return info, nil
}

// resolveWellKnownHost tries to extract repo info from well-known hosting patterns.
func resolveWellKnownHost(modulePath string) *RepoInfo {
	parts := strings.Split(modulePath, "/")

	host := parts[0]

	// gopkg.in needs special handling before the len(parts) < 3 guard,
	// because gopkg.in/yaml.v3 has only 2 parts.
	if host == "gopkg.in" {
		return resolveGopkgIn(parts[1:])
	}

	if len(parts) < 3 {
		return nil
	}

	switch {
	case host == "golang.org" && len(parts) >= 3 && parts[1] == "x":
		// golang.org/x/* repos are mirrored at github.com/golang/*
		repo := parts[2]
		repo = stripVersionSuffix(repo)
		if repo != "" {
			return &RepoInfo{
				Host:  HostGitHub,
				URL:   fmt.Sprintf("https://github.com/golang/%s", repo),
				Owner: "golang",
				Repo:  repo,
			}
		}
		return nil

	case host == "github.com":
		owner := parts[1]
		repo := parts[2]
		// Strip version suffix like /v2, /v3
		repo = stripVersionSuffix(repo)
		return &RepoInfo{
			Host:  HostGitHub,
			URL:   fmt.Sprintf("https://github.com/%s/%s", owner, repo),
			Owner: owner,
			Repo:  repo,
		}

	case host == "gitlab.com":
		owner := parts[1]
		repo := parts[2]
		repo = stripVersionSuffix(repo)
		return &RepoInfo{
			Host:  HostGitLab,
			URL:   fmt.Sprintf("https://gitlab.com/%s/%s", owner, repo),
			Owner: owner,
			Repo:  repo,
		}

	default:
		return nil
	}
}

// parseRepoURL parses a VCS URL to extract hosting information.
func parseRepoURL(rawURL string) *RepoInfo {
	// Normalize: remove .git suffix, handle various URL formats
	url := strings.TrimSuffix(rawURL, ".git")
	url = strings.TrimPrefix(url, "https://")
	url = strings.TrimPrefix(url, "http://")

	// Handle git@ style URLs: git@github.com:owner/repo
	if strings.HasPrefix(url, "git@") {
		url = strings.TrimPrefix(url, "git@")
		url = strings.Replace(url, ":", "/", 1)
	}

	// Map go.googlesource.com repos to their GitHub mirrors.
	// All golang.org/x/* repos are mirrored at github.com/golang/*
	// e.g., "go.googlesource.com/vuln" -> github.com/golang/vuln
	if strings.HasPrefix(url, "go.googlesource.com/") {
		parts := strings.SplitN(url, "/", 2)
		if len(parts) == 2 && parts[1] != "" {
			return &RepoInfo{
				Host:  HostGitHub,
				URL:   fmt.Sprintf("https://github.com/golang/%s", parts[1]),
				Owner: "golang",
				Repo:  parts[1],
			}
		}
		return nil
	}

	parts := strings.Split(url, "/")
	if len(parts) < 3 {
		return nil
	}

	host := parts[0]

	switch {
	case strings.Contains(host, "github.com"):
		return &RepoInfo{
			Host:  HostGitHub,
			URL:   fmt.Sprintf("https://github.com/%s/%s", parts[1], parts[2]),
			Owner: parts[1],
			Repo:  parts[2],
		}
	case strings.Contains(host, "gitlab.com"):
		return &RepoInfo{
			Host:  HostGitLab,
			URL:   fmt.Sprintf("https://gitlab.com/%s/%s", parts[1], parts[2]),
			Owner: parts[1],
			Repo:  parts[2],
		}
	default:
		return nil
	}
}

// goImportMetaRegex matches the go-import meta tag content.
// Format: <meta name="go-import" content="root-path vcs repo-url">
var goImportMetaRegex = regexp.MustCompile(`<meta\s+name="go-import"\s+content="([^"]+)"`)

// resolveGoImportMeta fetches the go-import meta tag from the module's vanity URL.
func (r *Resolver) resolveGoImportMeta(ctx context.Context, modulePath string) (*RepoInfo, error) {
	// Use the module root (first 3 path elements max) for the meta tag query
	root := moduleRoot(modulePath)
	url := fmt.Sprintf("https://%s?go-get=1", root)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("meta tag fetch returned status %d", resp.StatusCode)
	}

	// Read a limited amount of HTML (meta tags should be in the head)
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}

	matches := goImportMetaRegex.FindSubmatch(body)
	if matches == nil {
		return nil, fmt.Errorf("no go-import meta tag found for %s", modulePath)
	}

	// Parse: "root-path vcs repo-url"
	fields := strings.Fields(string(matches[1]))
	if len(fields) < 3 {
		return nil, fmt.Errorf("invalid go-import content: %s", string(matches[1]))
	}

	repoURL := fields[2]
	if info := parseRepoURL(repoURL); info != nil {
		return info, nil
	}

	return &RepoInfo{
		Host: HostUnknown,
		URL:  repoURL,
	}, nil
}

// moduleRoot extracts the module root from a module path.
// For most modules, this is the first 3 path elements (host/owner/repo).
// For vanity URLs like "gorm.io/gorm", it's the first 2 elements.
func moduleRoot(modulePath string) string {
	parts := strings.Split(modulePath, "/")

	// For known 2-element vanity patterns (e.g., gorm.io/gorm, gopkg.in/yaml.v3)
	if len(parts) >= 2 {
		host := parts[0]
		if !strings.Contains(host, "github.com") &&
			!strings.Contains(host, "gitlab.com") &&
			!strings.Contains(host, "bitbucket.org") {
			// Vanity URL — use first 2 elements
			if len(parts) >= 3 {
				// But check if third element looks like a version (v2, v3, etc.)
				if isVersionElement(parts[2]) {
					return strings.Join(parts[:2], "/")
				}
				return strings.Join(parts[:3], "/")
			}
			return strings.Join(parts[:2], "/")
		}
	}

	// Standard hosting: use first 3 elements
	if len(parts) > 3 {
		return strings.Join(parts[:3], "/")
	}
	return modulePath
}

// isVersionElement returns true if the path element is a version suffix (v2, v3, etc.)
func isVersionElement(s string) bool {
	if len(s) < 2 {
		return false
	}
	if s[0] != 'v' {
		return false
	}
	for _, c := range s[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// stripVersionSuffix removes a trailing version suffix from a repo name.
// e.g., "v2" -> "" (shouldn't happen in practice since it's a path element)
func stripVersionSuffix(s string) string {
	if isVersionElement(s) {
		return ""
	}
	return s
}

// resolveGopkgIn maps gopkg.in import paths to their GitHub repositories.
// Rules (see https://labix.org/gopkg.in):
//   - gopkg.in/pkg.vN       -> github.com/go-pkg/pkg
//   - gopkg.in/user/pkg.vN  -> github.com/user/pkg
func resolveGopkgIn(pathParts []string) *RepoInfo {
	if len(pathParts) == 0 {
		return nil
	}

	switch len(pathParts) {
	case 1:
		// gopkg.in/pkg.vN -> github.com/go-pkg/pkg
		pkg := stripGopkgVersion(pathParts[0])
		if pkg == "" {
			return nil
		}
		owner := "go-" + pkg
		return &RepoInfo{
			Host:  HostGitHub,
			URL:   fmt.Sprintf("https://github.com/%s/%s", owner, pkg),
			Owner: owner,
			Repo:  pkg,
		}

	default:
		// gopkg.in/user/pkg.vN -> github.com/user/pkg
		// (extra path elements beyond user/pkg are ignored)
		user := pathParts[0]
		pkg := stripGopkgVersion(pathParts[1])
		if pkg == "" {
			return nil
		}
		return &RepoInfo{
			Host:  HostGitHub,
			URL:   fmt.Sprintf("https://github.com/%s/%s", user, pkg),
			Owner: user,
			Repo:  pkg,
		}
	}
}

// stripGopkgVersion removes the .vN suffix from a gopkg.in package name.
// e.g., "yaml.v3" -> "yaml", "mgo.v2" -> "mgo"
// Returns empty string if the input has no recognisable package name.
func stripGopkgVersion(s string) string {
	if idx := strings.LastIndex(s, "."); idx > 0 {
		suffix := s[idx+1:]
		if len(suffix) >= 2 && suffix[0] == 'v' {
			allDigits := true
			for _, c := range suffix[1:] {
				if c < '0' || c > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return s[:idx]
			}
		}
	}
	// No .vN suffix — return as-is (could be a sub-package path element)
	return s
}
