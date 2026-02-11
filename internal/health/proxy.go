package health

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const (
	defaultProxyURL = "https://proxy.golang.org"
	proxyTimeout    = 15 * time.Second
)

// ProxyClient queries the Go module proxy for version and origin information.
type ProxyClient struct {
	client  *http.Client
	baseURL string
}

// ProxyOption configures a ProxyClient.
type ProxyOption func(*ProxyClient)

// WithProxyHTTPClient sets a custom HTTP client.
func WithProxyHTTPClient(c *http.Client) ProxyOption {
	return func(p *ProxyClient) {
		p.client = c
	}
}

// WithProxyBaseURL overrides the proxy base URL (for testing).
func WithProxyBaseURL(url string) ProxyOption {
	return func(p *ProxyClient) {
		p.baseURL = url
	}
}

// NewProxyClient creates a new Go module proxy client.
func NewProxyClient(opts ...ProxyOption) *ProxyClient {
	p := &ProxyClient{
		client: &http.Client{
			Timeout: proxyTimeout,
		},
		baseURL: defaultProxyURL,
	}

	for _, opt := range opts {
		opt(p)
	}

	return p
}

// GetModuleInfo fetches the latest version info for a module.
// It uses the /@latest endpoint which correctly resolves the highest semver
// version, excluding pre-releases and retracted versions.
func (p *ProxyClient) GetModuleInfo(ctx context.Context, modulePath, currentVersion string) (*ModuleVersionInfo, error) {
	escaped := escapeModulePath(modulePath)

	info := &ModuleVersionInfo{
		CurrentVersion: currentVersion,
	}

	// Query /@latest — the proxy resolves the correct latest semver version
	latestInfo, err := p.getLatestInfo(ctx, escaped)
	if err != nil {
		return nil, fmt.Errorf("fetching latest info for %s: %w", modulePath, err)
	}

	info.LatestVersion = latestInfo.Version
	info.LatestTime = latestInfo.Time

	if latestInfo.Origin != nil && latestInfo.Origin.URL != "" {
		info.OriginURL = latestInfo.Origin.URL
	}

	return info, nil
}

// proxyVersionInfo is the JSON structure returned by /@v/{version}.info.
type proxyVersionInfo struct {
	Version string       `json:"Version"`
	Time    time.Time    `json:"Time"`
	Origin  *proxyOrigin `json:"Origin,omitempty"`
}

type proxyOrigin struct {
	VCS  string `json:"VCS"`
	URL  string `json:"URL"`
	Hash string `json:"Hash"`
	Ref  string `json:"Ref"`
}

// getLatestInfo fetches the latest version info from the /@latest endpoint.
// The proxy resolves the correct latest semver version, handling pre-releases,
// retracted versions, and major version suffixes correctly.
func (p *ProxyClient) getLatestInfo(ctx context.Context, escapedPath string) (*proxyVersionInfo, error) {
	url := fmt.Sprintf("%s/%s/@latest", p.baseURL, escapedPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy returned status %d for %s", resp.StatusCode, url)
	}

	var info proxyVersionInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("decoding latest info: %w", err)
	}

	return &info, nil
}

// CheckModuleExists checks whether a module path exists on the proxy.
// It hits /@latest and returns the version string if the module exists,
// or empty string and false if it doesn't (404 or error).
// This is used to probe for newer major versions (e.g., /v69, /v70, /v71).
func (p *ProxyClient) CheckModuleExists(ctx context.Context, modulePath string) (string, bool) {
	escaped := escapeModulePath(modulePath)
	url := fmt.Sprintf("%s/%s/@latest", p.baseURL, escaped)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return "", false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", false
	}

	var info proxyVersionInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return "", false
	}

	return info.Version, true
}

// escapeModulePath escapes a module path for use in proxy URLs.
// Uppercase letters are replaced with '!' followed by the lowercase letter.
// e.g., "github.com/Azure/go-autorest" -> "github.com/!azure/go-autorest"
func escapeModulePath(path string) string {
	var b strings.Builder
	for _, r := range path {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
