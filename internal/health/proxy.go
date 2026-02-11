package health

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

// GetModuleInfo fetches version list and latest version info for a module.
func (p *ProxyClient) GetModuleInfo(ctx context.Context, modulePath, currentVersion string) (*ModuleVersionInfo, error) {
	escaped := escapeModulePath(modulePath)

	// Fetch version list
	versions, err := p.getVersionList(ctx, escaped)
	if err != nil {
		return nil, fmt.Errorf("fetching version list for %s: %w", modulePath, err)
	}

	info := &ModuleVersionInfo{
		CurrentVersion: currentVersion,
		AllVersions:    versions,
	}

	// Determine the latest version
	if len(versions) > 0 {
		info.LatestVersion = versions[len(versions)-1]
	} else {
		// Fallback to @latest endpoint
		info.LatestVersion = currentVersion
	}

	// Fetch info for the latest version to get timestamp and Origin
	versionToQuery := info.LatestVersion
	if versionToQuery == "" {
		versionToQuery = currentVersion
	}

	vInfo, err := p.getVersionInfo(ctx, escaped, versionToQuery)
	if err != nil {
		// Non-fatal: we have the version list at least
		return info, nil
	}

	info.LatestTime = vInfo.Time
	if vInfo.Origin != nil && vInfo.Origin.URL != "" {
		info.OriginURL = vInfo.Origin.URL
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

// getVersionList fetches the list of versions from /@v/list.
func (p *ProxyClient) getVersionList(ctx context.Context, escapedPath string) ([]string, error) {
	url := fmt.Sprintf("%s/%s/@v/list", p.baseURL, escapedPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy returned status %d for %s", resp.StatusCode, url)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil, nil
	}

	return strings.Split(text, "\n"), nil
}

// getVersionInfo fetches the .info JSON for a specific version.
func (p *ProxyClient) getVersionInfo(ctx context.Context, escapedPath, version string) (*proxyVersionInfo, error) {
	url := fmt.Sprintf("%s/%s/@v/%s.info", p.baseURL, escapedPath, version)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy returned status %d for %s", resp.StatusCode, url)
	}

	var info proxyVersionInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("decoding version info: %w", err)
	}

	return &info, nil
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
