package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Drafteame/modcheck/internal/gomod"
)

const (
	osvAPIBase     = "https://api.osv.dev"
	osvBatchPath   = "/v1/querybatch"
	osvVulnPath    = "/v1/vulns/"
	maxBatchSize   = 1000
	defaultTimeout = 30 * time.Second

	nvdAPIBase    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdAPITimeout = 10 * time.Second
)

// OSVScanner implements Scanner using the OSV.dev REST API.
type OSVScanner struct {
	client  *http.Client
	baseURL string

	// nvdBaseURL is the NVD API base URL for severity fallback.
	nvdBaseURL string

	// maxConcurrent controls how many hydration requests run in parallel.
	maxConcurrent int
}

// OSVOption configures an OSVScanner.
type OSVOption func(*OSVScanner)

// WithHTTPClient sets a custom HTTP client (useful for testing).
func WithHTTPClient(c *http.Client) OSVOption {
	return func(s *OSVScanner) {
		s.client = c
	}
}

// WithBaseURL overrides the OSV API base URL (useful for testing).
func WithBaseURL(url string) OSVOption {
	return func(s *OSVScanner) {
		s.baseURL = url
	}
}

// WithMaxConcurrent sets the maximum number of concurrent hydration requests.
func WithMaxConcurrent(n int) OSVOption {
	return func(s *OSVScanner) {
		if n > 0 {
			s.maxConcurrent = n
		}
	}
}

// WithNVDBaseURL overrides the NVD API base URL (useful for testing).
func WithNVDBaseURL(url string) OSVOption {
	return func(s *OSVScanner) {
		s.nvdBaseURL = url
	}
}

// NewOSVScanner creates a new OSV.dev vulnerability scanner.
func NewOSVScanner(opts ...OSVOption) *OSVScanner {
	s := &OSVScanner{
		client: &http.Client{
			Timeout: defaultTimeout,
		},
		baseURL:       osvAPIBase,
		nvdBaseURL:    nvdAPIBase,
		maxConcurrent: 10,
	}

	for _, opt := range opts {
		opt(s)
	}

	return s
}

// Scan checks the given dependencies for known vulnerabilities using the OSV.dev API.
func (s *OSVScanner) Scan(deps []gomod.Dependency) (*ScanResult, error) {
	return s.ScanWithContext(context.Background(), deps)
}

// ScanWithContext checks dependencies with a cancellable context.
func (s *OSVScanner) ScanWithContext(ctx context.Context, deps []gomod.Dependency) (*ScanResult, error) {
	if len(deps) == 0 {
		return &ScanResult{Source: "osv.dev"}, nil
	}

	// Step 1: Batch query to get vulnerability IDs per dependency
	batchResp, err := s.queryBatch(ctx, deps)
	if err != nil {
		return nil, fmt.Errorf("OSV batch query: %w", err)
	}

	// Step 2: Collect unique vulnerability IDs and map them to deps
	vulnToDeps := make(map[string][]gomod.Dependency)
	for i, result := range batchResp.Results {
		if i >= len(deps) {
			break
		}
		for _, v := range result.Vulns {
			vulnToDeps[v.ID] = append(vulnToDeps[v.ID], deps[i])
		}
	}

	if len(vulnToDeps) == 0 {
		return &ScanResult{
			ScannedDeps: len(deps),
			Source:      "osv.dev",
		}, nil
	}

	// Step 3: Hydrate vulnerability details concurrently
	vulns, err := s.hydrateVulns(ctx, vulnToDeps)
	if err != nil {
		return nil, fmt.Errorf("OSV hydration: %w", err)
	}

	return &ScanResult{
		Vulnerabilities: vulns,
		ScannedDeps:     len(deps),
		Source:          "osv.dev",
	}, nil
}

// --- OSV API request/response types ---

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []osvBatchResult `json:"results"`
}

type osvBatchResult struct {
	Vulns []osvVulnRef `json:"vulns"`
}

type osvVulnRef struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

// osvVulnDetail is the full vulnerability record from OSV.
type osvVulnDetail struct {
	ID         string      `json:"id"`
	Summary    string      `json:"summary"`
	Details    string      `json:"details"`
	Aliases    []string    `json:"aliases"`
	Severity   []osvCVSS   `json:"severity"`
	Affected   []osvAffect `json:"affected"`
	References []osvRef    `json:"references"`
}

type osvCVSS struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffect struct {
	Package osvAffectPkg `json:"package"`
	Ranges  []osvRange   `json:"ranges"`
}

type osvAffectPkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type osvRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// --- API methods ---

// queryBatch sends a batch query to the OSV API.
func (s *OSVScanner) queryBatch(ctx context.Context, deps []gomod.Dependency) (*osvBatchResponse, error) {
	queries := make([]osvQuery, 0, len(deps))
	for _, dep := range deps {
		queries = append(queries, osvQuery{
			Package: osvPackage{
				Name:      dep.Path,
				Ecosystem: "Go",
			},
			Version: dep.Version,
		})
	}

	// Split into batches if needed
	var allResults []osvBatchResult
	for i := 0; i < len(queries); i += maxBatchSize {
		end := i + maxBatchSize
		if end > len(queries) {
			end = len(queries)
		}

		results, err := s.queryBatchChunk(ctx, queries[i:end])
		if err != nil {
			return nil, err
		}

		allResults = append(allResults, results...)
	}

	return &osvBatchResponse{Results: allResults}, nil
}

// queryBatchChunk sends a single batch of queries to the OSV API.
// Extracting this from the loop ensures resp.Body.Close() runs after each chunk
// rather than accumulating defers until the outer function returns.
func (s *OSVScanner) queryBatchChunk(ctx context.Context, queries []osvQuery) ([]osvBatchResult, error) {
	batch := osvBatchRequest{Queries: queries}
	body, err := json.Marshal(batch)
	if err != nil {
		return nil, fmt.Errorf("marshaling batch request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		s.baseURL+osvBatchPath, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OSV API returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var batchResp osvBatchResponse
	if err := json.NewDecoder(resp.Body).Decode(&batchResp); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}

	return batchResp.Results, nil
}

// hydrateVulns fetches full details for each unique vulnerability ID.
func (s *OSVScanner) hydrateVulns(ctx context.Context, vulnToDeps map[string][]gomod.Dependency) ([]Vulnerability, error) {
	type hydrateResult struct {
		vuln Vulnerability
		err  error
	}

	sem := make(chan struct{}, s.maxConcurrent)
	results := make(chan hydrateResult, len(vulnToDeps))

	var wg sync.WaitGroup
	for vulnID, deps := range vulnToDeps {
		wg.Add(1)
		go func(id string, affectedDeps []gomod.Dependency) {
			defer wg.Done()

			sem <- struct{}{}
			defer func() { <-sem }()

			detail, err := s.fetchVulnDetail(ctx, id)
			if err != nil {
				results <- hydrateResult{err: fmt.Errorf("fetching %s: %w", id, err)}
				return
			}

			v := mapOSVToVuln(detail, affectedDeps)

			// If severity is still unknown, try NVD fallback
			if v.Severity == SeverityUnknown {
				v = s.enrichSeverityFromNVD(ctx, v)
			}

			results <- hydrateResult{vuln: v}
		}(vulnID, deps)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	var vulns []Vulnerability
	var errs []string
	for r := range results {
		if r.err != nil {
			errs = append(errs, r.err.Error())
			continue
		}
		vulns = append(vulns, r.vuln)
	}

	if len(errs) > 0 && len(vulns) == 0 {
		return nil, fmt.Errorf("all hydration requests failed: %s", strings.Join(errs, "; "))
	}

	return vulns, nil
}

// fetchVulnDetail fetches the full vulnerability record for a given ID.
func (s *OSVScanner) fetchVulnDetail(ctx context.Context, id string) (*osvVulnDetail, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		s.baseURL+osvVulnPath+id, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OSV API returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var detail osvVulnDetail
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		return nil, fmt.Errorf("decoding vulnerability %s: %w", id, err)
	}

	return &detail, nil
}

// mapOSVToVuln converts an OSV vulnerability detail into our Vulnerability type.
func mapOSVToVuln(detail *osvVulnDetail, deps []gomod.Dependency) Vulnerability {
	v := Vulnerability{
		ID:      detail.ID,
		Aliases: detail.Aliases,
		Summary: detail.Summary,
		Details: detail.Details,
		Source:  "osv.dev",
	}

	// Extract CVSS score and derive severity
	v.CVSSScore = extractCVSSScore(detail.Severity)
	v.Severity = SeverityFromCVSS(v.CVSSScore)

	// If no CVSS score, try to infer severity from the database_specific field
	// or from the ID prefix (GO- vulns don't always have CVSS)
	if v.Severity == SeverityUnknown && len(detail.Severity) > 0 {
		v.Severity = parseSeverityString(detail.Severity[0].Score)
	}

	// Find the affected module that matches one of our deps
	if len(deps) > 0 {
		v.AffectedModule = deps[0].Path
		v.InstalledVersion = deps[0].Version
	}

	// Extract affected package and fixed version from the OSV affected entries
	for _, affected := range detail.Affected {
		// Check if this affected entry matches our dependency
		for _, dep := range deps {
			if affected.Package.Name == dep.Path ||
				strings.HasPrefix(dep.Path, affected.Package.Name+"/") {
				v.AffectedModule = affected.Package.Name
				v.AffectedPackage = affected.Package.Name
				v.InstalledVersion = dep.Version

				// Find the fixed version
				for _, r := range affected.Ranges {
					for _, event := range r.Events {
						if event.Fixed != "" {
							v.FixedVersion = event.Fixed
						}
					}
				}
				break
			}
		}
	}

	// Check if this is a stdlib vulnerability
	v.IsStdlib = gomod.IsStdlib(v.AffectedModule)

	// Collect references
	for _, ref := range detail.References {
		v.References = append(v.References, ref.URL)
	}

	return v
}

// extractCVSSScore extracts the highest CVSS score from severity entries.
func extractCVSSScore(severities []osvCVSS) float64 {
	var maxScore float64

	for _, s := range severities {
		// The score field in OSV can be a CVSS vector string like
		// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		// We need to parse the base score from it, or it might be a plain number.
		score := parseCVSSVector(s.Score)
		if score > maxScore {
			maxScore = score
		}
	}

	return maxScore
}

// parseCVSSVector attempts to extract a numeric score from a CVSS vector string or number.
// It handles plain numeric scores and CVSS v3.x vector strings.
func parseCVSSVector(score string) float64 {
	// Try parsing as a plain number first
	var f float64
	if _, err := fmt.Sscanf(score, "%f", &f); err == nil {
		return f
	}

	// Try CVSS v3.1/v3.0 vector string calculation
	if strings.HasPrefix(score, "CVSS:3") {
		if baseScore, err := CalculateCVSS31(score); err == nil {
			return baseScore
		}
	}

	return 0
}

// --- NVD API fallback for severity enrichment ---

// nvdResponse is the top-level NVD API v2.0 response.
type nvdResponse struct {
	Vulnerabilities []nvdVulnWrapper `json:"vulnerabilities"`
}

type nvdVulnWrapper struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	Metrics nvdMetrics `json:"metrics"`
}

type nvdMetrics struct {
	CvssMetricV31 []nvdCVSSMetric `json:"cvssMetricV31"`
	CvssMetricV30 []nvdCVSSMetric `json:"cvssMetricV30"`
}

type nvdCVSSMetric struct {
	CvssData nvdCVSSData `json:"cvssData"`
}

type nvdCVSSData struct {
	BaseScore float64 `json:"baseScore"`
}

// enrichSeverityFromNVD attempts to fetch CVSS scores from NVD for vulnerabilities
// that have UNKNOWN severity after OSV hydration. It looks for CVE aliases in the
// vulnerability and queries the NVD API.
func (s *OSVScanner) enrichSeverityFromNVD(ctx context.Context, v Vulnerability) Vulnerability {
	// Find a CVE alias
	var cveID string
	for _, alias := range v.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			cveID = alias
			break
		}
	}
	// Also check the primary ID
	if cveID == "" && strings.HasPrefix(v.ID, "CVE-") {
		cveID = v.ID
	}

	if cveID == "" {
		return v
	}

	score := s.fetchNVDScore(ctx, cveID)
	if score > 0 {
		v.CVSSScore = score
		v.Severity = SeverityFromCVSS(score)
	}

	return v
}

// fetchNVDScore queries the NVD API for the CVSS base score of a given CVE.
// Returns 0 on any error (graceful degradation).
func (s *OSVScanner) fetchNVDScore(ctx context.Context, cveID string) float64 {
	nvdCtx, cancel := context.WithTimeout(ctx, nvdAPITimeout)
	defer cancel()

	url := fmt.Sprintf("%s?cveId=%s", s.nvdBaseURL, cveID)
	req, err := http.NewRequestWithContext(nvdCtx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return 0
	}

	var nvdResp nvdResponse
	if err := json.NewDecoder(resp.Body).Decode(&nvdResp); err != nil {
		return 0
	}

	if len(nvdResp.Vulnerabilities) == 0 {
		return 0
	}

	cve := nvdResp.Vulnerabilities[0].CVE

	// Prefer CVSS v3.1, fall back to v3.0
	if len(cve.Metrics.CvssMetricV31) > 0 {
		return cve.Metrics.CvssMetricV31[0].CvssData.BaseScore
	}
	if len(cve.Metrics.CvssMetricV30) > 0 {
		return cve.Metrics.CvssMetricV30[0].CvssData.BaseScore
	}

	return 0
}

// parseSeverityString attempts to parse a severity level from a string.
func parseSeverityString(s string) Severity {
	upper := strings.ToUpper(s)
	switch {
	case strings.Contains(upper, "CRITICAL"):
		return SeverityCritical
	case strings.Contains(upper, "HIGH"):
		return SeverityHigh
	case strings.Contains(upper, "MEDIUM") || strings.Contains(upper, "MODERATE"):
		return SeverityMedium
	case strings.Contains(upper, "LOW"):
		return SeverityLow
	default:
		return SeverityUnknown
	}
}
