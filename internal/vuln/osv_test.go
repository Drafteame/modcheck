package vuln_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Drafteame/modcheck/internal/gomod"
	"github.com/Drafteame/modcheck/internal/vuln"
)

func TestOSV_BuildBatchRequest_Structure(t *testing.T) {
	// We verify this indirectly by checking the scanner makes the right request
	deps := []gomod.Dependency{
		{Path: "github.com/foo/bar", Version: "v1.0.0", Direct: true},
		{Path: "golang.org/x/text", Version: "v0.3.0", Direct: true},
		{Path: "github.com/baz/qux", Version: "v2.1.0", Direct: false},
	}

	var receivedBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			if err := json.NewDecoder(r.Body).Decode(&receivedBody); err != nil {
				t.Fatalf("failed to decode request body: %v", err)
			}
			// Return empty results
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{{}, {}, {}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	_, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	queries, ok := receivedBody["queries"].([]interface{})
	if !ok {
		t.Fatal("expected queries array in request body")
	}

	if len(queries) != 3 {
		t.Errorf("queries count = %d, want 3", len(queries))
	}

	// Verify first query structure
	q0, ok := queries[0].(map[string]interface{})
	if !ok {
		t.Fatal("expected query to be an object")
	}

	pkg, ok := q0["package"].(map[string]interface{})
	if !ok {
		t.Fatal("expected package in query")
	}

	if pkg["name"] != "github.com/foo/bar" {
		t.Errorf("package name = %v, want github.com/foo/bar", pkg["name"])
	}
	if pkg["ecosystem"] != "Go" {
		t.Errorf("ecosystem = %v, want Go", pkg["ecosystem"])
	}
	if q0["version"] != "v1.0.0" {
		t.Errorf("version = %v, want v1.0.0", q0["version"])
	}
}

func TestOSV_ParseBatchResponse(t *testing.T) {
	deps := []gomod.Dependency{
		{Path: "golang.org/x/text", Version: "v0.3.0", Direct: true},
		{Path: "github.com/clean/dep", Version: "v1.0.0", Direct: true},
	}

	// Mock server that returns vulns for first dep, none for second
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2024-0001", "modified": "2024-01-01T00:00:00Z"},
						},
					},
					{
						"vulns": []map[string]interface{}{},
					},
				},
			})
		case "/v1/vulns/GO-2024-0001":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GO-2024-0001",
				"summary": "Test vulnerability",
				"aliases": []string{"CVE-2024-9999"},
				"severity": []map[string]interface{}{
					{"type": "CVSS_V3", "score": "7.5"},
				},
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "golang.org/x/text",
							"ecosystem": "Go",
						},
						"ranges": []map[string]interface{}{
							{
								"type": "SEMVER",
								"events": []map[string]interface{}{
									{"introduced": "0"},
									{"fixed": "0.3.8"},
								},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.ScannedDeps != 2 {
		t.Errorf("scanned deps = %d, want 2", result.ScannedDeps)
	}

	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulns count = %d, want 1", len(result.Vulnerabilities))
	}

	v := result.Vulnerabilities[0]
	if v.ID != "GO-2024-0001" {
		t.Errorf("vuln ID = %q, want %q", v.ID, "GO-2024-0001")
	}
}

func TestOSV_ParseVulnDetail(t *testing.T) {
	deps := []gomod.Dependency{
		{Path: "golang.org/x/crypto", Version: "v0.17.0", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2024-0002"},
						},
					},
				},
			})
		case "/v1/vulns/GO-2024-0002":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GO-2024-0002",
				"summary": "Improper certificate validation",
				"details": "Detailed description of the vulnerability",
				"aliases": []string{"CVE-2024-1234", "GHSA-abcd-efgh-ijkl"},
				"severity": []map[string]interface{}{
					{"type": "CVSS_V3", "score": "9.1"},
				},
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "golang.org/x/crypto",
							"ecosystem": "Go",
						},
						"ranges": []map[string]interface{}{
							{
								"type": "SEMVER",
								"events": []map[string]interface{}{
									{"introduced": "0"},
									{"fixed": "0.21.0"},
								},
							},
						},
					},
				},
				"references": []map[string]interface{}{
					{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"},
					{"type": "FIX", "url": "https://go.dev/cl/12345"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulns count = %d, want 1", len(result.Vulnerabilities))
	}

	v := result.Vulnerabilities[0]

	if v.ID != "GO-2024-0002" {
		t.Errorf("ID = %q, want %q", v.ID, "GO-2024-0002")
	}
	if v.Summary != "Improper certificate validation" {
		t.Errorf("Summary = %q, want %q", v.Summary, "Improper certificate validation")
	}
	if len(v.Aliases) != 2 {
		t.Errorf("Aliases count = %d, want 2", len(v.Aliases))
	}
	if v.Severity != vuln.SeverityCritical {
		t.Errorf("Severity = %q, want %q", v.Severity, vuln.SeverityCritical)
	}
	if v.CVSSScore != 9.1 {
		t.Errorf("CVSSScore = %f, want 9.1", v.CVSSScore)
	}
	if v.AffectedModule != "golang.org/x/crypto" {
		t.Errorf("AffectedModule = %q, want %q", v.AffectedModule, "golang.org/x/crypto")
	}
	if v.InstalledVersion != "v0.17.0" {
		t.Errorf("InstalledVersion = %q, want %q", v.InstalledVersion, "v0.17.0")
	}
	if v.FixedVersion != "0.21.0" {
		t.Errorf("FixedVersion = %q, want %q", v.FixedVersion, "0.21.0")
	}
	if len(v.References) != 2 {
		t.Errorf("References count = %d, want 2", len(v.References))
	}
}

func TestOSV_ClassifyStdlib(t *testing.T) {
	deps := []gomod.Dependency{
		{Path: "stdlib", Version: "v1.21.0", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2024-0003"},
						},
					},
				},
			})
		case "/v1/vulns/GO-2024-0003":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GO-2024-0003",
				"summary": "stdlib vuln",
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "stdlib",
							"ecosystem": "Go",
						},
						"ranges": []map[string]interface{}{},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulns count = %d, want 1", len(result.Vulnerabilities))
	}

	if !result.Vulnerabilities[0].IsStdlib {
		t.Error("expected vulnerability to be classified as stdlib")
	}

	if len(result.StdlibVulns()) != 1 {
		t.Errorf("StdlibVulns count = %d, want 1", len(result.StdlibVulns()))
	}

	if len(result.ThirdPartyVulns()) != 0 {
		t.Errorf("ThirdPartyVulns count = %d, want 0", len(result.ThirdPartyVulns()))
	}
}

func TestOSV_ClassifyThirdParty(t *testing.T) {
	deps := []gomod.Dependency{
		{Path: "github.com/foo/bar", Version: "v1.0.0", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GHSA-test-1234"},
						},
					},
				},
			})
		case "/v1/vulns/GHSA-test-1234":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GHSA-test-1234",
				"summary": "third party vuln",
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "github.com/foo/bar",
							"ecosystem": "Go",
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulns count = %d, want 1", len(result.Vulnerabilities))
	}

	if result.Vulnerabilities[0].IsStdlib {
		t.Error("expected vulnerability to NOT be classified as stdlib")
	}

	if len(result.ThirdPartyVulns()) != 1 {
		t.Errorf("ThirdPartyVulns count = %d, want 1", len(result.ThirdPartyVulns()))
	}
}

func TestOSV_EmptyResponse(t *testing.T) {
	deps := []gomod.Dependency{
		{Path: "github.com/clean/dep", Version: "v1.0.0", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{"vulns": []map[string]interface{}{}},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Vulnerabilities) != 0 {
		t.Errorf("vulns count = %d, want 0", len(result.Vulnerabilities))
	}

	if result.ScannedDeps != 1 {
		t.Errorf("scanned deps = %d, want 1", result.ScannedDeps)
	}
}

func TestOSV_EmptyDeps(t *testing.T) {
	scanner := vuln.NewOSVScanner()

	result, err := scanner.Scan(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Vulnerabilities) != 0 {
		t.Errorf("vulns count = %d, want 0", len(result.Vulnerabilities))
	}

	if result.Source != "osv.dev" {
		t.Errorf("source = %q, want %q", result.Source, "osv.dev")
	}
}

func TestOSV_DeduplicateVulns(t *testing.T) {
	// Two deps affected by the same vulnerability
	deps := []gomod.Dependency{
		{Path: "github.com/foo/bar", Version: "v1.0.0", Direct: true},
		{Path: "github.com/foo/baz", Version: "v2.0.0", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2024-SAME"},
						},
					},
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2024-SAME"},
						},
					},
				},
			})
		case "/v1/vulns/GO-2024-SAME":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GO-2024-SAME",
				"summary": "Shared vulnerability",
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "github.com/foo/bar",
							"ecosystem": "Go",
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The same vuln ID should only appear once (deduped by vulnToDeps map key)
	if len(result.Vulnerabilities) != 1 {
		t.Errorf("vulns count = %d, want 1 (should be deduplicated)", len(result.Vulnerabilities))
	}
}

func TestOSV_CVSSVectorParsing(t *testing.T) {
	// OSV returns a CVSS v3.1 vector string instead of a plain numeric score.
	// The scanner should calculate the base score from the vector.
	deps := []gomod.Dependency{
		{Path: "github.com/vuln/pkg", Version: "v1.0.0", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2024-0100"},
						},
					},
				},
			})
		case "/v1/vulns/GO-2024-0100":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GO-2024-0100",
				"summary": "Vuln with CVSS vector",
				"aliases": []string{"CVE-2024-5555"},
				"severity": []map[string]interface{}{
					{
						"type":  "CVSS_V3",
						"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					},
				},
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "github.com/vuln/pkg",
							"ecosystem": "Go",
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulns count = %d, want 1", len(result.Vulnerabilities))
	}

	v := result.Vulnerabilities[0]
	// CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 (CRITICAL)
	if v.Severity != vuln.SeverityCritical {
		t.Errorf("severity = %q, want %q", v.Severity, vuln.SeverityCritical)
	}
	if v.CVSSScore < 9.0 {
		t.Errorf("CVSS score = %.1f, want >= 9.0", v.CVSSScore)
	}
}

func TestOSV_NVDFallback(t *testing.T) {
	// OSV returns no severity data at all. The scanner should fall back to NVD.
	deps := []gomod.Dependency{
		{Path: "github.com/aws/aws-sdk-go", Version: "v1.55.8", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2022-0646"},
						},
					},
				},
			})
		case "/v1/vulns/GO-2022-0646":
			// OSV response with NO severity field
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GO-2022-0646",
				"summary": "In-band key negotiation issue",
				"aliases": []string{"CVE-2020-8911"},
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "github.com/aws/aws-sdk-go",
							"ecosystem": "Go",
						},
					},
				},
				// NOTE: no "severity" field at all
			})
		case "/rest/json/cves/2.0":
			// NVD response with CVSS score
			cveID := r.URL.Query().Get("cveId")
			if cveID != "CVE-2020-8911" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"vulnerabilities": []map[string]interface{}{
					{
						"cve": map[string]interface{}{
							"metrics": map[string]interface{}{
								"cvssMetricV31": []map[string]interface{}{
									{
										"cvssData": map[string]interface{}{
											"baseScore": 5.8,
										},
									},
								},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	// Both OSV and NVD point to the same mock server
	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
		vuln.WithNVDBaseURL(server.URL+"/rest/json/cves/2.0"),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulns count = %d, want 1", len(result.Vulnerabilities))
	}

	v := result.Vulnerabilities[0]
	if v.Severity == vuln.SeverityUnknown {
		t.Error("severity should not be UNKNOWN after NVD fallback")
	}
	if v.Severity != vuln.SeverityMedium {
		t.Errorf("severity = %q, want %q (5.8 is MEDIUM)", v.Severity, vuln.SeverityMedium)
	}
}

func TestOSV_NVDFallbackGracefulDegradation(t *testing.T) {
	// NVD returns an error. The scanner should gracefully degrade to UNKNOWN.
	deps := []gomod.Dependency{
		{Path: "github.com/aws/aws-sdk-go", Version: "v1.55.8", Direct: true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"results": []map[string]interface{}{
					{
						"vulns": []map[string]interface{}{
							{"id": "GO-2022-0646"},
						},
					},
				},
			})
		case "/v1/vulns/GO-2022-0646":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":      "GO-2022-0646",
				"summary": "In-band key negotiation issue",
				"aliases": []string{"CVE-2020-8911"},
				"affected": []map[string]interface{}{
					{
						"package": map[string]interface{}{
							"name":      "github.com/aws/aws-sdk-go",
							"ecosystem": "Go",
						},
					},
				},
			})
		default:
			// NVD endpoint returns 500
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	scanner := vuln.NewOSVScanner(
		vuln.WithBaseURL(server.URL),
		vuln.WithHTTPClient(server.Client()),
		vuln.WithNVDBaseURL(server.URL+"/rest/json/cves/2.0"),
	)

	result, err := scanner.Scan(deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should still get the vulnerability, just with UNKNOWN severity
	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("vulns count = %d, want 1", len(result.Vulnerabilities))
	}

	v := result.Vulnerabilities[0]
	if v.Severity != vuln.SeverityUnknown {
		t.Errorf("severity = %q, want %q (NVD failed, should stay UNKNOWN)", v.Severity, vuln.SeverityUnknown)
	}
}
