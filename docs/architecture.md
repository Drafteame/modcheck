# Architecture

Technical documentation for the modcheck codebase.

## Project structure

```
modcheck/
├── cmd/
│   └── modcheck/
│       ├── main.go              # CLI entry point, cobra setup, orchestration
│       └── main_test.go         # CLI integration tests
├── internal/
│   ├── gomod/
│   │   ├── parser.go            # go.mod file parsing via golang.org/x/mod/modfile
│   │   ├── parser_test.go       # Parser unit tests
│   │   └── types.go             # Dependency and ModuleInfo types
│   ├── vuln/
│   │   ├── osv.go               # OSV.dev REST API client (batch queries + hydration + NVD fallback)
│   │   ├── osv_test.go          # OSV client tests with httptest mock servers
│   │   ├── cvss.go              # CVSS v3.1 base score calculator (FIRST specification)
│   │   ├── cvss_test.go         # CVSS vector parsing and calculation tests
│   │   ├── govulncheck.go       # govulncheck wrapper via golang.org/x/vuln/scan
│   │   ├── govulncheck_test.go  # govulncheck output parsing tests
│   │   ├── types.go             # Vulnerability, ScanResult, Scanner interface
│   │   └── types_test.go        # Severity mapping, merge, classification tests
│   ├── health/
│   │   ├── analyzer.go          # Main analysis orchestrator (concurrent)
│   │   ├── analyzer_test.go     # Classification logic tests
│   │   ├── proxy.go             # Go module proxy client (proxy.golang.org)
│   │   ├── proxy_test.go        # Proxy client tests with mock servers
│   │   ├── resolve.go           # Module path -> repository URL resolver
│   │   ├── resolve_test.go      # Resolution tests (GitHub, GitLab, vanity, origin)
│   │   ├── github.go            # GitHub API client for repo health signals
│   │   ├── gitlab.go            # GitLab API client for repo health signals
│   │   └── types.go             # Classification, RepoInfo, health signal types
│   ├── report/
│   │   ├── cli.go               # Terminal report renderer (lipgloss styling)
│   │   ├── cli_test.go          # Report rendering tests
│   │   └── types.go             # Report data structure
│   ├── cache/
│   │   ├── file.go              # File-based cache with TTL
│   │   └── file_test.go         # Cache tests (write, read, expiry, disabled)
│   └── config/
│       ├── config.go            # .modcheck.yml parsing, duration strings, ignore lists
│       └── config_test.go       # Config tests (YAML parsing, merge, validation)
├── testdata/
│   ├── basic.go.mod             # Test fixture: 3 direct + 2 indirect deps
│   ├── empty.go.mod             # Test fixture: no dependencies
│   └── invalid.go.mod           # Test fixture: invalid syntax
├── docs/
│   └── architecture.md          # This file
├── .modcheck.example.yml        # Annotated example configuration
├── .gitignore
├── go.mod
├── go.sum
└── README.md
```

## Data flow

```
                            go.mod file (input)
                                  │
                                  ▼
                    ┌──────────────────────────┐
                    │     gomod/parser.go       │
                    │  Parse go.mod via x/mod   │
                    └──────────────────────────┘
                                  │
                         []Dependency{Path, Version, Direct}
                                  │
                    ┌─────────────┴─────────────┐
                    │                           │
                    ▼                           ▼
        ┌───────────────────┐      ┌────────────────────────┐
        │   vuln/osv.go     │      │  health/analyzer.go    │
        │  OSV batch query  │      │  (concurrent per dep)  │
        │   + hydration     │      └────────────────────────┘
        └───────────────────┘               │
                    │              ┌────────┬┴──────────┐
                    │              ▼        ▼           ▼
                    │      ┌───────────┐ ┌──────────┐ ┌──────────┐
                    │      │ proxy.go  │ │resolve.go│ │github.go │
                    │      │ versions  │ │ mod→repo │ │ archived │
                    │      │ timestamps│ │ URL      │ │ activity │
                    │      │ Origin    │ └──────────┘ └──────────┘
                    │      └───────────┘
                    │              │
                    ▼              ▼
        ┌───────────────────────────────────────┐
        │          cmd/modcheck/main.go          │
        │  Merge results, build Report struct    │
        └───────────────────────────────────────┘
                            │
                            ▼
                ┌──────────────────────┐
                │   report/cli.go      │
                │  Render to terminal  │
                └──────────────────────┘
```

The vulnerability scan and health analysis run concurrently. Within the health analysis, each dependency is analyzed in parallel using a semaphore-bounded goroutine pool.

## External API reference

### OSV.dev API

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `https://api.osv.dev/v1/querybatch` | POST | Batch query vulnerabilities for multiple packages |
| `https://api.osv.dev/v1/vulns/{id}` | GET | Fetch full vulnerability details by ID |

The batch endpoint accepts up to 1000 queries per request. Each query specifies a package name, ecosystem ("Go"), and version. The response contains vulnerability IDs which are then hydrated via individual GET requests.

No authentication required. No rate limit documented.

**CVSS vector parsing**: OSV severity entries often contain CVSS v3.1 vector strings
(e.g., `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) rather than plain numeric
scores. The `cvss.go` module implements the full FIRST v3.1 base score calculation
(lookup tables, ISS/Impact/Exploitability formulas, `roundUp` function).

### NVD API (severity fallback)

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE-ID}` | GET | Fetch CVSS score for a CVE when OSV has no severity data |

Many Go advisories (especially `GO-*` IDs) have no severity field in OSV. When a
vulnerability has UNKNOWN severity after OSV hydration, the scanner checks for CVE
aliases and queries the NVD API as a fallback. Prefers CVSS v3.1, falls back to v3.0.

- No authentication required.
- Rate limit: 5 requests per 30 seconds without an API key.
- Graceful degradation: any NVD error results in the vulnerability keeping UNKNOWN severity.

### Go module proxy (proxy.golang.org)

| Endpoint | Returns |
|----------|---------|
| `/{module}/@latest` | JSON with `Version`, `Time`, and `Origin` (VCS URL) for the latest semver version |

Module paths with uppercase letters must be escaped: each uppercase letter becomes `!` + lowercase. For example, `github.com/Azure/go-autorest` becomes `github.com/!azure/go-autorest`.

No authentication required. No rate limit.

### GitHub API

Uses `github.com/google/go-github/v68` client library.

| Endpoint | Data extracted |
|----------|---------------|
| `GET /repos/{owner}/{repo}` | `archived`, `pushed_at`, `updated_at`, `stargazers_count`, `open_issues_count`, `forks_count` |

Rate limits: 60 requests/hour without token, 5,000/hour with `GITHUB_TOKEN`.

### GitLab API

Uses `gitlab.com/gitlab-org/api/client-go` client library.

| Endpoint | Data extracted |
|----------|---------------|
| `GET /api/v4/projects/{id}` | `archived`, `last_activity_at`, `star_count`, `forks_count`, `open_issues_count` |

Requires `GITLAB_TOKEN` for private projects. Public projects accessible without token.

## Module path resolution algorithm

Resolving a Go module path (e.g., `gorm.io/gorm`) to a repository URL (e.g., `https://github.com/go-gorm/gorm`) follows this order:

1. **Proxy Origin** -- Query `proxy.golang.org/{module}/@latest`. The response's `Origin.URL` field contains the actual VCS URL. This is the most reliable method and works for any module.

2. **Well-known hosts** -- If the module path starts with `github.com/`, `gitlab.com/`, `golang.org/x/`, or `gopkg.in/`, extract owner and repo directly from the path. Handle version suffixes like `/v2`, `/v5`. For `gopkg.in`, the mapping rules are: `gopkg.in/pkg.vN` maps to `github.com/go-pkg/pkg`, and `gopkg.in/user/pkg.vN` maps to `github.com/user/pkg`.

3. **go-import meta tag** -- Fetch `https://{module-root}?go-get=1` and parse the `<meta name="go-import">` HTML tag. This is the standard Go protocol for vanity URLs.

4. **Fallback** -- If none of the above work, classify as `HostUnknown` and proceed with proxy-only data.

## Health classification decision tree

The classifier uses a **two-factor** approach: tag age is the primary signal, but
recent repository activity (pushes/commits) can override a STALE/WARNING classification
when the project is actively maintained despite infrequent releases.

```
Is the repository archived (GitHub/GitLab)?
├── YES → ARCHIVED
└── NO
    │
    Is the latest tag older than the warning threshold (default: 1 year)?
    ├── NO → HEALTHY
    └── YES
        │
        Has the repo been pushed to within the warning threshold?
        ├── YES → HEALTHY (with note: "latest tag X old, repo active")
        └── NO
            │
            Is the latest tag older than the stale threshold (default: 2 years)?
            ├── YES → STALE
            └── NO → WARNING

If no tag data is available, fall back to repo push date.
If no data is available at all → UNKNOWN
```

Thresholds are configurable via `--stale-threshold` flag or `.modcheck.yml`.

## Major version upgrade detection

For modules using Go major version suffixes (`/v2`, `/v68`, etc.), the `/@latest`
endpoint is scoped to that specific major version. To detect newer major versions,
the analyzer probes forward up to 5 versions on the Go module proxy:

```
Module uses /v68  →  probe /v69/@latest  →  found v69.2.0
                     probe /v70/@latest  →  found v70.0.0
                     probe /v71/@latest  →  found v71.0.0
                     probe /v72/@latest  →  404 (stop)
                     →  report: "Newer major version available: v71.0.0"
```

- Probes run sequentially (stop on first 404) against `proxy.golang.org` which has no rate limit.
- Only modules with `/vN` suffixes (N >= 2) are probed.
- The newer version is shown in a NOTES section in the report output.

## Concurrency model

```
main goroutine
    │
    ├── goroutine: vulnerability scan (OSV batch query)
    │       └── goroutine pool (semaphore=10): hydrate vuln details
    │
    └── goroutine: health analysis
            └── goroutine pool (semaphore=10): analyze each dependency
                    ├── proxy /@latest query (serial per dep)
                    ├── resolve repo URL (serial per dep)
                    ├── GitHub/GitLab API call (serial per dep)
                    └── major version probing (serial, up to 5 proxy requests)
```

- Vulnerability scan and health analysis start concurrently from `main.go`.
- Within each, a semaphore pattern limits parallel API calls (default: 10 concurrent).
- Each API service (proxy, GitHub, GitLab) is called sequentially within a single dependency's analysis to avoid thundering herd on any one service.
- The OSV batch query is a single HTTP request. Only the hydration step (fetching full details per vuln ID) is parallelized.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Program executed successfully (regardless of findings) |
| 2 | Command execution error (bad flags, missing go.mod, etc.) |

The exit code reflects whether the **program ran correctly**, not whether issues
were found. Vulnerability findings and unmaintained dependencies are reported in
the output but do not affect the exit code.

## Caching strategy

- **Location**: `~/.cache/modcheck/`
- **Structure**: `{namespace}/{sanitized-key}.json` (e.g., `proxy/github.com_spf13_cobra_at_v1.8.0.json`)
- **TTL**: 24 hours by default, configurable via `--cache-ttl`
- **Format**: JSON with `data`, `cached_at`, and `expires_at` fields
- **Disable**: `--no-cache` flag bypasses all cache reads/writes

Cache namespaces isolate data by source (proxy, github, gitlab, osv) so different TTLs could be applied per source in the future.

## Testing strategy

| Category | Location | Description |
|----------|----------|-------------|
| **Unit tests** | `*_test.go` next to source | Test individual functions with mocked HTTP servers (`httptest`) |
| **Integration tests** | `cmd/modcheck/main_test.go` | Test CLI flags, error handling, end-to-end flow |
| **Test fixtures** | `testdata/*.go.mod` | Sample go.mod files with known structures |

All external API calls are tested via `httptest.NewServer` mock servers. No tests hit real APIs, ensuring fast and deterministic test runs.

Run all tests: `go test ./...`
Run with verbose output: `go test ./... -v`
Run a specific package: `go test ./internal/vuln/...`

## Extension points

### Adding a new VCS provider (e.g., Bitbucket)

1. Add a new `RepoHost` constant in `internal/health/types.go`
2. Create `internal/health/bitbucket.go` with a client following the same pattern as `github.go`
3. Add resolution logic in `internal/health/resolve.go` for `bitbucket.org` host pattern
4. Wire the new client into `internal/health/analyzer.go`'s `analyzeDep` method

### Adding new health signals

1. Add new fields to `RepoHealthSignals` in `internal/health/types.go`
2. Populate them in the relevant host client (`github.go`, `gitlab.go`)
3. Update the `classify` method in `internal/health/analyzer.go` to use the new signals

### Adding a new vulnerability scanner

1. Implement the `Scanner` interface defined in `internal/vuln/types.go`
2. Wire it into `cmd/modcheck/main.go` alongside the existing OSV scanner
3. Use `vuln.MergeResults()` to combine findings from multiple scanners

## Dependencies

| Library | Version | Purpose |
|---------|---------|---------|
| `golang.org/x/mod/modfile` | v0.33 | Parse go.mod files |
| `golang.org/x/vuln/scan` | v1.1.4 | Run govulncheck programmatically |
| `github.com/spf13/cobra` | v1.10 | CLI framework |
| `github.com/charmbracelet/lipgloss` | v1.1 | Terminal styling |
| `github.com/google/go-github/v68` | v68 | GitHub API client |
| `gitlab.com/gitlab-org/api/client-go` | v1.30 | GitLab API client |
| `gopkg.in/yaml.v3` | v3 | YAML config parsing |

All dependencies are actively maintained and well-established in the Go ecosystem. See the [plan documentation](#milestones) for the validation performed on each dependency before selection.

## Milestones

The project was built in 5 milestones, each producing a working commit:

| # | Commit | Key deliverables | Tests |
|---|--------|-----------------|-------|
| 1 | `feat: scaffold project and implement go.mod parsing` | Go module, cobra CLI, go.mod parser, testdata | 13 |
| 2 | `feat: add vulnerability scanning via OSV.dev API` | OSV batch client, govulncheck wrapper, severity mapping | 16 |
| 3 | `feat: add dependency health analysis with GitHub/GitLab integration` | Proxy client, resolver, GitHub/GitLab clients, analyzer, cache | 18 |
| 4 | `feat: add CLI report renderer and end-to-end integration` | Report renderer, config file, full wiring | 15 |
| 5 | `docs: add README, architecture docs, and polish` | README, architecture.md, example config | -- |

Total: 62 tests across all packages.
