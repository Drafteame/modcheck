## v0.2.1 (2026-02-12)


- chore(ci): update vendor hash for version 0.2.1
- chore: add license (#5)

## v0.2.0 (2026-02-12)


- chore(ci): update vendor hash for version 0.2.0
- feat: add JSON output format via --output flag (#4)

## v0.1.1 (2026-02-11)


- chore(ci): update vendor hash for version 0.1.1
- chore(deps): bump gitlab.com/gitlab-org/api/client-go (#3)
- Bumps [gitlab.com/gitlab-org/api/client-go](https://gitlab.com/gitlab-org/api/client-go) from 1.30.0 to 1.31.0.
- [Release notes](https://gitlab.com/gitlab-org/api/client-go/tags)
- [Changelog](https://gitlab.com/gitlab-org/api/client-go/blob/main/CHANGELOG.md)
- [Commits](https://gitlab.com/gitlab-org/api/client-go/compare/v1.30.0...v1.31.0)
- ---
updated-dependencies:
- dependency-name: gitlab.com/gitlab-org/api/client-go
  dependency-version: 1.31.0
  dependency-type: direct:production
  update-type: version-update:semver-minor
...
- Signed-off-by: dependabot[bot] <support@github.com>
Co-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>
- chore(deps): bump golangci/golangci-lint-action from 7 to 9 (#2)
- Bumps [golangci/golangci-lint-action](https://github.com/golangci/golangci-lint-action) from 7 to 9.
- [Release notes](https://github.com/golangci/golangci-lint-action/releases)
- [Commits](https://github.com/golangci/golangci-lint-action/compare/v7...v9)
- ---
updated-dependencies:
- dependency-name: golangci/golangci-lint-action
  dependency-version: '9'
  dependency-type: direct:production
  update-type: version-update:semver-major
...
- Signed-off-by: dependabot[bot] <support@github.com>
Co-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>
- chore(deps): bump ad-m/github-push-action from 0.8.0 to 1.0.0 (#1)
- Bumps [ad-m/github-push-action](https://github.com/ad-m/github-push-action) from 0.8.0 to 1.0.0.
- [Release notes](https://github.com/ad-m/github-push-action/releases)
- [Commits](https://github.com/ad-m/github-push-action/compare/v0.8.0...v1.0.0)
- ---
updated-dependencies:
- dependency-name: ad-m/github-push-action
  dependency-version: 1.0.0
  dependency-type: direct:production
  update-type: version-update:semver-major
...
- Signed-off-by: dependabot[bot] <support@github.com>
Co-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>

## v0.1.0 (2026-02-11)


- fix: resolve golangci-lint errors across codebase
- Address errcheck, gosec, perfsprint, and gocognit violations:
- Handle return values of fmt.Fprintf, fmt.Fprintln, json.Encode, resp.Body.Close
- Use 0600 permissions for os.WriteFile in tests
- Add nolint:gosec for user-provided file paths
- Replace fmt.Sprintf with string concatenation where appropriate
- Extract buildVulnFromFinding to reduce cognitive complexity
- Use errors.New instead of fmt.Errorf for static strings
- Add writef/writeln helpers in CLIRenderer to centralize error handling
- Remove unused error collection in Analyzer.Analyze
- ci: use default token for commit lint checkout
- ci: skip commit lint on dependabot pull requests
- ci: add github actions workflows and remove redundant go vet
- chore: add nix package build and update script
- chore: add development tooling
- chore: rename module from vulnerability-check-go to modcheck
- refactor: reduce complexity on functions
- refactor: remove unused cache package
- The cache package was fully implemented and tested but never wired
into any production code path. The Analyzer struct had a cache field
and WithFileCache() option, but no method ever called Get() or Set().
Remove the dead code entirely: internal/cache/, the struct field,
the import, the option function, and the architecture docs section.
- docs: align README and architecture with current implementation
- - Fix exit codes: remove nonexistent exit 1, document exit 0 as
  success regardless of findings
- Add NOTES section and Notes summary line to example output
- Document CVSS v3.1 vector parsing and NVD fallback in vuln section
- Document gopkg.in -> GitHub mapping rules explicitly
- Remove references to nonexistent --cache-ttl and --no-cache flags
- Add NVD fallback to data flow diagram
- Fix integration test description accuracy
- Remove milestones section
- fix: resolve UNKNOWN severity, gopkg.in mapping, and exit code
- - Calculate CVSS v3.1 base scores from vector strings (OSV returns vectors,
  not numeric scores); implements full FIRST specification in cvss.go
- Add NVD API fallback for vulnerabilities with no OSV severity data;
  queries NVD by CVE alias with graceful degradation on errors
- Map gopkg.in import paths to GitHub repos (gopkg.in/pkg.vN ->
  github.com/go-pkg/pkg, gopkg.in/user/pkg.vN -> github.com/user/pkg)
- Always exit 0 on successful execution; exit code reflects program
  health, not whether issues were found
- Update architecture docs with NVD fallback, CVSS parsing, gopkg.in
  resolution, and exit code documentation
- feat: add two-factor health classification and major version detection
- Introduce a two-factor health classification that considers both tag age
and repository activity (pushed_at from GitHub/GitLab API). When a tag is
old but the repository has recent commits, the dependency is classified
as HEALTHY with an explanatory note instead of WARNING/STALE. This fixes
false positives for actively maintained projects with infrequent releases
(e.g., golang.org/x/* repos).
- Add major version probing: for modules with /vN suffixes, probe the Go
module proxy forward up to 5 versions to detect newer major releases
(e.g., go-github/v68 -> v73.0.0 available). Show this in a new NOTES
report section.
- Map golang.org/x/* modules and go.googlesource.com origins to their
GitHub mirrors (github.com/golang/*) for repo health signal fetching.
- Other changes:
- Add NOTES section to CLI report for healthy deps with actionable info
- Add NoteDeps field to report types (separate from HealthyDeps)
- Add CheckModuleExists method to ProxyClient for version probing
- Remove unused AllVersions field from ModuleVersionInfo
- Update architecture docs with two-factor decision tree and probing docs
- 77 tests passing (15 new tests added)
- fix: use proxy /@latest endpoint for correct version resolution
- The /@v/list endpoint returns versions in arbitrary order, not semver-sorted.
Picking the last entry gave random old versions (e.g. v0.0.7 instead of
v1.10.2 for cobra), making all dependencies appear stale.
- Replace /@v/list + /@v/{version}.info with the single /@latest endpoint
which correctly resolves the highest semver version, excluding pre-releases
and retracted versions.
- Update analyzer tests, proxy tests, and architecture docs accordingly.
- docs: add README user documentation and architecture technical reference
- - Complete README with installation, quick start, example output, CLI reference
- Document all flags, environment variables, exit codes, and config file format
- Explain how vulnerability scanning works (OSV.dev, govulncheck, data sources)
- Explain health classification criteria with decision table
- Add FAQ covering GITHUB_TOKEN, UNKNOWN deps, and govulncheck comparison
- Architecture doc with project structure, data flow diagram, API reference
- Document module path resolution algorithm (proxy Origin, well-known hosts, meta tags)
- Document concurrency model, caching strategy, and testing approach
- Include extension points for adding new VCS providers and health signals
- Record milestone history with test counts per phase
- feat: add CLI report renderer, config file support, and end-to-end integration
- - Implement terminal report renderer with lipgloss styling and colored severity labels
- Add sections: VULNERABILITIES, UNMAINTAINED DEPENDENCIES, STDLIB NOTES, SUMMARY
- Support --no-color and --verbose flags for output control
- Implement .modcheck.yml config file with ignore lists and threshold overrides
- Support duration parsing (2y, 6m, 2y3m, 30d) for configurable thresholds
- Wire all components together: go.mod parsing -> vuln scan + health analysis (concurrent) -> report
- Run vulnerability and health analysis concurrently for performance
- Exit code 0 for clean, 1 for issues found, 2 for errors
- Add example config file (.modcheck.example.yml)
- 15 new tests covering report rendering, config parsing, duration handling, and CLI flags
- feat: add dependency health analysis with GitHub/GitLab integration
- - Implement Go module proxy client for version lists, timestamps, and Origin URLs
- Add module path resolver supporting GitHub, GitLab, vanity URLs, and proxy Origin
- Implement GitHub API client for archived status, push dates, stars, issues
- Implement GitLab API client for archived status and activity data
- Build health analyzer with concurrent dependency analysis (semaphore pattern)
- Add classification engine: ARCHIVED > STALE > WARNING > HEALTHY > UNKNOWN
- Support configurable staleness and warning thresholds
- Add file-based cache with TTL expiry and namespace isolation
- Graceful degradation when API tokens unavailable or hosts unrecognized
- 18 new tests covering proxy, resolution, classification, cache, and concurrency
- feat: add vulnerability scanning via OSV.dev API and govulncheck
- - Implement OSV.dev REST API client with batch querying for efficient scanning
- Add concurrent vulnerability detail hydration with semaphore-based rate limiting
- Implement govulncheck wrapper using golang.org/x/vuln/scan for deep analysis
- Add vulnerability type system with CVSS-to-severity mapping
- Support stdlib vs third-party vulnerability classification
- Add MergeResults for combining findings from multiple scanners
- 16 tests covering batch requests, parsing, classification, deduplication, and merging
- feat: scaffold project and implement go.mod parsing
- - Initialize Go 1.25 module with cobra CLI skeleton
- Implement go.mod parser using golang.org/x/mod/modfile
- Support file path and directory input for go.mod resolution
- Extract direct/indirect dependencies with version info
- Add IsStdlib helper for stdlib module classification
- Add testdata fixtures (basic, empty, invalid go.mod files)
- 13 tests covering parsing, filtering, error cases, and CLI
- Initial commit
