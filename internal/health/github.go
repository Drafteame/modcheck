package health

import (
	"context"
	"net/http"
	"os"

	"github.com/google/go-github/v68/github"
)

// GitHubClient fetches repository health signals from the GitHub API.
type GitHubClient struct {
	client *github.Client
}

// GitHubOption configures a GitHubClient.
type GitHubOption func(*GitHubClient)

// WithGitHubClient sets a custom github.Client (for testing).
func WithGitHubClient(c *github.Client) GitHubOption {
	return func(g *GitHubClient) {
		g.client = c
	}
}

// NewGitHubClient creates a new GitHub health client.
// It reads GITHUB_TOKEN from the environment for authentication.
// Without a token, rate limits are 60 requests/hour.
func NewGitHubClient(opts ...GitHubOption) *GitHubClient {
	g := &GitHubClient{}

	for _, opt := range opts {
		opt(g)
	}

	if g.client == nil {
		token := os.Getenv("GITHUB_TOKEN")
		if token != "" {
			g.client = github.NewClient(nil).WithAuthToken(token)
		} else {
			g.client = github.NewClient(nil)
		}
	}

	return g
}

// GetRepoHealth fetches health signals for a GitHub repository.
func (g *GitHubClient) GetRepoHealth(ctx context.Context, owner, repo string) (*RepoHealthSignals, error) {
	r, _, err := g.client.Repositories.Get(ctx, owner, repo)
	if err != nil {
		return &RepoHealthSignals{Available: false}, err
	}

	signals := &RepoHealthSignals{
		Available: true,
	}

	if r.Archived != nil {
		signals.Archived = *r.Archived
	}

	if r.PushedAt != nil {
		signals.LastPush = r.PushedAt.Time
	}

	if r.UpdatedAt != nil {
		signals.LastActivity = r.UpdatedAt.Time
	}

	if r.StargazersCount != nil {
		signals.Stars = *r.StargazersCount
	}

	if r.OpenIssuesCount != nil {
		signals.OpenIssues = *r.OpenIssuesCount
	}

	if r.ForksCount != nil {
		signals.Forks = *r.ForksCount
	}

	return signals, nil
}

// HasToken returns true if a GitHub token is configured.
func (g *GitHubClient) HasToken() bool {
	return os.Getenv("GITHUB_TOKEN") != ""
}

// NewTestGitHubClient creates a GitHubClient pointing at a custom base URL (for testing).
func NewTestGitHubClient(baseURL string, httpClient *http.Client) *GitHubClient {
	c, _ := github.NewEnterpriseClient(baseURL, baseURL, httpClient)
	return &GitHubClient{client: c}
}
