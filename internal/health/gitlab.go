package health

import (
	"context"
	"fmt"
	"os"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

// GitLabClient fetches repository health signals from the GitLab API.
type GitLabClient struct {
	client *gitlab.Client
}

// GitLabOption configures a GitLabClient.
type GitLabOption func(*GitLabClient)

// WithGitLabClient sets a custom gitlab.Client (for testing).
func WithGitLabClient(c *gitlab.Client) GitLabOption {
	return func(g *GitLabClient) {
		g.client = c
	}
}

// NewGitLabClient creates a new GitLab health client.
// It reads GITLAB_TOKEN from the environment for authentication.
func NewGitLabClient(opts ...GitLabOption) (*GitLabClient, error) {
	g := &GitLabClient{}

	for _, opt := range opts {
		opt(g)
	}

	if g.client == nil {
		token := os.Getenv("GITLAB_TOKEN")
		var err error
		if token != "" {
			g.client, err = gitlab.NewClient(token)
		} else {
			// Public API access (limited)
			g.client, err = gitlab.NewClient("")
		}
		if err != nil {
			return nil, fmt.Errorf("creating GitLab client: %w", err)
		}
	}

	return g, nil
}

// GetRepoHealth fetches health signals for a GitLab project.
func (g *GitLabClient) GetRepoHealth(ctx context.Context, owner, repo string) (*RepoHealthSignals, error) {
	pid := fmt.Sprintf("%s/%s", owner, repo)

	project, _, err := g.client.Projects.GetProject(pid, nil, gitlab.WithContext(ctx))
	if err != nil {
		return &RepoHealthSignals{Available: false}, err
	}

	signals := &RepoHealthSignals{
		Available:  true,
		Archived:   project.Archived,
		Stars:      int(project.StarCount),
		Forks:      int(project.ForksCount),
		OpenIssues: int(project.OpenIssuesCount),
	}

	if project.LastActivityAt != nil {
		signals.LastActivity = *project.LastActivityAt
		signals.LastPush = *project.LastActivityAt // GitLab doesn't separate these
	}

	return signals, nil
}
