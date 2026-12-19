package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type GitHubIdentity struct {
	ProviderUserID string
	Email          string
	EmailVerified  bool
	Name           string
	Firstname      string
	Lastname       string
}

type GitHubVerifier struct {
	client *http.Client
}

func NewGitHubVerifier() *GitHubVerifier {
	return &GitHubVerifier{
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

type githubProfile struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type githubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

func (g *GitHubVerifier) Verify(
	ctx context.Context,
	accessToken string,
) (*GitHubIdentity, error) {
	if strings.TrimSpace(accessToken) == "" {
		return nil, ErrInvalidOAuthToken
	}

	profile, err := g.getProfile(ctx, accessToken)
	if err != nil {
		return nil, err
	}

	if profile.ID == 0 {
		return nil, ErrInvalidOAuthToken
	}

	email, err := g.getPrimaryVerifiedEmail(ctx, accessToken)
	if err != nil {
		return nil, err
	}

	firstname, lastname := splitName(profile.Name)

	return &GitHubIdentity{
		ProviderUserID: strconv.FormatInt(profile.ID, 10),
		Email:          email,
		EmailVerified:  true,
		Name:           profile.Name,
		Firstname:      firstname,
		Lastname:       lastname,
	}, nil
}

func (g *GitHubVerifier) getProfile(
	ctx context.Context,
	accessToken string,
) (*githubProfile, error) {
	var profile githubProfile

	if err := g.get(ctx, accessToken, "https://api.github.com/user", &profile); err != nil {
		return nil, fmt.Errorf("get GitHub profile: %w", err)
	}

	return &profile, nil
}

func (g *GitHubVerifier) getPrimaryVerifiedEmail(
	ctx context.Context,
	accessToken string,
) (string, error) {
	var emails []githubEmail

	if err := g.get(ctx, accessToken, "https://api.github.com/user/emails", &emails); err != nil {
		return "", fmt.Errorf("get GitHub emails: %w", err)
	}

	for _, email := range emails {
		if email.Primary && email.Verified && email.Email != "" {
			return email.Email, nil
		}
	}

	return "", ErrUnverifiedOAuthEmail
}

func (g *GitHubVerifier) get(
	ctx context.Context,
	accessToken string,
	url string,
	result any,
) error {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		url,
		nil,
	)
	if err != nil {
		return fmt.Errorf("create GitHub request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "EquityLens")

	resp, err := g.client.Do(req)
	if err != nil {
		return fmt.Errorf("request GitHub API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return ErrInvalidOAuthToken
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API returned status %d", resp.StatusCode)
	}

	if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
		return fmt.Errorf("decode GitHub response: %w", err)
	}

	return nil
}

func splitName(name string) (string, string) {
	parts := strings.Fields(name)

	if len(parts) == 0 {
		return "", ""
	}

	if len(parts) == 1 {
		return parts[0], ""
	}

	return parts[0], strings.Join(parts[1:], " ")
}
