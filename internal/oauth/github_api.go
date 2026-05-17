package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type gitHubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

type gitHubUserResponse struct {
	ID    int    `json:"id"`
	Login string `json:"login"`
}

func fetchGitHubEmails(ctx context.Context, client *http.Client) ([]gitHubEmail, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user/emails", nil)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github emails: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github emails: status %d", resp.StatusCode)
	}

	var emails []gitHubEmail
	if err := json.NewDecoder(resp.Body).Decode(&emails); err != nil {
		return nil, fmt.Errorf("github emails: decode: %w", err)
	}

	// Prefer primary+verified email, fall back to first email.
	var best []gitHubEmail
	for _, e := range emails {
		if e.Primary && e.Verified {
			best = append([]gitHubEmail{e}, best...)
		} else {
			best = append(best, e)
		}
	}
	return best, nil
}

func fetchGitHubUser(ctx context.Context, client *http.Client) (*gitHubUserResponse, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github user: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github user: status %d", resp.StatusCode)
	}

	var u gitHubUserResponse
	if err := json.NewDecoder(resp.Body).Decode(&u); err != nil {
		return nil, fmt.Errorf("github user: decode: %w", err)
	}
	return &u, nil
}
