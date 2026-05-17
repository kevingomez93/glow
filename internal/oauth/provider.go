package oauth

import (
	"context"
	"errors"
	"fmt"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/oauth2/google"

	"github.com/glow/api/internal/config"
)

// Provider abstracts the OAuth2/OIDC flow for a single external identity provider.
type Provider interface {
	// AuthURL returns the redirect URL and a state value to store.
	AuthURL(state string) string
	// Exchange exchanges the code for tokens and returns a normalized UserInfo.
	Exchange(ctx context.Context, code string) (*UserInfo, error)
	// Name returns the provider identifier (e.g. "google", "github").
	Name() string
}

// UserInfo is the normalized identity returned after a successful OAuth exchange.
type UserInfo struct {
	ProviderUserID string
	Email          string
	EmailVerified  bool
}

// ErrProviderNotFound is returned when a provider name is not registered.
var ErrProviderNotFound = errors.New("oauth provider not found")

// Registry maps provider name → Provider.
type Registry map[string]Provider

// Get returns the named Provider or ErrProviderNotFound.
func (reg Registry) Get(name string) (Provider, error) {
	p, ok := reg[name]
	if !ok {
		return nil, ErrProviderNotFound
	}
	return p, nil
}

// BuildRegistry creates a Registry from the application config.
// Providers are only registered when the required credentials are non-empty.
func BuildRegistry(ctx context.Context, cfg *config.Config) (Registry, error) {
	reg := Registry{}

	if cfg.GoogleClientID != "" && cfg.GoogleClientSecret != "" {
		gp, err := newGoogleProvider(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("oauth: init google: %w", err)
		}
		reg["google"] = gp
	}

	if cfg.GitHubClientID != "" && cfg.GitHubClientSecret != "" {
		reg["github"] = newGitHubProvider(cfg)
	}

	return reg, nil
}

// ─── Google (OIDC) ────────────────────────────────────────────────────────────

type googleProvider struct {
	cfg      *oauth2.Config
	verifier *gooidc.IDTokenVerifier
}

func newGoogleProvider(ctx context.Context, cfg *config.Config) (*googleProvider, error) {
	provider, err := gooidc.NewProvider(ctx, "https://accounts.google.com")
	if err != nil {
		return nil, fmt.Errorf("google oidc discovery: %w", err)
	}
	return &googleProvider{
		cfg: &oauth2.Config{
			ClientID:     cfg.GoogleClientID,
			ClientSecret: cfg.GoogleClientSecret,
			RedirectURL:  cfg.GoogleRedirectURL,
			Endpoint:     google.Endpoint,
			Scopes:       []string{gooidc.ScopeOpenID, "email", "profile"},
		},
		verifier: provider.Verifier(&gooidc.Config{ClientID: cfg.GoogleClientID}),
	}, nil
}

func (p *googleProvider) Name() string { return "google" }

func (p *googleProvider) AuthURL(state string) string {
	return p.cfg.AuthCodeURL(state, oauth2.AccessTypeOnline)
}

func (p *googleProvider) Exchange(ctx context.Context, code string) (*UserInfo, error) {
	token, err := p.cfg.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("google exchange: %w", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("google: no id_token in response")
	}

	idToken, err := p.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("google: verify id_token: %w", err)
	}

	var claims struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("google: parse claims: %w", err)
	}

	return &UserInfo{
		ProviderUserID: claims.Sub,
		Email:          claims.Email,
		EmailVerified:  claims.EmailVerified,
	}, nil
}

// ─── GitHub (plain OAuth2) ────────────────────────────────────────────────────

type gitHubProvider struct {
	cfg *oauth2.Config
}

func newGitHubProvider(cfg *config.Config) *gitHubProvider {
	return &gitHubProvider{
		cfg: &oauth2.Config{
			ClientID:     cfg.GitHubClientID,
			ClientSecret: cfg.GitHubClientSecret,
			RedirectURL:  cfg.GitHubRedirectURL,
			Endpoint:     github.Endpoint,
			Scopes:       []string{"user:email"},
		},
	}
}

func (p *gitHubProvider) Name() string { return "github" }

func (p *gitHubProvider) AuthURL(state string) string {
	return p.cfg.AuthCodeURL(state, oauth2.AccessTypeOnline)
}

func (p *gitHubProvider) Exchange(ctx context.Context, code string) (*UserInfo, error) {
	token, err := p.cfg.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("github exchange: %w", err)
	}

	client := p.cfg.Client(ctx, token)

	// Fetch primary + verified email.
	emails, err := fetchGitHubEmails(ctx, client)
	if err != nil {
		return nil, err
	}
	if len(emails) == 0 {
		return nil, errors.New("github: no email address returned")
	}

	// Fetch user to get the numeric id.
	ghUser, err := fetchGitHubUser(ctx, client)
	if err != nil {
		return nil, err
	}

	return &UserInfo{
		ProviderUserID: fmt.Sprintf("%d", ghUser.ID),
		Email:          emails[0].Email,
		EmailVerified:  emails[0].Verified,
	}, nil
}
