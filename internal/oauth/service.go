package oauth

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/glow/api/internal/audit"
	"github.com/glow/api/internal/auth"
	"github.com/glow/api/internal/sessions"
	"github.com/glow/api/internal/users"
)

// LoginResult is returned after a successful OAuth callback.
type LoginResult struct {
	Pair      *auth.TokenPair
	Session   *sessions.Session
	IsNewUser bool
}

// Service orchestrates the OAuth login flow.
type Service interface {
	HandleCallback(ctx context.Context, providerName, code, ip, ua string) (*LoginResult, error)
}

type service struct {
	registry  Registry
	oauthRepo Repo
	userSvc   users.Service
	sessionSvc sessions.Service
	authSvc   auth.Service
	auditSvc  audit.Service
}

// NewService creates an OAuth Service.
func NewService(
	registry Registry,
	oauthRepo Repo,
	userSvc users.Service,
	sessionSvc sessions.Service,
	authSvc auth.Service,
	auditSvc audit.Service,
) Service {
	return &service{
		registry:   registry,
		oauthRepo:  oauthRepo,
		userSvc:    userSvc,
		sessionSvc: sessionSvc,
		authSvc:    authSvc,
		auditSvc:   auditSvc,
	}
}

func (s *service) HandleCallback(ctx context.Context, providerName, code, ip, ua string) (*LoginResult, error) {
	provider, err := s.registry.Get(providerName)
	if err != nil {
		return nil, ErrProviderNotFound
	}

	info, err := provider.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("oauth callback: exchange: %w", err)
	}

	// Try to find an existing linked account.
	acc, err := s.oauthRepo.FindByProvider(ctx, providerName, info.ProviderUserID)

	var isNewUser bool
	var user *users.User

	if errors.Is(err, ErrAccountNotFound) {
		// No existing account — try to find a user by email, or create a new one.
		user, err = s.userSvc.GetByEmail(ctx, info.Email)
		if errors.Is(err, users.ErrNotFound) {
			user, err = s.userSvc.Create(ctx, info.Email, nil) // no password for OAuth-only accounts
			if err != nil {
				return nil, fmt.Errorf("oauth: create user: %w", err)
			}
			isNewUser = true
		} else if err != nil {
			return nil, fmt.Errorf("oauth: lookup user: %w", err)
		}

		// Link the OAuth account.
		newAcc := Account{
			ID:             uuid.New(),
			UserID:         user.ID,
			Provider:       providerName,
			ProviderUserID: info.ProviderUserID,
			Email:          info.Email,
		}
		if err = s.oauthRepo.Upsert(ctx, newAcc); err != nil {
			return nil, fmt.Errorf("oauth: link account: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("oauth: find account: %w", err)
	} else {
		// Existing linked account — load the user and refresh the stored email.
		user, err = s.userSvc.GetByID(ctx, acc.UserID)
		if err != nil {
			return nil, fmt.Errorf("oauth: load user: %w", err)
		}
		acc.Email = info.Email
		_ = s.oauthRepo.Upsert(ctx, *acc)
	}

	// Create a new session for the OAuth login.
	sess, err := s.sessionSvc.Create(ctx, user.ID, ua, ip)
	if err != nil {
		return nil, fmt.Errorf("oauth: create session: %w", err)
	}

	// Issue access + refresh tokens.
	pair, err := s.authSvc.IssueTokensForUser(ctx, user, sess.ID)
	if err != nil {
		return nil, fmt.Errorf("oauth: issue tokens: %w", err)
	}

	s.auditSvc.Log(ctx, &user.ID, audit.ActionOAuthLogin, ip, ua,
		map[string]any{"provider": providerName, "new_user": isNewUser})

	return &LoginResult{Pair: pair, Session: sess, IsNewUser: isNewUser}, nil
}
