package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/glow/api/internal/audit"
	"github.com/glow/api/internal/rbac"
	"github.com/glow/api/internal/sessions"
	"github.com/glow/api/internal/users"
)

// Service handles all authentication business logic.
type Service interface {
	Register(ctx context.Context, req RegisterRequest, ip, ua string) (*TokenPair, *sessions.Session, error)
	Login(ctx context.Context, req LoginRequest, ip, ua string) (*TokenPair, *sessions.Session, error)
	Refresh(ctx context.Context, rawRefreshToken string, ip, ua string) (*TokenPair, error)
	Logout(ctx context.Context, sessionID uuid.UUID, userID uuid.UUID) error
	IssueTokensForUser(ctx context.Context, user *users.User, sessionID uuid.UUID) (*TokenPair, error)
}

// TokenPair is an access token + refresh token pair.
type TokenPair struct {
	AccessToken        string
	RefreshToken       string
	AccessTokenExpiry  time.Time
	RefreshTokenExpiry time.Time
}

type service struct {
	cfg         serviceConfig
	users       users.Service
	sessions    sessions.Service
	refreshRepo RefreshTokenRepo
	rbac        rbac.Repo
	audit       audit.Service
	jwt         *JWTManager
}

type serviceConfig struct {
	accessTTL  time.Duration
	refreshTTL time.Duration
}

// NewService creates an auth Service.
func NewService(
	jwtSecret string,
	accessTTL, refreshTTL time.Duration,
	userSvc users.Service,
	sessionSvc sessions.Service,
	refreshRepo RefreshTokenRepo,
	rbacRepo rbac.Repo,
	auditSvc audit.Service,
) Service {
	return &service{
		cfg:         serviceConfig{accessTTL: accessTTL, refreshTTL: refreshTTL},
		users:       userSvc,
		sessions:    sessionSvc,
		refreshRepo: refreshRepo,
		rbac:        rbacRepo,
		audit:       auditSvc,
		jwt:         NewJWTManager(jwtSecret, accessTTL),
	}
}

func (s *service) Register(ctx context.Context, req RegisterRequest, ip, ua string) (*TokenPair, *sessions.Session, error) {
	hash, err := HashPassword(req.Password)
	if err != nil {
		return nil, nil, fmt.Errorf("register: hash password: %w", err)
	}

	u, err := s.users.Create(ctx, req.Email, &hash)
	if err != nil {
		return nil, nil, err // ErrEmailTaken or wrapped DB error
	}

	if err := s.rbac.AssignDefaultRole(ctx, u.ID); err != nil {
		return nil, nil, fmt.Errorf("register: assign role: %w", err)
	}

	sess, pair, err := s.createSessionAndTokens(ctx, u, ip, ua)
	if err != nil {
		return nil, nil, err
	}

	s.audit.Log(ctx, &u.ID, audit.ActionRegister, ip, ua, map[string]any{"email": u.Email})
	return pair, sess, nil
}

func (s *service) Login(ctx context.Context, req LoginRequest, ip, ua string) (*TokenPair, *sessions.Session, error) {
	u, err := s.users.GetByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, users.ErrNotFound) {
			s.audit.Log(ctx, nil, audit.ActionLoginFailed, ip, ua, map[string]any{"email": req.Email, "reason": "user_not_found"})
			return nil, nil, ErrInvalidCredentials
		}
		return nil, nil, fmt.Errorf("login: get user: %w", err)
	}

	if u.PasswordHash == nil {
		s.audit.Log(ctx, &u.ID, audit.ActionLoginFailed, ip, ua, map[string]any{"reason": "oauth_only_account"})
		return nil, nil, ErrInvalidCredentials
	}

	if err := VerifyPassword(req.Password, *u.PasswordHash); err != nil {
		s.audit.Log(ctx, &u.ID, audit.ActionLoginFailed, ip, ua, map[string]any{"reason": "bad_password"})
		return nil, nil, ErrInvalidCredentials
	}

	sess, pair, err := s.createSessionAndTokens(ctx, u, ip, ua)
	if err != nil {
		return nil, nil, err
	}

	s.audit.Log(ctx, &u.ID, audit.ActionLoginSuccess, ip, ua, nil)
	return pair, sess, nil
}

func (s *service) Refresh(ctx context.Context, rawToken string, ip, ua string) (*TokenPair, error) {
	hash := HashToken(rawToken)

	existing, err := s.refreshRepo.GetByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, ErrRefreshTokenNotFound) {
			return nil, ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("refresh: get token: %w", err)
	}

	now := time.Now()

	if existing.RevokedAt != nil {
		return nil, ErrRefreshTokenRevoked
	}
	if existing.ExpiresAt.Before(now) {
		return nil, ErrRefreshTokenExpired
	}
	if existing.UsedAt != nil {
		// Reuse detected: revoke the whole family and the session.
		_ = s.refreshRepo.RevokeFamily(ctx, existing.FamilyID, now)
		_ = s.sessions.Revoke(ctx, existing.SessionID, existing.UserID)
		s.audit.Log(ctx, &existing.UserID, audit.ActionTokenRefreshReuse, ip, ua,
			map[string]any{"family_id": existing.FamilyID})
		return nil, ErrRefreshTokenReused
	}

	// Consume old token.
	if err = s.refreshRepo.MarkUsed(ctx, existing.ID, now); err != nil {
		return nil, fmt.Errorf("refresh: mark used: %w", err)
	}

	u, err := s.users.GetByID(ctx, existing.UserID)
	if err != nil {
		return nil, fmt.Errorf("refresh: get user: %w", err)
	}

	pair, err := s.issueNewPair(ctx, u, existing.SessionID, existing.FamilyID)
	if err != nil {
		return nil, err
	}

	s.audit.Log(ctx, &u.ID, audit.ActionTokenRefresh, ip, ua, nil)
	return pair, nil
}

func (s *service) Logout(ctx context.Context, sessionID, userID uuid.UUID) error {
	return s.sessions.Revoke(ctx, sessionID, userID)
}

func (s *service) IssueTokensForUser(ctx context.Context, u *users.User, sessionID uuid.UUID) (*TokenPair, error) {
	familyID := uuid.New()
	return s.issueNewPair(ctx, u, sessionID, familyID)
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func (s *service) createSessionAndTokens(ctx context.Context, u *users.User, ip, ua string) (*sessions.Session, *TokenPair, error) {
	sess, err := s.sessions.Create(ctx, u.ID, ua, ip)
	if err != nil {
		return nil, nil, fmt.Errorf("create session: %w", err)
	}

	familyID := uuid.New()
	pair, err := s.issueNewPair(ctx, u, sess.ID, familyID)
	if err != nil {
		return nil, nil, err
	}
	return sess, pair, nil
}

func (s *service) issueNewPair(ctx context.Context, u *users.User, sessionID, familyID uuid.UUID) (*TokenPair, error) {
	roles, err := s.rbac.GetUserRoles(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("issue pair: get roles: %w", err)
	}
	roleNames := make([]string, len(roles))
	for i, r := range roles {
		roleNames[i] = r.Name
	}

	scopes, err := s.rbac.GetUserScopes(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("issue pair: get scopes: %w", err)
	}

	accessToken, err := s.jwt.Issue(u.ID, sessionID, roleNames, scopes)
	if err != nil {
		return nil, fmt.Errorf("issue pair: jwt: %w", err)
	}

	plainRT, rtHash, err := GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	rt := RefreshToken{
		ID:        uuid.New(),
		UserID:    u.ID,
		SessionID: sessionID,
		FamilyID:  familyID,
		TokenHash: rtHash,
		ExpiresAt: now.Add(s.cfg.refreshTTL),
		CreatedAt: now,
	}
	if err = s.refreshRepo.Create(ctx, rt); err != nil {
		return nil, fmt.Errorf("issue pair: store refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:        accessToken,
		RefreshToken:       plainRT,
		AccessTokenExpiry:  now.Add(s.cfg.accessTTL),
		RefreshTokenExpiry: rt.ExpiresAt,
	}, nil
}

// ErrInvalidCredentials is returned when email or password is incorrect.
var ErrInvalidCredentials = errors.New("invalid email or password")
