package audit

import (
	"context"
	"log/slog"

	"github.com/google/uuid"
)

// Action constants for all audited events.
const (
	ActionRegister              = "register"
	ActionLoginSuccess          = "login.success"
	ActionLoginFailed           = "login.failed"
	ActionLogout                = "logout"
	ActionTokenRefresh          = "token.refresh"
	ActionTokenRefreshReuse     = "token.refresh.reuse_detected"
	ActionAPIKeyCreate          = "apikey.create"
	ActionAPIKeyRevoke          = "apikey.revoke"
	ActionOAuthLogin            = "oauth.login"
	ActionSessionRevoke         = "session.revoke"
)

// Service is the application-layer interface for recording audit events.
type Service interface {
	Log(ctx context.Context, userID *uuid.UUID, action, ip, ua string, meta map[string]any)
}

type service struct {
	repo Repo
}

// NewService creates an audit Service backed by the given Repo.
func NewService(repo Repo) Service {
	return &service{repo: repo}
}

// Log records an audit entry. Errors are logged but not propagated (best-effort).
func (s *service) Log(ctx context.Context, userID *uuid.UUID, action, ip, ua string, meta map[string]any) {
	if meta == nil {
		meta = map[string]any{}
	}
	e := Entry{
		UserID:    userID,
		Action:    action,
		IP:        ip,
		UserAgent: ua,
		Metadata:  meta,
	}
	if err := s.repo.Create(ctx, e); err != nil {
		slog.ErrorContext(ctx, "audit log failed", "action", action, "error", err)
	}
}
