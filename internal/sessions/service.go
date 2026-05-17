package sessions

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// Service exposes session management operations.
type Service interface {
	Create(ctx context.Context, userID uuid.UUID, ua, ip string) (*Session, error)
	Get(ctx context.Context, id uuid.UUID) (*Session, error)
	List(ctx context.Context, userID uuid.UUID) ([]*Session, error)
	Revoke(ctx context.Context, sessionID, requestingUserID uuid.UUID) error
	RevokeAll(ctx context.Context, userID uuid.UUID) error
	Touch(ctx context.Context, id uuid.UUID) error
}

type service struct {
	repo Repo
}

// NewService creates a session Service backed by repo.
func NewService(repo Repo) Service {
	return &service{repo: repo}
}

func (s *service) Create(ctx context.Context, userID uuid.UUID, ua, ip string) (*Session, error) {
	return s.repo.Create(ctx, userID, ua, ip)
}

func (s *service) Get(ctx context.Context, id uuid.UUID) (*Session, error) {
	return s.repo.GetByID(ctx, id)
}

func (s *service) List(ctx context.Context, userID uuid.UUID) ([]*Session, error) {
	return s.repo.ListByUser(ctx, userID)
}

func (s *service) Revoke(ctx context.Context, sessionID, requestingUserID uuid.UUID) error {
	sess, err := s.repo.GetByID(ctx, sessionID)
	if err != nil {
		return err
	}
	if sess.UserID != requestingUserID {
		return fmt.Errorf("session does not belong to user")
	}
	return s.repo.Revoke(ctx, sessionID)
}

func (s *service) RevokeAll(ctx context.Context, userID uuid.UUID) error {
	return s.repo.RevokeAll(ctx, userID)
}

func (s *service) Touch(ctx context.Context, id uuid.UUID) error {
	return s.repo.TouchLastSeen(ctx, id)
}
