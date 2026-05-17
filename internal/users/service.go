package users

import (
	"context"

	"github.com/google/uuid"
)

// Service exposes user-level business operations.
type Service interface {
	GetByID(ctx context.Context, id uuid.UUID) (*User, error)
	GetByEmail(ctx context.Context, email string) (*User, error)
	Create(ctx context.Context, email string, passwordHash *string) (*User, error)
}

type service struct {
	repo Repo
}

// NewService creates a user Service backed by the given Repo.
func NewService(repo Repo) Service {
	return &service{repo: repo}
}

func (s *service) GetByID(ctx context.Context, id uuid.UUID) (*User, error) {
	return s.repo.GetByID(ctx, id)
}

func (s *service) GetByEmail(ctx context.Context, email string) (*User, error) {
	return s.repo.GetByEmail(ctx, email)
}

func (s *service) Create(ctx context.Context, email string, passwordHash *string) (*User, error) {
	return s.repo.Create(ctx, email, passwordHash)
}
