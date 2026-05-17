package oauth

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Account links an external OAuth identity to a local user.
type Account struct {
	ID             uuid.UUID
	UserID         uuid.UUID
	Provider       string
	ProviderUserID string
	Email          string
}

// ErrAccountNotFound is returned when no OAuth account matches the lookup.
var ErrAccountNotFound = errors.New("oauth account not found")

// Repo provides OAuth account persistence.
type Repo interface {
	FindByProvider(ctx context.Context, provider, providerUserID string) (*Account, error)
	Upsert(ctx context.Context, acc Account) error
}

type postgresRepo struct {
	db *pgxpool.Pool
}

// NewRepo returns a Postgres-backed Repo.
func NewRepo(db *pgxpool.Pool) Repo {
	return &postgresRepo{db: db}
}

func (r *postgresRepo) FindByProvider(ctx context.Context, provider, providerUserID string) (*Account, error) {
	acc := &Account{}
	err := r.db.QueryRow(ctx,
		`SELECT id, user_id, provider, provider_user_id, email
		 FROM oauth_accounts
		 WHERE provider = $1 AND provider_user_id = $2`,
		provider, providerUserID,
	).Scan(&acc.ID, &acc.UserID, &acc.Provider, &acc.ProviderUserID, &acc.Email)

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAccountNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("oauth: find by provider: %w", err)
	}
	return acc, nil
}

func (r *postgresRepo) Upsert(ctx context.Context, acc Account) error {
	_, err := r.db.Exec(ctx,
		`INSERT INTO oauth_accounts (id, user_id, provider, provider_user_id, email)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (provider, provider_user_id)
		 DO UPDATE SET email = EXCLUDED.email, updated_at = NOW()`,
		acc.ID, acc.UserID, acc.Provider, acc.ProviderUserID, acc.Email,
	)
	if err != nil {
		return fmt.Errorf("oauth: upsert: %w", err)
	}
	return nil
}
