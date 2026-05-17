package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type postgresRefreshTokenRepo struct {
	db *pgxpool.Pool
}

// NewRefreshTokenRepo returns a Postgres-backed RefreshTokenRepo.
func NewRefreshTokenRepo(db *pgxpool.Pool) RefreshTokenRepo {
	return &postgresRefreshTokenRepo{db: db}
}

func (r *postgresRefreshTokenRepo) Create(ctx context.Context, rt RefreshToken) error {
	_, err := r.db.Exec(ctx,
		`INSERT INTO refresh_tokens (id, user_id, session_id, family_id, token_hash, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		rt.ID, rt.UserID, rt.SessionID, rt.FamilyID, rt.TokenHash, rt.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("refresh_token: create: %w", err)
	}
	return nil
}

func (r *postgresRefreshTokenRepo) GetByHash(ctx context.Context, hash []byte) (*RefreshToken, error) {
	rt := &RefreshToken{}
	err := r.db.QueryRow(ctx,
		`SELECT id, user_id, session_id, family_id, token_hash, expires_at, used_at, revoked_at, created_at
		 FROM refresh_tokens
		 WHERE token_hash = $1`,
		hash,
	).Scan(&rt.ID, &rt.UserID, &rt.SessionID, &rt.FamilyID, &rt.TokenHash,
		&rt.ExpiresAt, &rt.UsedAt, &rt.RevokedAt, &rt.CreatedAt)

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRefreshTokenNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("refresh_token: get by hash: %w", err)
	}
	return rt, nil
}

func (r *postgresRefreshTokenRepo) MarkUsed(ctx context.Context, id uuid.UUID, usedAt time.Time) error {
	_, err := r.db.Exec(ctx,
		`UPDATE refresh_tokens SET used_at = $1 WHERE id = $2`,
		usedAt, id,
	)
	if err != nil {
		return fmt.Errorf("refresh_token: mark used: %w", err)
	}
	return nil
}

func (r *postgresRefreshTokenRepo) RevokeFamily(ctx context.Context, familyID uuid.UUID, revokedAt time.Time) error {
	_, err := r.db.Exec(ctx,
		`UPDATE refresh_tokens SET revoked_at = $1 WHERE family_id = $2 AND revoked_at IS NULL`,
		revokedAt, familyID,
	)
	if err != nil {
		return fmt.Errorf("refresh_token: revoke family: %w", err)
	}
	return nil
}
