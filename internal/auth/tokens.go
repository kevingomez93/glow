package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// RefreshToken represents a stored refresh token entry.
type RefreshToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	SessionID uuid.UUID
	FamilyID  uuid.UUID // all tokens in a rotation chain share a FamilyID
	TokenHash []byte
	ExpiresAt time.Time
	UsedAt    *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// IsValid returns true if the token has not been used, revoked, or expired.
func (rt *RefreshToken) IsValid() bool {
	now := time.Now()
	return rt.UsedAt == nil && rt.RevokedAt == nil && rt.ExpiresAt.After(now)
}

// RefreshTokenRepo is the persistence interface for refresh tokens.
type RefreshTokenRepo interface {
	Create(ctx context.Context, rt RefreshToken) error
	GetByHash(ctx context.Context, hash []byte) (*RefreshToken, error)
	MarkUsed(ctx context.Context, id uuid.UUID, usedAt time.Time) error
	RevokeFamily(ctx context.Context, familyID uuid.UUID, revokedAt time.Time) error
}

// GenerateRefreshToken returns a cryptographically random base64url token and its SHA-256 hash.
func GenerateRefreshToken() (plaintext string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("generate refresh token: %w", err)
	}
	plaintext = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plaintext))
	hash = sum[:]
	return plaintext, hash, nil
}

// HashToken returns the SHA-256 hash of a plaintext token string.
func HashToken(plaintext string) []byte {
	sum := sha256.Sum256([]byte(plaintext))
	return sum[:]
}

// ErrRefreshTokenNotFound is returned when a token hash has no match.
var ErrRefreshTokenNotFound = errors.New("refresh token not found")

// ErrRefreshTokenReused is returned when a token that was already used is presented (replay attack).
var ErrRefreshTokenReused = errors.New("refresh token reuse detected")

// ErrRefreshTokenRevoked is returned when the token's family has been revoked.
var ErrRefreshTokenRevoked = errors.New("refresh token revoked")

// ErrRefreshTokenExpired is returned when the token's expiry has passed.
var ErrRefreshTokenExpired = errors.New("refresh token expired")
