package apikeys

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/glow/api/internal/audit"
)

// CreateRequest is the payload for creating an API key.
type CreateRequest struct {
	Name      string     `json:"name"       validate:"required,max=100"`
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at"` // optional
}

// CreatedKey is returned exactly once when a key is created (contains the plaintext secret).
type CreatedKey struct {
	APIKey
	PlaintextKey string `json:"key"` // shown only at creation time
}

// Service exposes API key operations.
type Service interface {
	Create(ctx context.Context, userID uuid.UUID, req CreateRequest) (*CreatedKey, error)
	List(ctx context.Context, userID uuid.UUID) ([]*APIKey, error)
	Revoke(ctx context.Context, keyID, userID uuid.UUID) error
	Verify(ctx context.Context, rawKey string) (*APIKey, error)
}

type service struct {
	repo  Repo
	audit audit.Service
}

// NewService creates an API key Service.
func NewService(repo Repo, auditSvc audit.Service) Service {
	return &service{repo: repo, audit: auditSvc}
}

// keyPrefixLen is the number of visible characters in the key prefix (for listing).
const keyPrefixLen = 12

func (s *service) Create(ctx context.Context, userID uuid.UUID, req CreateRequest) (*CreatedKey, error) {
	rawSecret := make([]byte, 32)
	if _, err := rand.Read(rawSecret); err != nil {
		return nil, fmt.Errorf("apikeys: generate secret: %w", err)
	}
	secretB64 := base64.RawURLEncoding.EncodeToString(rawSecret)
	plaintext := "ak_" + secretB64
	prefix := plaintext[:keyPrefixLen]

	sum := sha256.Sum256([]byte(plaintext))
	keyHash := sum[:]

	k := APIKey{
		ID:        uuid.New(),
		UserID:    userID,
		Name:      req.Name,
		Prefix:    prefix,
		KeyHash:   keyHash,
		Scopes:    req.Scopes,
		ExpiresAt: req.ExpiresAt,
		CreatedAt: time.Now(),
	}

	if err := s.repo.Create(ctx, k); err != nil {
		return nil, err
	}

	s.audit.Log(ctx, &userID, audit.ActionAPIKeyCreate, "", "", map[string]any{"key_id": k.ID, "name": k.Name})

	return &CreatedKey{APIKey: k, PlaintextKey: plaintext}, nil
}

func (s *service) List(ctx context.Context, userID uuid.UUID) ([]*APIKey, error) {
	return s.repo.ListByUser(ctx, userID)
}

func (s *service) Revoke(ctx context.Context, keyID, userID uuid.UUID) error {
	if err := s.repo.Revoke(ctx, keyID, userID); err != nil {
		return err
	}
	s.audit.Log(ctx, &userID, audit.ActionAPIKeyRevoke, "", "", map[string]any{"key_id": keyID})
	return nil
}

func (s *service) Verify(ctx context.Context, rawKey string) (*APIKey, error) {
	if len(rawKey) < keyPrefixLen {
		return nil, errors.New("key too short")
	}
	prefix := rawKey[:keyPrefixLen]

	k, err := s.repo.GetByPrefix(ctx, prefix)
	if err != nil {
		return nil, ErrNotFound
	}
	if !k.IsValid() {
		return nil, ErrNotFound
	}

	sum := sha256.Sum256([]byte(rawKey))
	if !equalBytes(sum[:], k.KeyHash) {
		return nil, ErrNotFound
	}

	// Best-effort last-used update.
	go func() {
		_ = s.repo.TouchLastUsed(context.Background(), k.ID)
	}()

	return k, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// ErrKeyTampered is returned when the hash does not match.
var ErrKeyTampered = errors.New("api key invalid")

// ParsePrefix extracts the prefix from a raw API key.
func ParsePrefix(rawKey string) string {
	if len(rawKey) < keyPrefixLen {
		return ""
	}
	parts := strings.SplitN(rawKey, "_", 3)
	if len(parts) < 2 {
		return rawKey[:keyPrefixLen]
	}
	return rawKey[:keyPrefixLen]
}
