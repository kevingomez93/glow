package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// inMemRefreshTokenRepo is a test double for RefreshTokenRepo.
type inMemRefreshTokenRepo struct {
	mu     sync.Mutex
	tokens map[string]*RefreshToken // keyed by hex of hash
}

func newInMemRefreshTokenRepo() *inMemRefreshTokenRepo {
	return &inMemRefreshTokenRepo{tokens: make(map[string]*RefreshToken)}
}

func key(hash []byte) string { return string(hash) }

func (r *inMemRefreshTokenRepo) Create(_ context.Context, rt RefreshToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := rt
	r.tokens[key(rt.TokenHash)] = &cp
	return nil
}

func (r *inMemRefreshTokenRepo) GetByHash(_ context.Context, hash []byte) (*RefreshToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rt, ok := r.tokens[key(hash)]
	if !ok {
		return nil, ErrRefreshTokenNotFound
	}
	cp := *rt
	return &cp, nil
}

func (r *inMemRefreshTokenRepo) MarkUsed(_ context.Context, id uuid.UUID, usedAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rt := range r.tokens {
		if rt.ID == id {
			rt.UsedAt = &usedAt
			return nil
		}
	}
	return errors.New("token not found")
}

func (r *inMemRefreshTokenRepo) RevokeFamily(_ context.Context, familyID uuid.UUID, revokedAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rt := range r.tokens {
		if rt.FamilyID == familyID {
			rt.RevokedAt = &revokedAt
		}
	}
	return nil
}

// rotateToken is a pure rotation helper extracted so it can be unit-tested without full service.
func rotateToken(
	ctx context.Context,
	repo RefreshTokenRepo,
	plaintext string,
	ttl time.Duration,
) (newPlaintext string, rt *RefreshToken, err error) {
	hash := HashToken(plaintext)

	existing, err := repo.GetByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, ErrRefreshTokenNotFound) {
			return "", nil, ErrRefreshTokenNotFound
		}
		return "", nil, err
	}

	now := time.Now()

	if existing.RevokedAt != nil {
		return "", nil, ErrRefreshTokenRevoked
	}
	if existing.ExpiresAt.Before(now) {
		return "", nil, ErrRefreshTokenExpired
	}
	if existing.UsedAt != nil {
		// Reuse detected: revoke the entire family.
		_ = repo.RevokeFamily(ctx, existing.FamilyID, now)
		return "", nil, ErrRefreshTokenReused
	}

	// Consume old token.
	if err = repo.MarkUsed(ctx, existing.ID, now); err != nil {
		return "", nil, err
	}

	// Mint a new token in the same family.
	newPlain, newHash, err := GenerateRefreshToken()
	if err != nil {
		return "", nil, err
	}
	newRT := RefreshToken{
		ID:        uuid.New(),
		UserID:    existing.UserID,
		SessionID: existing.SessionID,
		FamilyID:  existing.FamilyID,
		TokenHash: newHash,
		ExpiresAt: now.Add(ttl),
		CreatedAt: now,
	}
	if err = repo.Create(ctx, newRT); err != nil {
		return "", nil, err
	}
	return newPlain, &newRT, nil
}

// ─── Tests ────────────────────────────────────────────────────────────────────

func seedToken(t *testing.T, repo RefreshTokenRepo) (plaintext string, rt RefreshToken) {
	t.Helper()
	plain, hash, err := GenerateRefreshToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	rt = RefreshToken{
		ID:        uuid.New(),
		UserID:    uuid.New(),
		SessionID: uuid.New(),
		FamilyID:  uuid.New(),
		TokenHash: hash,
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
		CreatedAt: time.Now(),
	}
	if err = repo.Create(context.Background(), rt); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	return plain, rt
}

func TestRefreshToken_ValidRotation(t *testing.T) {
	repo := newInMemRefreshTokenRepo()
	plain, original := seedToken(t, repo)

	newPlain, newRT, err := rotateToken(context.Background(), repo, plain, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if newPlain == plain {
		t.Fatal("new token must differ from old token")
	}
	if newRT.FamilyID != original.FamilyID {
		t.Fatal("family_id must be preserved across rotation")
	}

	// Old token must now be marked as used.
	old, _ := repo.GetByHash(context.Background(), HashToken(plain))
	if old.UsedAt == nil {
		t.Fatal("old token must be marked used after rotation")
	}
}

func TestRefreshToken_ReuseDetection(t *testing.T) {
	repo := newInMemRefreshTokenRepo()
	plain, original := seedToken(t, repo)

	// First rotation succeeds.
	_, _, err := rotateToken(context.Background(), repo, plain, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("first rotate: %v", err)
	}

	// Second rotation with the same (now consumed) token must be detected as reuse.
	_, _, err = rotateToken(context.Background(), repo, plain, 7*24*time.Hour)
	if !errors.Is(err, ErrRefreshTokenReused) {
		t.Fatalf("expected ErrRefreshTokenReused, got: %v", err)
	}

	// The entire family must now be revoked.
	old, _ := repo.GetByHash(context.Background(), HashToken(plain))
	if old.RevokedAt == nil {
		t.Fatal("family must be revoked after reuse detection")
	}
	_ = original
}

func TestRefreshToken_NotFound(t *testing.T) {
	repo := newInMemRefreshTokenRepo()
	_, _, err := rotateToken(context.Background(), repo, "nonexistent-token", time.Hour)
	if !errors.Is(err, ErrRefreshTokenNotFound) {
		t.Fatalf("expected ErrRefreshTokenNotFound, got: %v", err)
	}
}

func TestRefreshToken_Expired(t *testing.T) {
	repo := newInMemRefreshTokenRepo()
	plain, hash, _ := GenerateRefreshToken()
	past := time.Now().Add(-time.Hour)
	rt := RefreshToken{
		ID: uuid.New(), UserID: uuid.New(), SessionID: uuid.New(),
		FamilyID: uuid.New(), TokenHash: hash, ExpiresAt: past, CreatedAt: past,
	}
	_ = repo.Create(context.Background(), rt)

	_, _, err := rotateToken(context.Background(), repo, plain, time.Hour)
	if !errors.Is(err, ErrRefreshTokenExpired) {
		t.Fatalf("expected ErrRefreshTokenExpired, got: %v", err)
	}
}

func TestGenerateRefreshToken_Unique(t *testing.T) {
	p1, h1, _ := GenerateRefreshToken()
	p2, h2, _ := GenerateRefreshToken()
	if p1 == p2 {
		t.Fatal("two tokens must not be equal")
	}
	if string(h1) == string(h2) {
		t.Fatal("two token hashes must not be equal")
	}
}
