package apikeys

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// ─── no-op audit service ──────────────────────────────────────────────────────

type noopAudit struct{}

func (noopAudit) Log(_ context.Context, _ *uuid.UUID, _, _, _ string, _ map[string]any) {}

// ─── in-memory repo ───────────────────────────────────────────────────────────

type inMemRepo struct {
	keys map[uuid.UUID]*APIKey
}

func newInMemRepo() *inMemRepo {
	return &inMemRepo{keys: make(map[uuid.UUID]*APIKey)}
}

func (r *inMemRepo) Create(_ context.Context, k APIKey) error {
	cp := k
	r.keys[k.ID] = &cp
	return nil
}

func (r *inMemRepo) GetByPrefix(_ context.Context, prefix string) (*APIKey, error) {
	for _, k := range r.keys {
		if k.Prefix == prefix {
			cp := *k
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (r *inMemRepo) ListByUser(_ context.Context, userID uuid.UUID) ([]*APIKey, error) {
	var out []*APIKey
	for _, k := range r.keys {
		if k.UserID == userID {
			cp := *k
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (r *inMemRepo) Revoke(_ context.Context, id, userID uuid.UUID) error {
	k, ok := r.keys[id]
	if !ok || k.UserID != userID {
		return ErrNotFound
	}
	now := time.Now()
	k.RevokedAt = &now
	return nil
}

func (r *inMemRepo) TouchLastUsed(_ context.Context, id uuid.UUID) error {
	now := time.Now()
	if k, ok := r.keys[id]; ok {
		k.LastUsedAt = &now
	}
	return nil
}

// ─── tests ────────────────────────────────────────────────────────────────────

func newTestService() Service {
	return NewService(newInMemRepo(), noopAudit{})
}

func TestAPIKey_CreateAndVerify(t *testing.T) {
	svc := newTestService()
	userID := uuid.New()

	created, err := svc.Create(context.Background(), userID, CreateRequest{Name: "test-key"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !strings.HasPrefix(created.PlaintextKey, "ak_") {
		t.Fatalf("key must start with ak_, got: %s", created.PlaintextKey[:10])
	}
	if created.Prefix != created.PlaintextKey[:keyPrefixLen] {
		t.Fatalf("stored prefix %q must match first %d chars of key %q",
			created.Prefix, keyPrefixLen, created.PlaintextKey)
	}

	// Verify the correct key.
	found, err := svc.Verify(context.Background(), created.PlaintextKey)
	if err != nil {
		t.Fatalf("verify correct key: %v", err)
	}
	if found.ID != created.ID {
		t.Fatalf("returned wrong key id")
	}
}

func TestAPIKey_TamperedKey(t *testing.T) {
	svc := newTestService()
	userID := uuid.New()

	created, _ := svc.Create(context.Background(), userID, CreateRequest{Name: "key"})

	// Flip a character in the secret portion.
	tampered := []byte(created.PlaintextKey)
	tampered[len(tampered)-1] ^= 0xFF
	_, err := svc.Verify(context.Background(), string(tampered))
	if err == nil {
		t.Fatal("expected error for tampered key, got nil")
	}
}

func TestAPIKey_HashMatchesPrefix(t *testing.T) {
	svc := newTestService()
	created, _ := svc.Create(context.Background(), uuid.New(), CreateRequest{Name: "k"})

	// The SHA-256 of the plaintext must match the stored hash.
	sum := sha256.Sum256([]byte(created.PlaintextKey))
	if string(sum[:]) != string(created.KeyHash) {
		t.Fatal("stored hash does not match sha256(plaintext)")
	}
}

func TestAPIKey_Revoke(t *testing.T) {
	svc := newTestService()
	userID := uuid.New()
	created, _ := svc.Create(context.Background(), userID, CreateRequest{Name: "k"})

	if err := svc.Revoke(context.Background(), created.ID, userID); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	_, err := svc.Verify(context.Background(), created.PlaintextKey)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after revoke, got: %v", err)
	}
}

func TestAPIKey_RevokeWrongUser(t *testing.T) {
	svc := newTestService()
	owner := uuid.New()
	other := uuid.New()
	created, _ := svc.Create(context.Background(), owner, CreateRequest{Name: "k"})

	err := svc.Revoke(context.Background(), created.ID, other)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound when revoking from wrong user, got: %v", err)
	}
}
