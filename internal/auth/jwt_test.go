package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func newTestJWTManager(ttl time.Duration) *JWTManager {
	return NewJWTManager("test-secret-that-is-32-bytes-lon", ttl)
}

func TestJWT_RoundTrip(t *testing.T) {
	mgr := newTestJWTManager(15 * time.Minute)
	userID := uuid.New()
	sessionID := uuid.New()
	roles := []string{"user"}
	scopes := []string{"read:profile"}

	token, err := mgr.Issue(userID, sessionID, roles, scopes)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token")
	}
	// JWT has three dot-separated parts.
	if strings.Count(token, ".") != 2 {
		t.Fatalf("unexpected JWT format: %s", token)
	}

	claims, err := mgr.Parse(token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if claims.Subject != userID.String() {
		t.Errorf("sub: got %s, want %s", claims.Subject, userID.String())
	}
	if claims.SessionID != sessionID.String() {
		t.Errorf("sid: got %s, want %s", claims.SessionID, sessionID.String())
	}
	if len(claims.Roles) != 1 || claims.Roles[0] != "user" {
		t.Errorf("roles: %v", claims.Roles)
	}
}

func TestJWT_Expired(t *testing.T) {
	mgr := newTestJWTManager(-1 * time.Second) // already expired
	token, err := mgr.Issue(uuid.New(), uuid.New(), nil, nil)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	_, err = mgr.Parse(token)
	if err == nil {
		t.Fatal("expected error for expired token, got nil")
	}
	if err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired, got: %v", err)
	}
}

func TestJWT_BadSignature(t *testing.T) {
	mgr1 := newTestJWTManager(15 * time.Minute)
	mgr2 := NewJWTManager("different-secret-that-is-32-byte", 15*time.Minute)

	token, err := mgr1.Issue(uuid.New(), uuid.New(), nil, nil)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	_, err = mgr2.Parse(token)
	if err == nil {
		t.Fatal("expected error for bad signature, got nil")
	}
}

func TestJWT_Tampered(t *testing.T) {
	mgr := newTestJWTManager(15 * time.Minute)
	token, _ := mgr.Issue(uuid.New(), uuid.New(), nil, nil)

	// Flip a character in the signature portion.
	parts := strings.Split(token, ".")
	sig := []byte(parts[2])
	sig[0] ^= 0xFF
	tampered := parts[0] + "." + parts[1] + "." + string(sig)

	_, err := mgr.Parse(tampered)
	if err == nil {
		t.Fatal("expected error for tampered token")
	}
}
