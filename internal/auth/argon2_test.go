package auth

import (
	"strings"
	"testing"
)

// fastParams uses very low cost for tests so they run quickly.
var fastParams = Argon2Params{Time: 1, Memory: 64, Threads: 1, KeyLen: 32, SaltLen: 16}

func TestHashPassword_RoundTrip(t *testing.T) {
	hash, err := HashPasswordWithParams("correct-horse-battery-staple", fastParams)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}
	if err := VerifyPassword("correct-horse-battery-staple", hash); err != nil {
		t.Fatalf("verify correct password: %v", err)
	}
}

func TestHashPassword_WrongPassword(t *testing.T) {
	hash, err := HashPasswordWithParams("my-secret", fastParams)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	err = VerifyPassword("wrong-password", hash)
	if err == nil {
		t.Fatal("expected error for wrong password, got nil")
	}
	if err != ErrInvalidPassword {
		t.Fatalf("expected ErrInvalidPassword, got: %v", err)
	}
}

func TestHashPassword_Unique(t *testing.T) {
	// Two hashes of the same password must differ (unique salts).
	h1, _ := HashPasswordWithParams("same", fastParams)
	h2, _ := HashPasswordWithParams("same", fastParams)
	if h1 == h2 {
		t.Fatal("two hashes of the same password must not be equal (salts must differ)")
	}
}

func TestHashPassword_EmptyPassword(t *testing.T) {
	hash, err := HashPasswordWithParams("", fastParams)
	if err != nil {
		t.Fatalf("hash empty password: %v", err)
	}
	if err := VerifyPassword("", hash); err != nil {
		t.Fatalf("verify empty password: %v", err)
	}
	if err := VerifyPassword("not-empty", hash); err != ErrInvalidPassword {
		t.Fatalf("expected ErrInvalidPassword for non-empty vs empty hash")
	}
}

func TestDecodeHash_InvalidFormat(t *testing.T) {
	cases := []string{
		"",
		"not-a-hash",
		"$argon2id$v=19$m=64,t=1,p=1$",      // missing hash segment
		"$argon2i$v=19$m=64,t=1,p=1$salt$hash", // wrong algorithm
	}
	for _, c := range cases {
		if err := VerifyPassword("x", c); err == nil {
			t.Errorf("expected error for invalid hash %q, got nil", c)
		}
	}
}
