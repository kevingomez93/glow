package users

import (
	"time"

	"github.com/google/uuid"
)

// User is the core user domain model.
type User struct {
	ID            uuid.UUID
	Email         string
	PasswordHash  *string // nil for pure-OAuth accounts
	EmailVerified bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}
