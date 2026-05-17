// Package middleware contains HTTP middleware for the Glow API.
// Shared HTTP primitives (WriteJSON, AuthUser, etc.) live in internal/httputil to avoid
// import cycles between middleware and the auth/sessions/apikeys packages.
package middleware

import (
	"github.com/glow/api/internal/httputil"
)

// Re-export httputil types so callers can use either package path.
type AuthUser = httputil.AuthUser

// Convenience re-exports used inside this package.
var (
	WithUser           = httputil.WithUser
	UserFromContext    = httputil.UserFromContext
	WithRequestID      = httputil.WithRequestID
	RequestIDFromContext = httputil.RequestIDFromContext
	WriteJSON          = httputil.WriteJSON
	WriteError         = httputil.WriteError
	RealIP             = httputil.RealIP
)
