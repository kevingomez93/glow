package middleware

import (
	"net/http"
	"strings"

	"github.com/google/uuid"

	authpkg "github.com/glow/api/internal/auth"
	"github.com/glow/api/internal/httputil"
)

// RequireAuth is a middleware that enforces authentication.
// It tries three strategies in order: Bearer JWT → session cookie → X-API-Key header.
func RequireAuth(
	jwtMgr *authpkg.JWTManager,
	cookieName string,
	lookupSession func(r *http.Request, sessionID uuid.UUID) (*httputil.AuthUser, error),
	lookupAPIKey func(r *http.Request, rawKey string) (*httputil.AuthUser, error),
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. Bearer JWT
			if bearer := extractBearer(r); bearer != "" {
				claims, err := jwtMgr.Parse(bearer)
				if err != nil {
					httputil.WriteError(w, r, http.StatusUnauthorized, "invalid or expired token", nil)
					return
				}
				userID, err := uuid.Parse(claims.Subject)
				if err != nil {
					httputil.WriteError(w, r, http.StatusUnauthorized, "invalid token subject", nil)
					return
				}
				sessionID, _ := uuid.Parse(claims.SessionID)
				u := &httputil.AuthUser{
					ID:        userID,
					SessionID: sessionID,
					Roles:     claims.Roles,
					Scopes:    claims.Scopes,
				}
				next.ServeHTTP(w, r.WithContext(httputil.WithUser(r.Context(), u)))
				return
			}

			// 2. Session cookie
			if cookie, err := r.Cookie(cookieName); err == nil && cookie.Value != "" {
				if sessionID, err := uuid.Parse(cookie.Value); err == nil {
					if u, err := lookupSession(r, sessionID); err == nil {
						next.ServeHTTP(w, r.WithContext(httputil.WithUser(r.Context(), u)))
						return
					}
				}
			}

			// 3. X-API-Key header
			if apiKey := r.Header.Get("X-API-Key"); apiKey != "" {
				if u, err := lookupAPIKey(r, apiKey); err == nil {
					next.ServeHTTP(w, r.WithContext(httputil.WithUser(r.Context(), u)))
					return
				}
			}

			httputil.WriteError(w, r, http.StatusUnauthorized, "authentication required", nil)
		})
	}
}

// RequireRole returns a middleware that rejects requests unless the user has the specified role.
func RequireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := httputil.UserFromContext(r.Context())
			if u == nil {
				httputil.WriteError(w, r, http.StatusUnauthorized, "authentication required", nil)
				return
			}
			for _, ro := range u.Roles {
				if ro == role {
					next.ServeHTTP(w, r)
					return
				}
			}
			httputil.WriteError(w, r, http.StatusForbidden, "insufficient role", nil)
		})
	}
}

// RequireScope returns a middleware that rejects requests unless the user has the specified scope.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := httputil.UserFromContext(r.Context())
			if u == nil {
				httputil.WriteError(w, r, http.StatusUnauthorized, "authentication required", nil)
				return
			}
			for _, s := range u.Scopes {
				if s == scope {
					next.ServeHTTP(w, r)
					return
				}
			}
			httputil.WriteError(w, r, http.StatusForbidden, "insufficient scope", nil)
		})
	}
}

func extractBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}
