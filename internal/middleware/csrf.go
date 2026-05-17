package middleware

import (
	"net/http"
	"strings"

	"github.com/gorilla/csrf"

	"github.com/glow/api/internal/httputil"
)

// CSRFProtect wraps a handler with gorilla/csrf protection but transparently bypasses it
// for requests that supply a Bearer token or X-API-Key header (API clients don't need CSRF).
func CSRFProtect(secret []byte, secure bool, next http.Handler) http.Handler {
	opts := []csrf.Option{
		csrf.Secure(secure),
		csrf.SameSite(csrf.SameSiteLaxMode),
		csrf.ErrorHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httputil.WriteError(w, r, http.StatusForbidden, "CSRF token invalid or missing", nil)
		})),
	}
	csrfHandler := csrf.Protect(secret, opts...)(next)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip CSRF for token-authenticated requests (Bearer JWT, API key).
		if isTokenAuth(r) {
			next.ServeHTTP(w, r)
			return
		}
		// Skip CSRF if the request carries no session cookie — pure API/curl clients
		// cannot be CSRF-attacked because browsers only attach cookies automatically.
		if !hasAnyCookie(r) {
			next.ServeHTTP(w, r)
			return
		}
		csrfHandler.ServeHTTP(w, r)
	})
}

// CSRFTokenHeader injects the X-CSRF-Token response header for cookie-authenticated requests.
func CSRFTokenHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isTokenAuth(r) {
			// csrf.Token is safe to call even when CSRF is bypassed — it returns "" then.
			if tok := csrf.Token(r); tok != "" {
				w.Header().Set("X-CSRF-Token", tok)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// hasAnyCookie returns true if the request includes any cookies at all.
func hasAnyCookie(r *http.Request) bool {
	return len(r.Cookies()) > 0
}

func isTokenAuth(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	return strings.HasPrefix(h, "Bearer ") ||
		strings.HasPrefix(h, "ApiKey ") ||
		r.Header.Get("X-API-Key") != ""
}
