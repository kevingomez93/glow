package oauth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/glow/api/internal/httputil"
)

const stateCookieName = "oauth_state"
const stateCookieTTL = 10 * time.Minute

// Handlers handles /oauth/{provider}/* routes.
type Handlers struct {
	registry     Registry
	svc          Service
	cookieSecure bool
}

// NewHandlers creates OAuth Handlers.
func NewHandlers(registry Registry, svc Service, cookieSecure bool) *Handlers {
	return &Handlers{registry: registry, svc: svc, cookieSecure: cookieSecure}
}

// Login handles GET /oauth/{provider}/login — redirects to the provider.
func (h *Handlers) Login(w http.ResponseWriter, r *http.Request) {
	providerName := chi.URLParam(r, "provider")
	provider, err := h.registry.Get(providerName)
	if err != nil {
		httputil.WriteError(w, r, http.StatusNotFound, fmt.Sprintf("provider %q not found", providerName), nil)
		return
	}

	state, err := generateState()
	if err != nil {
		httputil.WriteError(w, r, http.StatusInternalServerError, "failed to generate state", err)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    state,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(stateCookieTTL.Seconds()),
	})

	http.Redirect(w, r, provider.AuthURL(state), http.StatusTemporaryRedirect)
}

// Callback handles GET /oauth/{provider}/callback.
func (h *Handlers) Callback(w http.ResponseWriter, r *http.Request) {
	providerName := chi.URLParam(r, "provider")

	// Validate state to prevent CSRF.
	stateCookie, err := r.Cookie(stateCookieName)
	if err != nil || stateCookie.Value == "" {
		httputil.WriteError(w, r, http.StatusBadRequest, "missing oauth state cookie", nil)
		return
	}
	if r.URL.Query().Get("state") != stateCookie.Value {
		httputil.WriteError(w, r, http.StatusBadRequest, "oauth state mismatch", nil)
		return
	}
	// Clear state cookie.
	http.SetCookie(w, &http.Cookie{Name: stateCookieName, Value: "", MaxAge: -1, Path: "/"})

	code := r.URL.Query().Get("code")
	if code == "" {
		errParam := r.URL.Query().Get("error")
		httputil.WriteError(w, r, http.StatusBadRequest,
			fmt.Sprintf("oauth error from provider: %s", errParam), nil)
		return
	}

	ip := httputil.RealIP(r)
	ua := r.UserAgent()

	result, err := h.svc.HandleCallback(r.Context(), providerName, code, ip, ua)
	if err != nil {
		if errors.Is(err, ErrProviderNotFound) {
			httputil.WriteError(w, r, http.StatusNotFound, "provider not found", nil)
			return
		}
		httputil.WriteError(w, r, http.StatusInternalServerError, "oauth login failed", err)
		return
	}

	// Set session cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    result.Session.ID.String(),
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((7 * 24 * time.Hour).Seconds()),
	})

	status := http.StatusOK
	if result.IsNewUser {
		status = http.StatusCreated
	}
	httputil.WriteJSON(w, status, map[string]any{
		"access_token":  result.Pair.AccessToken,
		"refresh_token": result.Pair.RefreshToken,
		"expires_in":    int(time.Until(result.Pair.AccessTokenExpiry).Seconds()),
		"token_type":    "Bearer",
		"new_user":      result.IsNewUser,
	})
}

func generateState() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
