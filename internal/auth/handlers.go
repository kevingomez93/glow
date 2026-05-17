package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-playground/validator/v10"

	"github.com/glow/api/internal/httputil"
	"github.com/glow/api/internal/users"
)

var validate = validator.New()

// Handlers handles HTTP requests for /auth/* routes.
type Handlers struct {
	svc        Service
	cookieName string
	cookieSec  bool
}

// NewHandlers creates auth Handlers.
func NewHandlers(svc Service, cookieName string, cookieSecure bool) *Handlers {
	return &Handlers{svc: svc, cookieName: cookieName, cookieSec: cookieSecure}
}

// Register handles POST /auth/register.
func (h *Handlers) Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, r, http.StatusBadRequest, "invalid request body", nil)
		return
	}
	if err := validate.Struct(req); err != nil {
		httputil.WriteError(w, r, http.StatusUnprocessableEntity, err.Error(), nil)
		return
	}

	ip := httputil.RealIP(r)
	ua := r.UserAgent()

	pair, sess, err := h.svc.Register(r.Context(), req, ip, ua)
	if err != nil {
		if errors.Is(err, users.ErrEmailTaken) {
			httputil.WriteError(w, r, http.StatusConflict, "email already registered", nil)
			return
		}
		httputil.WriteError(w, r, http.StatusInternalServerError, "registration failed", err)
		return
	}

	h.setSessionCookie(w, sess.ID.String())
	httputil.WriteJSON(w, http.StatusCreated, TokenResponse{
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresIn:    int(time.Until(pair.AccessTokenExpiry).Seconds()),
		TokenType:    "Bearer",
	})
}

// Login handles POST /auth/login.
func (h *Handlers) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, r, http.StatusBadRequest, "invalid request body", nil)
		return
	}
	if err := validate.Struct(req); err != nil {
		httputil.WriteError(w, r, http.StatusUnprocessableEntity, err.Error(), nil)
		return
	}

	ip := httputil.RealIP(r)
	ua := r.UserAgent()

	pair, sess, err := h.svc.Login(r.Context(), req, ip, ua)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			httputil.WriteError(w, r, http.StatusUnauthorized, "invalid email or password", nil)
			return
		}
		httputil.WriteError(w, r, http.StatusInternalServerError, "login failed", err)
		return
	}

	h.setSessionCookie(w, sess.ID.String())
	httputil.WriteJSON(w, http.StatusOK, TokenResponse{
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresIn:    int(time.Until(pair.AccessTokenExpiry).Seconds()),
		TokenType:    "Bearer",
	})
}

// Refresh handles POST /auth/refresh.
func (h *Handlers) Refresh(w http.ResponseWriter, r *http.Request) {
	var req RefreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, r, http.StatusBadRequest, "invalid request body", nil)
		return
	}
	if err := validate.Struct(req); err != nil {
		httputil.WriteError(w, r, http.StatusUnprocessableEntity, err.Error(), nil)
		return
	}

	ip := httputil.RealIP(r)
	ua := r.UserAgent()

	pair, err := h.svc.Refresh(r.Context(), req.RefreshToken, ip, ua)
	if err != nil {
		switch {
		case errors.Is(err, ErrRefreshTokenNotFound),
			errors.Is(err, ErrRefreshTokenRevoked),
			errors.Is(err, ErrRefreshTokenExpired),
			errors.Is(err, ErrRefreshTokenReused):
			httputil.WriteError(w, r, http.StatusUnauthorized, "refresh token invalid or expired", nil)
		default:
			httputil.WriteError(w, r, http.StatusInternalServerError, "refresh failed", err)
		}
		return
	}

	httputil.WriteJSON(w, http.StatusOK, TokenResponse{
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresIn:    int(time.Until(pair.AccessTokenExpiry).Seconds()),
		TokenType:    "Bearer",
	})
}

// Logout handles POST /auth/logout.
func (h *Handlers) Logout(w http.ResponseWriter, r *http.Request) {
	u := httputil.UserFromContext(r.Context())
	if u == nil {
		httputil.WriteError(w, r, http.StatusUnauthorized, "not authenticated", nil)
		return
	}

	if err := h.svc.Logout(r.Context(), u.SessionID, u.ID); err != nil {
		httputil.WriteError(w, r, http.StatusInternalServerError, "logout failed", err)
		return
	}

	h.clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// Me handles GET /auth/me.
func (h *Handlers) Me(w http.ResponseWriter, r *http.Request) {
	u := httputil.UserFromContext(r.Context())
	if u == nil {
		httputil.WriteError(w, r, http.StatusUnauthorized, "not authenticated", nil)
		return
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":         u.ID,
		"session_id": u.SessionID,
		"roles":      u.Roles,
		"scopes":     u.Scopes,
	})
}

func (h *Handlers) setSessionCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSec,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((7 * 24 * time.Hour).Seconds()),
	})
}

func (h *Handlers) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSec,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
