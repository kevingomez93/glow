// Package httputil provides shared HTTP helpers used across handler and middleware packages.
// It has no imports from other internal packages, preventing import cycles.
package httputil

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

type contextKey string

const (
	userContextKey contextKey = "auth_user"
	requestIDKey   contextKey = "request_id"
)

// AuthUser carries the authenticated principal through the request context.
type AuthUser struct {
	ID        uuid.UUID
	SessionID uuid.UUID
	Roles     []string
	Scopes    []string
}

// WithUser stores an AuthUser in the request context.
func WithUser(ctx context.Context, u *AuthUser) context.Context {
	return context.WithValue(ctx, userContextKey, u)
}

// UserFromContext retrieves the AuthUser from the request context. Returns nil if unauthenticated.
func UserFromContext(ctx context.Context) *AuthUser {
	u, _ := ctx.Value(userContextKey).(*AuthUser)
	return u
}

// WithRequestID stores a request ID in the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestIDFromContext retrieves the request ID from the context.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

// WriteJSON serialises v as JSON and writes it with the given status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("write json response", "error", err)
	}
}

// errorResponse is the standard error envelope returned by WriteError.
type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
	ReqID   string `json:"request_id,omitempty"`
}

// WriteError writes a structured JSON error response and optionally logs the error.
func WriteError(w http.ResponseWriter, r *http.Request, status int, message string, err error) {
	resp := errorResponse{
		Error:   http.StatusText(status),
		Message: message,
		ReqID:   RequestIDFromContext(r.Context()),
	}
	if err != nil {
		slog.ErrorContext(r.Context(), message, "error", err, "status", status)
	}
	WriteJSON(w, status, resp)
}

// RealIP extracts the best-effort client IP from the request, respecting proxy headers.
func RealIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	addr := r.RemoteAddr
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		return addr[:idx]
	}
	return addr
}
