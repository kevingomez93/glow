package sessions

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/glow/api/internal/httputil"
)

// Handlers handles HTTP requests for the /sessions routes.
type Handlers struct {
	svc Service
}

// NewHandlers creates a Handlers instance.
func NewHandlers(svc Service) *Handlers {
	return &Handlers{svc: svc}
}

// List returns all active sessions for the authenticated user.
func (h *Handlers) List(w http.ResponseWriter, r *http.Request) {
	user := httputil.UserFromContext(r.Context())

	sessions, err := h.svc.List(r.Context(), user.ID)
	if err != nil {
		httputil.WriteError(w, r, http.StatusInternalServerError, "failed to list sessions", err)
		return
	}

	type sessionResp struct {
		ID         uuid.UUID `json:"id"`
		UserAgent  string    `json:"user_agent"`
		IP         string    `json:"ip"`
		CreatedAt  string    `json:"created_at"`
		LastSeenAt string    `json:"last_seen_at"`
		Current    bool      `json:"current"`
	}

	out := make([]sessionResp, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, sessionResp{
			ID:         s.ID,
			UserAgent:  s.UserAgent,
			IP:         s.IP,
			CreatedAt:  s.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			LastSeenAt: s.LastSeenAt.UTC().Format("2006-01-02T15:04:05Z"),
			Current:    s.ID == user.SessionID,
		})
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

// Delete revokes a specific session owned by the authenticated user.
func (h *Handlers) Delete(w http.ResponseWriter, r *http.Request) {
	user := httputil.UserFromContext(r.Context())
	idStr := chi.URLParam(r, "id")
	sessionID, err := uuid.Parse(idStr)
	if err != nil {
		httputil.WriteError(w, r, http.StatusBadRequest, "invalid session id", nil)
		return
	}

	if err := h.svc.Revoke(r.Context(), sessionID, user.ID); err != nil {
		if err == ErrNotFound {
			httputil.WriteError(w, r, http.StatusNotFound, "session not found", nil)
			return
		}
		httputil.WriteError(w, r, http.StatusInternalServerError, "failed to revoke session", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
