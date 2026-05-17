package apikeys

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"

	"github.com/glow/api/internal/httputil"
)

var validate = validator.New()

// Handlers handles HTTP requests for /api-keys routes.
type Handlers struct {
	svc Service
}

// NewHandlers creates api-key Handlers.
func NewHandlers(svc Service) *Handlers {
	return &Handlers{svc: svc}
}

// Create handles POST /api-keys.
func (h *Handlers) Create(w http.ResponseWriter, r *http.Request) {
	u := httputil.UserFromContext(r.Context())

	var req CreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, r, http.StatusBadRequest, "invalid request body", nil)
		return
	}
	if err := validate.Struct(req); err != nil {
		httputil.WriteError(w, r, http.StatusUnprocessableEntity, err.Error(), nil)
		return
	}

	created, err := h.svc.Create(r.Context(), u.ID, req)
	if err != nil {
		httputil.WriteError(w, r, http.StatusInternalServerError, "failed to create api key", err)
		return
	}

	httputil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":         created.ID,
		"name":       created.Name,
		"prefix":     created.Prefix,
		"key":        created.PlaintextKey, // shown only once
		"scopes":     created.Scopes,
		"expires_at": created.ExpiresAt,
		"created_at": created.CreatedAt,
	})
}

// List handles GET /api-keys.
func (h *Handlers) List(w http.ResponseWriter, r *http.Request) {
	u := httputil.UserFromContext(r.Context())

	keys, err := h.svc.List(r.Context(), u.ID)
	if err != nil {
		httputil.WriteError(w, r, http.StatusInternalServerError, "failed to list api keys", err)
		return
	}

	type keyResp struct {
		ID         uuid.UUID  `json:"id"`
		Name       string     `json:"name"`
		Prefix     string     `json:"prefix"`
		Scopes     []string   `json:"scopes"`
		LastUsedAt *time.Time `json:"last_used_at"`
		ExpiresAt  *time.Time `json:"expires_at"`
		CreatedAt  time.Time  `json:"created_at"`
	}

	out := make([]keyResp, 0, len(keys))
	for _, k := range keys {
		out = append(out, keyResp{
			ID:         k.ID,
			Name:       k.Name,
			Prefix:     k.Prefix,
			Scopes:     k.Scopes,
			LastUsedAt: k.LastUsedAt,
			ExpiresAt:  k.ExpiresAt,
			CreatedAt:  k.CreatedAt,
		})
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"api_keys": out})
}

// Delete handles DELETE /api-keys/{id}.
func (h *Handlers) Delete(w http.ResponseWriter, r *http.Request) {
	u := httputil.UserFromContext(r.Context())
	idStr := chi.URLParam(r, "id")
	keyID, err := uuid.Parse(idStr)
	if err != nil {
		httputil.WriteError(w, r, http.StatusBadRequest, "invalid key id", nil)
		return
	}

	if err := h.svc.Revoke(r.Context(), keyID, u.ID); err != nil {
		if err == ErrNotFound {
			httputil.WriteError(w, r, http.StatusNotFound, "api key not found", nil)
			return
		}
		httputil.WriteError(w, r, http.StatusInternalServerError, "failed to revoke api key", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
