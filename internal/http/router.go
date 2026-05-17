package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	authpkg "github.com/glow/api/internal/auth"
	"github.com/glow/api/internal/apikeys"
	"github.com/glow/api/internal/config"
	"github.com/glow/api/internal/httputil"
	"github.com/glow/api/internal/middleware"
	oauthpkg "github.com/glow/api/internal/oauth"
	"github.com/glow/api/internal/sessions"
)

// Deps bundles all handler dependencies for the router.
type Deps struct {
	Cfg             *config.Config
	DB              *pgxpool.Pool
	Redis           *redis.Client
	AuthHandlers    *authpkg.Handlers
	SessionHandlers *sessions.Handlers
	APIKeyHandlers  *apikeys.Handlers
	OAuthHandlers   *oauthpkg.Handlers
	JWTManager      *authpkg.JWTManager
	APIKeySvc       apikeys.Service
	SessionSvc      sessions.Service
}

// NewRouter builds and returns the fully-configured chi router.
func NewRouter(d *Deps) http.Handler {
	r := chi.NewRouter()

	// ─── Global middleware ─────────────────────────────────────────────────────
	r.Use(middleware.RequestID)
	r.Use(middleware.Recover)
	r.Use(middleware.Logger)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token", "X-API-Key", "X-Request-ID"},
		ExposedHeaders:   []string{"X-Request-ID", "X-CSRF-Token", "X-RateLimit-Limit", "X-RateLimit-Remaining"},
		AllowCredentials: true,
		MaxAge:           300,
	}))
	r.Use(chiMiddleware.StripSlashes)

	// CSRF protection (bypassed for Bearer/API-key requests inside the middleware).
	csrfSecret := []byte(d.Cfg.CSRFSecret)
	r.Use(func(next http.Handler) http.Handler {
		return middleware.CSRFProtect(csrfSecret, d.Cfg.CookieSecure, next)
	})
	r.Use(middleware.CSRFTokenHeader)

	rl := middleware.NewRateLimiter(d.Redis, d.Cfg.RateLimitWindow)
	cookieName := d.Cfg.SessionCookieName()

	// ─── Auth middleware ───────────────────────────────────────────────────────
	requireAuth := middleware.RequireAuth(
		d.JWTManager,
		cookieName,
		func(r *http.Request, sessionID uuid.UUID) (*httputil.AuthUser, error) {
			sess, err := d.SessionSvc.Get(r.Context(), sessionID)
			if err != nil || sess.RevokedAt != nil {
				return nil, http.ErrNoCookie
			}
			return &httputil.AuthUser{
				ID:        sess.UserID,
				SessionID: sess.ID,
			}, nil
		},
		func(r *http.Request, rawKey string) (*httputil.AuthUser, error) {
			k, err := d.APIKeySvc.Verify(r.Context(), rawKey)
			if err != nil {
				return nil, err
			}
			return &httputil.AuthUser{
				ID:     k.UserID,
				Scopes: k.Scopes,
			}, nil
		},
	)

	// ─── Public routes ─────────────────────────────────────────────────────────
	r.Get("/health", healthHandler(d.DB, d.Redis))

	// Auth endpoints
	r.Route("/auth", func(r chi.Router) {
		r.With(rl.Limit("register", d.Cfg.RateLimitRegister)).Post("/register", d.AuthHandlers.Register)
		r.With(rl.Limit("login", d.Cfg.RateLimitLogin)).Post("/login", d.AuthHandlers.Login)
		r.With(rl.Limit("refresh", d.Cfg.RateLimitRefresh)).Post("/refresh", d.AuthHandlers.Refresh)

		// Protected
		r.Group(func(r chi.Router) {
			r.Use(requireAuth)
			r.Post("/logout", d.AuthHandlers.Logout)
			r.Get("/me", d.AuthHandlers.Me)
		})
	})

	// Sessions
	r.Route("/sessions", func(r chi.Router) {
		r.Use(requireAuth)
		r.Get("/", d.SessionHandlers.List)
		r.Delete("/{id}", d.SessionHandlers.Delete)
	})

	// API keys
	r.Route("/api-keys", func(r chi.Router) {
		r.Use(requireAuth)
		r.Post("/", d.APIKeyHandlers.Create)
		r.Get("/", d.APIKeyHandlers.List)
		r.Delete("/{id}", d.APIKeyHandlers.Delete)
	})

	// OAuth
	r.Route("/oauth/{provider}", func(r chi.Router) {
		r.Get("/login", d.OAuthHandlers.Login)
		r.Get("/callback", d.OAuthHandlers.Callback)
	})

	// Swagger UI + OpenAPI spec
	r.Mount("/docs", docsHandler())
	r.Get("/openapi.yaml", openapiHandler())

	return r
}

// healthHandler pings the DB and Redis and returns their status.
func healthHandler(db *pgxpool.Pool, rdb *redis.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		dbOK := db.Ping(ctx) == nil
		redisOK := rdb.Ping(ctx).Err() == nil

		status := http.StatusOK
		if !dbOK || !redisOK {
			status = http.StatusServiceUnavailable
		}
		httputil.WriteJSON(w, status, map[string]any{
			"status":    boolStatus(dbOK && redisOK),
			"postgres":  boolStatus(dbOK),
			"redis":     boolStatus(redisOK),
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	}
}

func boolStatus(ok bool) string {
	if ok {
		return "ok"
	}
	return "degraded"
}
