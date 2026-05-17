package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	authpkg "github.com/glow/api/internal/auth"
	"github.com/glow/api/internal/apikeys"
	"github.com/glow/api/internal/audit"
	"github.com/glow/api/internal/config"
	"github.com/glow/api/internal/db"
	handler "github.com/glow/api/internal/http"
	oauthpkg "github.com/glow/api/internal/oauth"
	"github.com/glow/api/internal/rbac"
	"github.com/glow/api/internal/sessions"
	"github.com/glow/api/internal/users"
)

func main() {
	// Structured JSON logging.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	// Load .env for local development; ignore error in production containers.
	if err := godotenv.Load(); err != nil {
		slog.Info("no .env file found, using environment variables")
	}

	cfg, err := config.Load()
	if err != nil {
		slog.Error("config load failed", "error", err)
		os.Exit(1)
	}

	if cfg.IsDevelopment() {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelDebug,
		})))
	}

	ctx := context.Background()

	// ─── Infrastructure ────────────────────────────────────────────────────────
	pgPool, err := db.NewPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		slog.Error("postgres connect failed", "error", err)
		os.Exit(1)
	}
	defer pgPool.Close()
	slog.Info("postgres connected")

	redisClient, err := db.NewRedis(ctx, cfg)
	if err != nil {
		slog.Error("redis connect failed", "error", err)
		os.Exit(1)
	}
	defer redisClient.Close()
	slog.Info("redis connected")

	// ─── Repos ────────────────────────────────────────────────────────────────
	userRepo := users.NewRepo(pgPool)
	sessionRepo := sessions.NewRepo(pgPool)
	refreshTokenRepo := authpkg.NewRefreshTokenRepo(pgPool)
	apiKeyRepo := apikeys.NewRepo(pgPool)
	oauthRepo := oauthpkg.NewRepo(pgPool)
	auditRepo := audit.NewRepo(pgPool)
	rbacRepo := rbac.NewRepo(pgPool)

	// ─── Services ─────────────────────────────────────────────────────────────
	auditSvc := audit.NewService(auditRepo)
	userSvc := users.NewService(userRepo)
	sessionSvc := sessions.NewService(sessionRepo)
	apiKeySvc := apikeys.NewService(apiKeyRepo, auditSvc)

	authSvc := authpkg.NewService(
		cfg.JWTSecret,
		cfg.JWTAccessTokenTTL,
		cfg.JWTRefreshTokenTTL,
		userSvc,
		sessionSvc,
		refreshTokenRepo,
		rbacRepo,
		auditSvc,
	)

	oauthRegistry, err := oauthpkg.BuildRegistry(ctx, cfg)
	if err != nil {
		slog.Error("oauth registry build failed", "error", err)
		os.Exit(1)
	}

	oauthSvc := oauthpkg.NewService(oauthRegistry, oauthRepo, userSvc, sessionSvc, authSvc, auditSvc)

	jwtMgr := authpkg.NewJWTManager(cfg.JWTSecret, cfg.JWTAccessTokenTTL)
	cookieName := cfg.SessionCookieName()

	// ─── Handlers ─────────────────────────────────────────────────────────────
	authHandlers := authpkg.NewHandlers(authSvc, cookieName, cfg.CookieSecure)
	sessionHandlers := sessions.NewHandlers(sessionSvc)
	apiKeyHandlers := apikeys.NewHandlers(apiKeySvc)
	oauthHandlers := oauthpkg.NewHandlers(oauthRegistry, oauthSvc, cfg.CookieSecure)

	// ─── Router ───────────────────────────────────────────────────────────────
	router := handler.NewRouter(&handler.Deps{
		Cfg:             cfg,
		DB:              pgPool,
		Redis:           redisClient,
		AuthHandlers:    authHandlers,
		SessionHandlers: sessionHandlers,
		APIKeyHandlers:  apiKeyHandlers,
		OAuthHandlers:   oauthHandlers,
		JWTManager:      jwtMgr,
		APIKeySvc:       apiKeySvc,
		SessionSvc:      sessionSvc,
	})

	// ─── HTTP server ──────────────────────────────────────────────────────────
	srv := &http.Server{
		Addr:         cfg.HTTPAddr,
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start server in background.
	go func() {
		slog.Info("server starting", "addr", cfg.HTTPAddr, "env", cfg.Environment)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	// ─── Graceful shutdown ────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	slog.Info("shutting down server...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown error", "error", err)
	}
	slog.Info("server stopped")
}
