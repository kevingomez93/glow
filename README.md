# Glow Auth API

A production-quality MVP authentication service written in Go.

## Features

- Email/password registration and login with Argon2id password hashing
- JWT access tokens (HS256, 15-minute TTL)
- Refresh token rotation with reuse detection
- HTTP-only session cookies
- API keys (one-time display, SHA-256 stored, prefix-based lookup)
- OAuth2/OIDC login with Google (OIDC) and GitHub (OAuth2)
- Basic RBAC with roles and scopes
- Audit logging for all security events
- Redis-backed rate limiting
- PostgreSQL persistence (pgx v5)
- Structured JSON logging (log/slog)
- CSRF protection for cookie-based flows
- OpenAPI 3.1 spec + Swagger UI at `/docs`

## Architecture

```
Client → chi Router → Middleware (auth, rate-limit, CSRF, logging)
       → Handlers (auth / sessions / api-keys / oauth)
       → Services (business logic)
       → Repos (PostgreSQL via pgx, Redis)
```

## Prerequisites

| Tool | Install |
|------|---------|
| Go 1.25+ | `brew install go` |
| Docker + Compose | [Docker Desktop](https://www.docker.com/products/docker-desktop/) or `brew install colima docker docker-compose && colima start` |
| golang-migrate CLI | `brew install golang-migrate` |

## Quick Start (macOS)

```bash
# 1. Clone / enter the project
cd /path/to/glow

# 2. Copy environment config
cp .env.example .env
# Edit .env — at minimum set JWT_SECRET and CSRF_SECRET:
#   JWT_SECRET=$(openssl rand -hex 32)
#   CSRF_SECRET=$(openssl rand -hex 32)

# 3. Start Postgres + Redis
make up

# 4. Wait ~5s then run migrations
make migrate-up

# 5. Start the API server
make run
# → Server listening on :8080

# 6. Open Swagger UI
make swagger
# → http://localhost:8080/docs
```

Or use the one-shot bootstrap:

```bash
make setup   # copies .env, starts infra, runs migrations
make run
```

## Environment Variables

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `HTTP_ADDR` | `:8080` | | Server listen address |
| `ENVIRONMENT` | `development` | | `development` or `production` |
| `BASE_URL` | `http://localhost:8080` | | Public base URL |
| `DATABASE_URL` | | YES | Full PostgreSQL DSN |
| `REDIS_ADDR` | `localhost:6379` | | Redis host:port |
| `REDIS_PASSWORD` | | | Redis password |
| `REDIS_DB` | `0` | | Redis database index |
| `JWT_SECRET` | | YES | HMAC-SHA256 signing key (≥32 bytes) |
| `JWT_ACCESS_TOKEN_TTL` | `15m` | | Access token TTL |
| `JWT_REFRESH_TOKEN_TTL` | `168h` | | Refresh token TTL (7 days) |
| `CSRF_SECRET` | | YES | 32-byte CSRF key |
| `COOKIE_SECURE` | `false` | | Set `true` in production (requires HTTPS) |
| `COOKIE_DOMAIN` | | | Cookie domain (leave empty for localhost) |
| `GOOGLE_CLIENT_ID` | | | Google OAuth2 client ID |
| `GOOGLE_CLIENT_SECRET` | | | Google OAuth2 client secret |
| `GOOGLE_REDIRECT_URL` | | | `http://localhost:8080/oauth/google/callback` |
| `GITHUB_CLIENT_ID` | | | GitHub OAuth App client ID |
| `GITHUB_CLIENT_SECRET` | | | GitHub OAuth App client secret |
| `GITHUB_REDIRECT_URL` | | | `http://localhost:8080/oauth/github/callback` |
| `RATE_LIMIT_LOGIN` | `5` | | Max login requests per window |
| `RATE_LIMIT_REGISTER` | `3` | | Max register requests per window |
| `RATE_LIMIT_REFRESH` | `10` | | Max refresh requests per window |
| `RATE_LIMIT_WINDOW` | `60s` | | Rate limit window duration |

Generate secrets:
```bash
openssl rand -hex 32   # for JWT_SECRET and CSRF_SECRET
```

## OAuth Setup

### Google

1. Go to [Google Cloud Console → Credentials](https://console.cloud.google.com/apis/credentials)
2. Create an OAuth 2.0 Client ID (Web application)
3. Add `http://localhost:8080/oauth/google/callback` as an authorised redirect URI
4. Copy Client ID and Secret into `.env`

### GitHub

1. Go to [GitHub → Settings → Developer settings → OAuth Apps](https://github.com/settings/developers)
2. Create a new OAuth App
3. Set Authorization callback URL to `http://localhost:8080/oauth/github/callback`
4. Copy Client ID and Secret into `.env`

## Makefile Targets

```
make up              Start Postgres + Redis
make down            Stop containers
make logs            Tail container logs
make migrate-up      Apply all migrations
make migrate-down    Roll back last migration
make migrate-reset   Roll back ALL migrations (destructive)
make migrate-create name=add_foo  Create new migration files
make run             Run the API server
make build           Build binary to bin/glow-api
make test            Run unit tests
make test-cover      Run tests + HTML coverage report
make lint            Run golangci-lint
make vet             Run go vet
make tidy            go mod tidy + verify
make swagger         Open Swagger UI in browser
make setup           Full bootstrap (env + infra + migrations)
```

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | — | Service health (DB + Redis) |
| POST | `/auth/register` | — | Register new user |
| POST | `/auth/login` | — | Login with email + password |
| POST | `/auth/refresh` | — | Rotate refresh token |
| POST | `/auth/logout` | Required | Logout current session |
| GET | `/auth/me` | Required | Get current user info |
| GET | `/sessions` | Required | List active sessions |
| DELETE | `/sessions/{id}` | Required | Revoke a session |
| POST | `/api-keys` | Required | Create API key |
| GET | `/api-keys` | Required | List API keys |
| DELETE | `/api-keys/{id}` | Required | Revoke API key |
| GET | `/oauth/{provider}/login` | — | Initiate OAuth login |
| GET | `/oauth/{provider}/callback` | — | OAuth callback |
| GET | `/docs` | — | Swagger UI |
| GET | `/openapi.yaml` | — | OpenAPI spec |

## curl Examples

### Health

```bash
curl http://localhost:8080/health
```

### Register

```bash
curl -s -X POST http://localhost:8080/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com","password":"hunter2hunter2"}' | jq .
```

### Login

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com","password":"hunter2hunter2"}' | jq -r .access_token)

REFRESH=$(curl -s -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com","password":"hunter2hunter2"}' | jq -r .refresh_token)

echo "Access token: $TOKEN"
```

### Get Current User

```bash
curl -s http://localhost:8080/auth/me \
  -H "Authorization: Bearer $TOKEN" | jq .
```

### Refresh Token

```bash
curl -s -X POST http://localhost:8080/auth/refresh \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}" | jq .
```

### Logout

```bash
curl -s -X POST http://localhost:8080/auth/logout \
  -H "Authorization: Bearer $TOKEN"
# → 204 No Content
```

### List Sessions

```bash
curl -s http://localhost:8080/sessions \
  -H "Authorization: Bearer $TOKEN" | jq .
```

### Delete a Session

```bash
SESSION_ID="<uuid from list sessions>"
curl -s -X DELETE "http://localhost:8080/sessions/$SESSION_ID" \
  -H "Authorization: Bearer $TOKEN"
```

### Create an API Key

```bash
API_KEY_RESPONSE=$(curl -s -X POST http://localhost:8080/api-keys \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"my-script","scopes":["read:profile"]}')
echo $API_KEY_RESPONSE | jq .

# Save the key (shown only once!)
MY_API_KEY=$(echo $API_KEY_RESPONSE | jq -r .key)
```

### Use an API Key

```bash
curl -s http://localhost:8080/auth/me \
  -H "X-API-Key: $MY_API_KEY" | jq .
```

### List API Keys

```bash
curl -s http://localhost:8080/api-keys \
  -H "Authorization: Bearer $TOKEN" | jq .
```

### Revoke an API Key

```bash
KEY_ID="<uuid from list>"
curl -s -X DELETE "http://localhost:8080/api-keys/$KEY_ID" \
  -H "Authorization: Bearer $TOKEN"
```

### OAuth Login (browser flow)

```bash
# Open in browser — redirects to Google:
open http://localhost:8080/oauth/google/login

# Or GitHub:
open http://localhost:8080/oauth/github/login
```

## Database Schema

```
users            — id, email (citext), password_hash, email_verified
roles            — id, name, scopes[]
user_roles       — user_id, role_id
sessions         — id, user_id, user_agent, ip, last_seen_at, revoked_at
refresh_tokens   — id, user_id, session_id, family_id, token_hash, expires_at, used_at
api_keys         — id, user_id, name, prefix, key_hash, scopes[], expires_at
oauth_accounts   — id, user_id, provider, provider_user_id, email
audit_logs       — id, user_id, action, ip, user_agent, metadata (jsonb)
```

## Security Details

| Concern | Implementation |
|---------|---------------|
| Password hashing | Argon2id (`time=3, memory=64MiB, threads=4`) |
| Access tokens | JWT HS256, 15-minute TTL |
| Refresh tokens | 32-byte random, SHA-256 stored, rotation + reuse detection |
| Session cookies | `HttpOnly; SameSite=Lax` (add `Secure` + `__Host-` prefix in production) |
| API keys | `ak_<base64>` format, SHA-256 stored, prefix for lookup |
| CSRF | gorilla/csrf; bypassed for Bearer/API-key requests |
| Rate limiting | Redis fixed-window; 5/min login, 3/min register |
| Audit log | Postgres table; all security events recorded |

## Running Tests

```bash
make test
# Tests in: internal/auth/ (argon2, jwt, tokens) and internal/apikeys/
# No database or Redis required — all repos are mocked with in-memory implementations.
```

## Production Checklist

- [ ] Set `COOKIE_SECURE=true` and deploy behind HTTPS (TLS termination at load balancer or Caddy/Nginx)
- [ ] Change session cookie name to `__Host-session` (automatic when `COOKIE_SECURE=true`)
- [ ] Use `ENVIRONMENT=production` for JSON-only logging
- [ ] Set strong random values for `JWT_SECRET` and `CSRF_SECRET`
- [ ] Restrict `AllowedOrigins` in CORS configuration
- [ ] Set up `expires_at` on API keys
- [ ] Configure a log aggregator for `audit_logs`
- [ ] Add database indexes for high-traffic queries
- [ ] Enable Postgres connection pooling (pgBouncer or built-in pooler)
