package middleware

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/glow/api/internal/httputil"
)

// RateLimiter holds Redis client and default window settings.
type RateLimiter struct {
	rdb    *redis.Client
	window time.Duration
}

// NewRateLimiter creates a RateLimiter with the given window.
func NewRateLimiter(rdb *redis.Client, window time.Duration) *RateLimiter {
	return &RateLimiter{rdb: rdb, window: window}
}

// Limit returns a middleware that allows at most max requests per window, keyed by prefix+IP.
func (rl *RateLimiter) Limit(prefix string, max int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := httputil.RealIP(r)
			key := fmt.Sprintf("rl:%s:%s", prefix, ip)

			count, err := rl.increment(r.Context(), key, rl.window)
			if err != nil {
				// On Redis failure, allow the request through (fail open).
				next.ServeHTTP(w, r)
				return
			}

			w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", max))
			remaining := max - count
			if remaining < 0 {
				remaining = 0
			}
			w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))

			if count > max {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", int(rl.window.Seconds())))
				httputil.WriteError(w, r, http.StatusTooManyRequests, "rate limit exceeded", nil)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (rl *RateLimiter) increment(ctx context.Context, key string, window time.Duration) (int, error) {
	pipe := rl.rdb.Pipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	return int(incr.Val()), nil
}
