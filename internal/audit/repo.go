package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Entry is a single audit log record.
type Entry struct {
	ID        int64
	UserID    *uuid.UUID
	Action    string
	IP        string
	UserAgent string
	Metadata  map[string]any
	CreatedAt time.Time
}

// Repo persists audit entries.
type Repo interface {
	Create(ctx context.Context, e Entry) error
}

type postgresRepo struct {
	db *pgxpool.Pool
}

// NewRepo returns a Postgres-backed Repo.
func NewRepo(db *pgxpool.Pool) Repo {
	return &postgresRepo{db: db}
}

func (r *postgresRepo) Create(ctx context.Context, e Entry) error {
	meta, err := json.Marshal(e.Metadata)
	if err != nil {
		return fmt.Errorf("audit: marshal metadata: %w", err)
	}

	_, err = r.db.Exec(ctx,
		`INSERT INTO audit_logs (user_id, action, ip, user_agent, metadata)
		 VALUES ($1, $2, $3, $4, $5)`,
		e.UserID, e.Action, e.IP, e.UserAgent, meta,
	)
	if err != nil {
		return fmt.Errorf("audit: insert: %w", err)
	}
	return nil
}
