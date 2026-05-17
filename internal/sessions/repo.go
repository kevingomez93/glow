package sessions

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Session represents an active login session.
type Session struct {
	ID          uuid.UUID
	UserID      uuid.UUID
	UserAgent   string
	IP          string
	CreatedAt   time.Time
	LastSeenAt  time.Time
	RevokedAt   *time.Time
}

// ErrNotFound is returned when a session cannot be located.
var ErrNotFound = errors.New("session not found")

// Repo provides session persistence operations.
type Repo interface {
	Create(ctx context.Context, userID uuid.UUID, ua, ip string) (*Session, error)
	GetByID(ctx context.Context, id uuid.UUID) (*Session, error)
	ListByUser(ctx context.Context, userID uuid.UUID) ([]*Session, error)
	Revoke(ctx context.Context, id uuid.UUID) error
	RevokeAll(ctx context.Context, userID uuid.UUID) error
	TouchLastSeen(ctx context.Context, id uuid.UUID) error
}

type postgresRepo struct {
	db *pgxpool.Pool
}

// NewRepo returns a Postgres-backed Repo.
func NewRepo(db *pgxpool.Pool) Repo {
	return &postgresRepo{db: db}
}

const sessionColumns = `id, user_id, user_agent, ip, created_at, last_seen_at, revoked_at`

func scanSession(row pgx.Row) (*Session, error) {
	s := &Session{}
	err := row.Scan(&s.ID, &s.UserID, &s.UserAgent, &s.IP, &s.CreatedAt, &s.LastSeenAt, &s.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (r *postgresRepo) Create(ctx context.Context, userID uuid.UUID, ua, ip string) (*Session, error) {
	row := r.db.QueryRow(ctx,
		`INSERT INTO sessions (user_id, user_agent, ip)
		 VALUES ($1, $2, $3)
		 RETURNING `+sessionColumns,
		userID, ua, ip,
	)
	s, err := scanSession(row)
	if err != nil {
		return nil, fmt.Errorf("sessions: create: %w", err)
	}
	return s, nil
}

func (r *postgresRepo) GetByID(ctx context.Context, id uuid.UUID) (*Session, error) {
	row := r.db.QueryRow(ctx,
		`SELECT `+sessionColumns+` FROM sessions WHERE id = $1`, id,
	)
	s, err := scanSession(row)
	if err != nil {
		return nil, fmt.Errorf("sessions: get by id: %w", err)
	}
	return s, nil
}

func (r *postgresRepo) ListByUser(ctx context.Context, userID uuid.UUID) ([]*Session, error) {
	rows, err := r.db.Query(ctx,
		`SELECT `+sessionColumns+`
		 FROM sessions
		 WHERE user_id = $1 AND revoked_at IS NULL
		 ORDER BY last_seen_at DESC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("sessions: list by user: %w", err)
	}
	defer rows.Close()

	var sessions []*Session
	for rows.Next() {
		s := &Session{}
		if err := rows.Scan(&s.ID, &s.UserID, &s.UserAgent, &s.IP, &s.CreatedAt, &s.LastSeenAt, &s.RevokedAt); err != nil {
			return nil, fmt.Errorf("sessions: scan: %w", err)
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func (r *postgresRepo) Revoke(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`UPDATE sessions SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL`,
		time.Now(), id,
	)
	if err != nil {
		return fmt.Errorf("sessions: revoke: %w", err)
	}
	return nil
}

func (r *postgresRepo) RevokeAll(ctx context.Context, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
		userID,
	)
	if err != nil {
		return fmt.Errorf("sessions: revoke all: %w", err)
	}
	return nil
}

func (r *postgresRepo) TouchLastSeen(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`UPDATE sessions SET last_seen_at = NOW() WHERE id = $1`,
		id,
	)
	return err
}
