package rbac

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Role represents a named permission set.
type Role struct {
	ID     uuid.UUID
	Name   string
	Scopes []string
}

// Repo provides RBAC persistence operations.
type Repo interface {
	GetUserRoles(ctx context.Context, userID uuid.UUID) ([]Role, error)
	GetUserScopes(ctx context.Context, userID uuid.UUID) ([]string, error)
	AssignDefaultRole(ctx context.Context, userID uuid.UUID) error
}

type postgresRepo struct {
	db *pgxpool.Pool
}

// NewRepo returns a Postgres-backed Repo.
func NewRepo(db *pgxpool.Pool) Repo {
	return &postgresRepo{db: db}
}

func (r *postgresRepo) GetUserRoles(ctx context.Context, userID uuid.UUID) ([]Role, error) {
	rows, err := r.db.Query(ctx,
		`SELECT r.id, r.name, r.scopes
		 FROM roles r
		 JOIN user_roles ur ON ur.role_id = r.id
		 WHERE ur.user_id = $1`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("rbac: get user roles: %w", err)
	}
	defer rows.Close()

	var roles []Role
	for rows.Next() {
		var ro Role
		if err := rows.Scan(&ro.ID, &ro.Name, &ro.Scopes); err != nil {
			return nil, fmt.Errorf("rbac: scan role: %w", err)
		}
		roles = append(roles, ro)
	}
	return roles, rows.Err()
}

func (r *postgresRepo) GetUserScopes(ctx context.Context, userID uuid.UUID) ([]string, error) {
	roles, err := r.GetUserRoles(ctx, userID)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var scopes []string
	for _, ro := range roles {
		for _, s := range ro.Scopes {
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				scopes = append(scopes, s)
			}
		}
	}
	return scopes, nil
}

func (r *postgresRepo) AssignDefaultRole(ctx context.Context, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`INSERT INTO user_roles (user_id, role_id)
		 SELECT $1, id FROM roles WHERE name = 'user'
		 ON CONFLICT DO NOTHING`,
		userID,
	)
	if err != nil {
		return fmt.Errorf("rbac: assign default role: %w", err)
	}
	return nil
}
