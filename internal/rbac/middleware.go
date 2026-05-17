package rbac

// This file is intentionally minimal — RBAC middleware lives in the middleware package
// to avoid import cycles (middleware imports auth, not rbac directly).
// This package exposes the Repo and Role types; route-level role/scope enforcement
// is done via middleware.RequireRole and middleware.RequireScope.
