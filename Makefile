## ─── Configuration ──────────────────────────────────────────────────────────
BINARY      := glow-api
BUILD_DIR   := bin
CMD_PATH    := ./cmd/server
MIGRATE_DIR := migrations
DB_URL      ?= $(shell grep DATABASE_URL .env 2>/dev/null | cut -d= -f2- | tr -d '"')

## ─── Colours ─────────────────────────────────────────────────────────────────
RESET  := \033[0m
BOLD   := \033[1m
GREEN  := \033[32m
YELLOW := \033[33m
CYAN   := \033[36m

.DEFAULT_GOAL := help

## ─── Help ────────────────────────────────────────────────────────────────────
.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "$(CYAN)%-20s$(RESET) %s\n", $$1, $$2}'

## ─── Docker Compose ──────────────────────────────────────────────────────────
.PHONY: up
up: ## Start Postgres + Redis via Docker Compose
	docker compose up -d
	@echo "$(GREEN)Waiting for services to be healthy...$(RESET)"
	@docker compose ps

.PHONY: down
down: ## Stop and remove containers
	docker compose down

.PHONY: logs
logs: ## Tail Docker Compose logs
	docker compose logs -f

.PHONY: ps
ps: ## Show running containers
	docker compose ps

## ─── Migrations ──────────────────────────────────────────────────────────────
.PHONY: migrate-up
migrate-up: ## Apply all pending migrations
	@echo "$(YELLOW)Running migrations up...$(RESET)"
	migrate -path $(MIGRATE_DIR) -database "$(DB_URL)" up

.PHONY: migrate-down
migrate-down: ## Roll back the last migration
	@echo "$(YELLOW)Rolling back last migration...$(RESET)"
	migrate -path $(MIGRATE_DIR) -database "$(DB_URL)" down 1

.PHONY: migrate-reset
migrate-reset: ## Roll back ALL migrations (destructive!)
	@echo "$(YELLOW)WARNING: dropping all tables...$(RESET)"
	migrate -path $(MIGRATE_DIR) -database "$(DB_URL)" down -all

.PHONY: migrate-create
migrate-create: ## Create a new migration: make migrate-create name=add_something
	@test -n "$(name)" || (echo "Usage: make migrate-create name=<migration_name>" && exit 1)
	migrate create -ext sql -dir $(MIGRATE_DIR) -seq $(name)

.PHONY: migrate-version
migrate-version: ## Print current migration version
	migrate -path $(MIGRATE_DIR) -database "$(DB_URL)" version

## ─── Build & Run ─────────────────────────────────────────────────────────────
.PHONY: build
build: ## Compile the server binary
	@echo "$(GREEN)Building $(BINARY)...$(RESET)"
	go build -o $(BUILD_DIR)/$(BINARY) $(CMD_PATH)

.PHONY: run
run: ## Run the server (loads .env automatically)
	go run $(CMD_PATH)

.PHONY: dev
dev: ## Run with hot-reload via air (install: go install github.com/air-verse/air@latest)
	air

## ─── Testing ─────────────────────────────────────────────────────────────────
.PHONY: test
test: ## Run unit tests (no DB/Redis required)
	go test -v -race -count=1 ./...

.PHONY: test-cover
test-cover: ## Run tests with HTML coverage report
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "$(GREEN)Coverage report: coverage.html$(RESET)"

## ─── Code Quality ────────────────────────────────────────────────────────────
.PHONY: lint
lint: ## Run golangci-lint (install: brew install golangci-lint)
	golangci-lint run ./...

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: tidy
tidy: ## Tidy and verify go modules
	go mod tidy
	go mod verify

.PHONY: fmt
fmt: ## Format all Go source files
	gofmt -s -w .

## ─── Swagger ─────────────────────────────────────────────────────────────────
.PHONY: swagger
swagger: ## Open Swagger UI in the browser
	@echo "$(CYAN)Opening http://localhost:8080/docs$(RESET)"
	open http://localhost:8080/docs

## ─── Cleanup ─────────────────────────────────────────────────────────────────
.PHONY: clean
clean: ## Remove build artifacts
	rm -rf $(BUILD_DIR) coverage.out coverage.html

## ─── Bootstrap ───────────────────────────────────────────────────────────────
.PHONY: setup
setup: ## Full local setup: copy .env, start infra, run migrations
	@test -f .env || cp .env.example .env && echo "$(GREEN)Created .env from .env.example$(RESET)"
	$(MAKE) up
	@echo "$(YELLOW)Waiting 5s for DB to be ready...$(RESET)"
	@sleep 5
	$(MAKE) migrate-up
	@echo "$(GREEN)Setup complete! Run: make run$(RESET)"
