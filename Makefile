# OSINT-RCE-Enterprise Development Makefile
# Usage: make <target>

.PHONY: help dev build test lint format clean docker-up docker-down docker-logs docker-build docker-push

# Default target
help:
	@echo "OSINT-RCE-Enterprise Development Commands"
	@echo ""
	@echo "Development:"
	@echo "  make dev           - Start all services in development mode"
	@echo "  make dev-backend   - Start backend only (requires DB/Redis)"
	@echo "  make dev-frontend  - Start frontend only"
	@echo "  make dev-worker    - Start Celery worker only"
	@echo "  make dev-beat      - Start Celery beat only"
	@echo ""
	@echo "Database:"
	@echo "  make db-up         - Start PostgreSQL and Redis"
	@echo "  make db-down       - Stop PostgreSQL and Redis"
	@echo "  make db-migrate    - Run database migrations"
	@echo "  make db-revision   - Create new migration"
	@echo "  make db-reset      - Reset database (WARNING: destroys data)"
	@echo ""
	@echo "Testing:"
	@echo "  make test          - Run all tests"
	@echo "  make test-backend  - Run backend tests"
	@echo "  make test-frontend - Run frontend tests"
	@echo "  make test-coverage - Run tests with coverage"
	@echo ""
	@echo "Code Quality:"
	@echo "  make lint          - Run all linters"
	@echo "  make format        - Format code (black, isort, prettier)"
	@echo "  make typecheck     - Run type checking (mypy, tsc)"
	@echo "  make security      - Run security scans (bandit, trufflehog)"
	@echo ""
	@echo "Docker:"
	@echo "  make docker-up     - Start all services with Docker Compose"
	@echo "  make docker-down   - Stop all services"
	@echo "  make docker-logs   - View logs"
	@echo "  make docker-build  - Build all Docker images"
	@echo "  make docker-build-prod - Build production images"
	@echo "  make docker-push   - Push images to registry"
	@echo ""
	@echo "Utilities:"
	@echo "  make clean         - Clean build artifacts"
	@echo "  make install       - Install all dependencies"
	@echo "  make pre-commit    - Install pre-commit hooks"

# Development
dev: docker-up
	@echo "Starting development environment..."
	@echo "Frontend: http://localhost:3000"
	@echo "Backend API: http://localhost:8000"
	@echo "API Docs: http://localhost:8000/docs"

dev-backend:
	cd backend && source venv/bin/activate && uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

dev-frontend:
	cd frontend && npm run dev

dev-worker:
	cd backend && source venv/bin/activate && celery -A app.core.celery_app worker --loglevel=info

dev-beat:
	cd backend && source venv/bin/activate && celery -A app.core.celery_app beat --loglevel=info

# Database
db-up:
	docker-compose up -d postgres redis

db-down:
	docker-compose down postgres redis

db-migrate:
	cd backend && source venv/bin/activate && alembic upgrade head

db-revision:
	cd backend && source venv/bin/activate && alembic revision --autogenerate -m "$(MSG)"

db-reset:
	docker-compose down -v postgres
	docker-compose up -d postgres
	sleep 5
	make db-migrate

# Testing
test: test-backend test-frontend

test-backend:
	cd backend && source venv/bin/activate && pytest --cov=app --cov-report=term-missing -v

test-frontend:
	cd frontend && npm test -- --coverage --watchAll=false

test-coverage:
	cd backend && source venv/bin/activate && pytest --cov=app --cov-report=html --cov-report=xml
	cd frontend && npm test -- --coverage --watchAll=false

# Code Quality
lint: lint-backend lint-frontend

lint-backend:
	cd backend && source venv/bin/activate && black --check --diff . && isort --check-only --diff . && flake8 . --count --select=E9,F63,F7,F82 --show-source --statistics && flake8 . --count --exit-zero --max-complexity=10 --max-line-length=100 --statistics && mypy . --ignore-missing-imports --no-error-summary

lint-frontend:
	cd frontend && npm run lint && npx prettier --check "src/**/*.{ts,tsx,css,md}" && npx tsc --noEmit

format: format-backend format-frontend

format-backend:
	cd backend && source venv/bin/activate && black . && isort .

format-frontend:
	cd frontend && npm run format

typecheck:
	cd backend && source venv/bin/activate && mypy . --ignore-missing-imports --no-error-summary
	cd frontend && npx tsc --noEmit

security:
	cd backend && source venv/bin/activate && bandit -r app -lll
	trufflehog filesystem . --no-update --fail

# Docker
docker-up:
	docker-compose up -d

docker-down:
	docker-compose down

docker-logs:
	docker-compose logs -f

docker-build:
	docker-compose build

docker-build-prod:
	docker-compose -f docker-compose.yml -f docker-compose.prod.yml build

docker-push:
	docker-compose push

# Utilities
clean:
	rm -rf backend/__pycache__ backend/**/__pycache__ backend/.pytest_cache backend/.coverage backend/htmlcov backend/*.egg-info backend/.mypy_cache backend/.ruff_cache
	rm -rf frontend/node_modules frontend/dist frontend/build frontend/.vite frontend/.eslintcache
	rm -rf .coverage coverage htmlcov
	docker system prune -f

install: install-backend install-frontend

install-backend:
	cd backend && python -m venv venv && source venv/bin/activate && pip install --upgrade pip && pip install -r requirements.txt

install-frontend:
	cd frontend && npm install

pre-commit:
	pip install pre-commit && pre-commit install