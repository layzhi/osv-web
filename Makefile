# Simple Makefile for a Go project

# Build the application
all: build test

build:
	@echo "Building..."
	@go build -o main cmd/api/main.go

# Run the application (backend starts first, then frontend)
run: stop
	@echo "🚀 Starting OSV-Web..."
	@echo ""
	@echo "Starting backend server..."
	@go run cmd/api/main.go &
	@./scripts/wait-for-backend.sh localhost 8080 120
	@echo ""
	@echo "Starting frontend..."
	@npm install --prefer-offline --no-fund --prefix ./frontend
	@npm run dev --prefix ./frontend

# Stop any running instances on port 8080
# Stop any running instances on ports 8080 and 5173 (or VITE_PORT)
stop:
	@echo "Checking for existing processes..."
	@lsof -ti:8080 | xargs kill -9 2>/dev/null || true
	@lsof -ti:$${VITE_PORT:-5173} | xargs kill -9 2>/dev/null || true
	@echo "Stopped."

# Run backend only
run-backend:
	@echo "Starting backend server..."
	@go run cmd/api/main.go

# Run frontend only (assumes backend is running)
run-frontend:
	@npm install --prefer-offline --no-fund --prefix ./frontend
	@npm run dev --prefix ./frontend

# Create DB container
docker-run:
	@if docker compose up --build 2>/dev/null; then \
		: ; \
	else \
		echo "Falling back to Docker Compose V1"; \
		docker-compose up --build; \
	fi

# Shutdown DB container
docker-down:
	@if docker compose down 2>/dev/null; then \
		: ; \
	else \
		echo "Falling back to Docker Compose V1"; \
		docker-compose down; \
	fi

# Test the application
test:
	@echo "Testing..."
	@go test ./... -v

# Integrations Tests for the application
itest:
	@echo "Running integration tests..."
	@go test ./internal/database -v

# Clean the binary
clean:
	@echo "Cleaning..."
	@rm -f main

# Live Reload
watch:
	@if command -v air > /dev/null; then \
            air; \
            echo "Watching...";\
        else \
            read -p "Go's 'air' is not installed on your machine. Do you want to install it? [Y/n] " choice; \
            if [ "$$choice" != "n" ] && [ "$$choice" != "N" ]; then \
                go install github.com/air-verse/air@latest; \
                air; \
                echo "Watching...";\
            else \
                echo "You chose not to install air. Exiting..."; \
                exit 1; \
            fi; \
        fi

.PHONY: all build run run-backend run-frontend test clean watch docker-run docker-down itest
