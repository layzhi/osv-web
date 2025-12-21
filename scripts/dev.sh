#!/bin/bash

# Function to kill all child processes on exit
cleanup() {
    echo ""
    echo "🛑 Shutting down processes..."
    # kill 0 sends the signal to all processes in the current process group
    kill 0
}

# Trap SIGINT (Ctrl+C) and SIGTERM
trap cleanup EXIT

# Start Backend
echo "🚀 Starting Backend (Go)..."
go run cmd/api/main.go &
BACKEND_PID=$!

# Wait for backend to be ready
echo "⏳ Waiting for backend to initialize..."
./scripts/wait-for-backend.sh localhost 8080 120
if [ $? -ne 0 ]; then
    echo "❌ Backend failed to start."
    exit 1
fi

# Start Frontend
echo "🚀 Starting Frontend (Vite)..."
npm install --prefer-offline --no-fund --prefix ./frontend > /dev/null 2>&1
npm run dev --prefix ./frontend &
FRONTEND_PID=$!

# Wait for both processes
wait $BACKEND_PID $FRONTEND_PID
