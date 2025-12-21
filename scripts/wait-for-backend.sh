#!/bin/bash
# wait-for-backend.sh
# Waits for the backend server to be ready before proceeding

set -e

HOST="${1:-localhost}"
PORT="${2:-8080}"
MAX_ATTEMPTS="${3:-60}"
SLEEP_INTERVAL=1

echo "⏳ Waiting for backend at http://${HOST}:${PORT}..."

attempt=0
while [ $attempt -lt $MAX_ATTEMPTS ]; do
    if curl -s "http://${HOST}:${PORT}/health" > /dev/null 2>&1; then
        echo "✅ Backend is ready!"
        exit 0
    fi
    
    attempt=$((attempt + 1))
    if [ $((attempt % 10)) -eq 0 ]; then
        echo "   Still waiting... (${attempt}/${MAX_ATTEMPTS})"
    fi
    sleep $SLEEP_INTERVAL
done

echo "❌ Backend did not become ready within ${MAX_ATTEMPTS} seconds"
exit 1
