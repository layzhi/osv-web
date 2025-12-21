FROM golang:1.24.4-alpine AS build

# Install git for cloning repos during scans
RUN apk add --no-cache git

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

# Install osv-scanner
RUN go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest

COPY . .

RUN go build -o main cmd/api/main.go

FROM alpine:3.20.1 AS prod

# Install runtime dependencies
RUN apk add --no-cache git ca-certificates curl

# Copy osv-scanner from build stage
COPY --from=build /go/bin/osv-scanner /usr/local/bin/osv-scanner

# Install Syft
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

WORKDIR /app
COPY --from=build /app/main /app/main

# Create non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

# Create temp directory for repo cloning and set permissions
RUN mkdir -p /tmp/osv-scans && \
    mkdir -p /app && \
    chown -R appuser:appgroup /app /tmp/osv-scans

# Set environment variables for tools to avoid runtime bootstrap
ENV OSV_SCANNER_PATH=/usr/local/bin/osv-scanner
ENV SYFT_BINARY_PATH=/usr/local/bin/syft

# Switch to non-root user
USER appuser

EXPOSE ${PORT}
CMD ["./main"]


FROM node:20 AS frontend_builder
WORKDIR /frontend

COPY frontend/package*.json ./
RUN npm install
COPY frontend/. .
RUN npm run build

FROM node:23-slim AS frontend
RUN npm install -g serve
COPY --from=frontend_builder /frontend/dist /app/dist
EXPOSE 5173
CMD ["serve", "-s", "/app/dist", "-l", "5173"]
