# OSV-Web - Vulnerability Scanner

A full-stack web application for scanning GitHub repositories for security vulnerabilities using [OSV-Scanner](https://github.com/google/osv-scanner) and the [OSV Database](https://osv.dev).

## Features

- **Source Scanning**: Scan GitHub repositories for known vulnerabilities in dependencies
- **License Scanning**: Check license compliance across your project dependencies
- **Beautiful UI**: Modern, responsive interface with dark mode support
- **Real-time Results**: View vulnerabilities organized by severity with filtering and sorting
- **OSV Schema Compliant**: All vulnerability data follows the [OSV schema standard](https://ossf.github.io/osv-schema/)

## Architecture

### Backend (Go + Gin)

- **Scanner Service**: Orchestrates GitHub cloning, OSV-Scanner CLI integration, and result processing
- **OSV API Client**: HTTP client for the OSV REST API for vulnerability lookups
- **Validation**: Comprehensive input validation for GitHub URLs and scan requests
- **RESTful API**: Clean API endpoints for frontend communication

### Frontend (React + TypeScript + Vite)

- **Modern Stack**: React 19, TypeScript, Vite for fast development
- **Component Library**: Reusable components for vulnerability display
- **Type-Safe API Client**: Full TypeScript types matching the OSV schema
- **Responsive Design**: Works on desktop and mobile devices

## Prerequisites

- Go 1.21+
- Node.js 18+
- [OSV-Scanner](https://github.com/google/osv-scanner) installed and available in PATH
- Docker (for database)
- Git

### Installing OSV-Scanner

```bash
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
```

Or download from [releases](https://github.com/google/osv-scanner/releases).

## Getting Started

### 1. Clone the repository

```bash
git clone <repository-url>
cd osv-web
```

### 2. Set up environment variables

Copy the example environment file and configure:

```bash
cp .env.example .env
```

Required variables:
- `PORT`: Backend server port (default: 8080)
- `BLUEPRINT_DB_*`: MySQL database connection settings

### 3. Start the database

```bash
make docker-run
```

### 4. Run the application

```bash
make run
```

This starts:
- Backend server on `http://localhost:8080`
- Frontend dev server on `http://localhost:5173`

## API Endpoints

### Scan Source Repository
```http
POST /api/v1/scan/source
Content-Type: application/json

{
  "github_url": "https://github.com/owner/repo",
  "scan_type": "source",
  "options": {
    "branch": "main",
    "recursive": true
  }
}
```

### Scan Container Image
```http
POST /api/v1/scan/container
Content-Type: application/json

{
  "image": "nginx:latest"
}
```

### Scan Licenses
```http
POST /api/v1/scan/license
Content-Type: application/json

{
  "github_url": "https://github.com/owner/repo",
  "scan_type": "license",
  "options": {
    "allowed_licenses": ["MIT", "Apache-2.0"]
  }
}
```

### Get Vulnerability by ID
```http
GET /api/v1/vulnerability/{id}
```

## MakeFile Commands

| Command | Description |
|---------|-------------|
| `make all` | Build and run tests |
| `make build` | Build the application |
| `make run` | Run both backend and frontend |
| `make docker-run` | Start database container |
| `make docker-down` | Stop database container |
| `make test` | Run unit tests |
| `make itest` | Run integration tests |
| `make watch` | Live reload with Air |
| `make clean` | Clean build artifacts |

## Project Structure

```
osv-web/
├── cmd/api/
│   └── main.go              # Application entry point
├── internal/
│   ├── database/            # Database service
│   ├── scanner/             # OSV-Scanner integration
│   │   ├── osv_models.go    # OSV schema types
│   │   ├── scan_types.go    # Request/response types
│   │   ├── validation.go    # Input validation
│   │   ├── github.go        # GitHub operations
│   │   ├── osv_client.go    # OSV API client
│   │   ├── cli.go           # CLI wrapper
│   │   └── scanner.go       # Main scanner service
│   └── server/              # HTTP server
│       ├── server.go
│       ├── routes.go
│       └── handlers.go
├── frontend/src/
│   ├── api/                 # API client
│   ├── components/          # React components
│   ├── hooks/               # Custom React hooks
│   ├── types/               # TypeScript types
│   └── App.tsx
├── docker-compose.yml
├── Dockerfile
└── Makefile
```

## Supported Ecosystems

The scanner supports vulnerabilities from:
- **npm** (Node.js)
- **PyPI** (Python)
- **Go** (Go modules)
- **Maven** (Java)
- **Cargo** (Rust)
- **RubyGems** (Ruby)
- **NuGet** (.NET)
- **Packagist** (PHP)
- And more...

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests: `make test`
5. Submit a pull request

## License

[Add your license here]

## Links

- [OSV-Scanner](https://github.com/google/osv-scanner)
- [OSV Database](https://osv.dev)
- [OSV Schema](https://ossf.github.io/osv-schema/)
