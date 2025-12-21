package server

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	_ "github.com/joho/godotenv/autoload"

	"osv-web/internal/database"
	"osv-web/internal/scanner"
)

type Server struct {
	port int

	db      database.Service
	scanner scanner.ScannerService
}

func NewServer() *http.Server {
	port, _ := strconv.Atoi(os.Getenv("PORT"))
	NewServer := &Server{
		port: port,

		db:      database.New(),
		scanner: scanner.NewScanner(),
	}

	// Declare Server config
	// Note: WriteTimeout is set to 0 to allow long-running scan operations.
	// Per-endpoint timeouts are managed by the scanner service itself.
	// For production, consider implementing async job processing for scans.
	server := &http.Server{
		Addr:         fmt.Sprintf(":%d", NewServer.port),
		Handler:      NewServer.RegisterRoutes(),
		IdleTimeout:  5 * time.Minute,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 0, // Disabled - scan operations can take several minutes
	}

	return server
}

