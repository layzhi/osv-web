package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"osv-web/internal/scanner"
	"osv-web/internal/server"
)

func init() {
	// Initialize structured logging
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
}

func gracefulShutdown(apiServer *http.Server, done chan bool) {
	// Create context that listens for the interrupt signal from the OS.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Listen for the interrupt signal.
	<-ctx.Done()

	slog.Info("shutting down gracefully, press Ctrl+C again to force")
	stop() // Allow Ctrl+C to force shutdown

	// The context is used to inform the server it has 5 seconds to finish
	// the request it is currently handling
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := apiServer.Shutdown(ctx); err != nil {
		slog.Error("Server forced to shutdown", "error", err)
	}

	slog.Info("Server exiting")

	// Notify the main goroutine that the shutdown is complete
	done <- true
}

func bootstrapScanner() error {
	slog.Info("🔍 Checking osv-scanner availability...")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	cfg := scanner.DefaultBootstrapConfig()
	
	// Check for OSV_SCANNER_PATH environment variable
	if envPath := os.Getenv("OSV_SCANNER_PATH"); envPath != "" {
		// If explicitly set, don't auto-download, just verify
		slog.Info("Using osv-scanner from OSV_SCANNER_PATH", "path", envPath)
		cfg.InstallDir = ""
		cfg.ForceDownload = false
		cfg.CheckForUpdates = false
	}

	result, err := scanner.Bootstrap(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed to bootstrap osv-scanner: %w", err)
	}

	if result.WasDownloaded {
		slog.Info("✅ osv-scanner installed", "version", result.Version, "path", result.BinaryPath)
	} else if result.WasUpdated {
		slog.Info("✅ osv-scanner updated", "previous_version", result.PreviousVersion, "version", result.Version)
	} else {
		slog.Info("✅ osv-scanner is ready", "version", result.Version, "path", result.BinaryPath)
	}

	// Set the binary path in environment for the scanner service to use
	if result.BinaryPath != "" {
		os.Setenv("OSV_SCANNER_PATH", result.BinaryPath)
	}

	// Bootstrap Syft
	slog.Info("📦 Checking Syft availability...")
	syftPath, err := scanner.EnsureSyft(ctx)
	if err != nil {
		slog.Warn("⚠️  Warning: Failed to bootstrap Syft. SBOM generation will be unavailable.", "error", err)
	} else {
		// Set the binary path in environment for the scanner service to use
		os.Setenv("SYFT_BINARY_PATH", syftPath)
	}

	return nil
}

func main() {
	// Bootstrap osv-scanner before starting the server
	if err := bootstrapScanner(); err != nil {
		slog.Warn("⚠️  Warning: The scanner service will not be available until osv-scanner is installed.", "error", err)
		slog.Info("⚠️  You can install it manually: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest")
		// Don't exit - allow server to start, but scans will fail
	}

	srv := server.NewServer()

	// Create a done channel to signal when the shutdown is complete
	done := make(chan bool, 1)

	// Run graceful shutdown in a separate goroutine
	go gracefulShutdown(srv, done)

	slog.Info("🚀 Server starting", "addr", srv.Addr)

	err := srv.ListenAndServe()
	if err != nil && err != http.ErrServerClosed {
		panic(fmt.Sprintf("http server error: %s", err))
	}

	// Wait for the graceful shutdown to complete
	<-done
	slog.Info("Graceful shutdown complete.")
}
