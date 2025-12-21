package scanner

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
)

// SBOMGenerator generates a Software Bill of Materials (SBOM) for a target.
type SBOMGenerator interface {
	// Generate generates an SBOM for the given target (file path or image reference).
	// Returns the raw SBOM content (JSON) and an error if failed.
	Generate(ctx context.Context, target string) ([]byte, error)
	// IsAvailable checks if the generator tool is available.
	IsAvailable() bool
}

// syftGenerator implements SBOMGenerator using the Syft CLI.
type syftGenerator struct {
	binaryPath string
}

// NewSyftGenerator creates a new SBOMGenerator using Syft.
func NewSyftGenerator(binaryPath string) SBOMGenerator {
	return &syftGenerator{
		binaryPath: binaryPath,
	}
}

// IsAvailable checks if the syft binary exists.
func (s *syftGenerator) IsAvailable() bool {
	if s.binaryPath == "" {
		return false
	}
	_, err := os.Stat(s.binaryPath)
	return err == nil
}

// Generate generates a CycloneDX JSON SBOM for the target.
func (s *syftGenerator) Generate(ctx context.Context, target string) ([]byte, error) {
	if !s.IsAvailable() {
		return nil, fmt.Errorf("syft binary not found at %s", s.binaryPath)
	}

	// syft <target> -o cyclonedx-json
	cmd := exec.CommandContext(ctx, s.binaryPath, target, "-o", "cyclonedx-json")
	
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("syft execution failed: %w, stderr: %s", err, stderr.String())
	}

	return stdout.Bytes(), nil
}
