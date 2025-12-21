package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// CLIScanner wraps the osv-scanner CLI for vulnerability scanning.
type CLIScanner interface {
	// ScanDirectory scans a directory for vulnerabilities.
	ScanDirectory(ctx context.Context, path string, opts *CLIScanOptions) (*CLIScanOutput, error)
	// ScanImage scans a container image for vulnerabilities.
	ScanImage(ctx context.Context, image string, opts *CLIScanOptions) (*CLIScanOutput, error)
	// ScanLicenses scans a directory for license information.
	ScanLicenses(ctx context.Context, path string, allowedLicenses []string) (*CLILicenseOutput, error)
	// ScanSBOM scans a standalone SBOM file.
	ScanSBOM(ctx context.Context, path string) (*CLIScanOutput, error)
	// IsAvailable checks if the osv-scanner binary is available.
	IsAvailable() bool
	// Version returns the osv-scanner version.
	Version() (string, error)
}

// CLIScanOptions contains options for CLI scans.
type CLIScanOptions struct {
	Recursive       bool
	SkipDirectories []string
	ExperimentalCallAnalysis bool
}

// CLIScanOutput represents the JSON output from osv-scanner.
type CLIScanOutput struct {
	Results []CLIScanResult `json:"results"`
}

// CLIScanResult represents a single scan result from osv-scanner.
type CLIScanResult struct {
	Source   CLISource        `json:"source"`
	Packages []CLIPackageInfo `json:"packages"`
}

// CLISource represents the source of the scan.
type CLISource struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

// CLIPackageInfo represents package vulnerability information.
type CLIPackageInfo struct {
	Package         CLIPackage        `json:"package"`
	Vulnerabilities []Vulnerability   `json:"vulnerabilities"`
	Groups          []CLIVulnGroup    `json:"groups,omitempty"`
}

// CLIPackage represents a scanned package.
type CLIPackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
}

// CLIVulnGroup represents a group of related vulnerabilities.
type CLIVulnGroup struct {
	IDs         []string `json:"ids"`
	Aliases     []string `json:"aliases,omitempty"`
	MaxSeverity string   `json:"max_severity,omitempty"`
}

// CLILicenseOutput represents the output from license scanning.
type CLILicenseOutput struct {
	Packages []CLILicensePackage `json:"packages"`
}

// CLILicensePackage represents a package with license information.
type CLILicensePackage struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem"`
	Licenses  []string `json:"licenses"`
	FilePath  string   `json:"file_path,omitempty"`
}

// cliScanner implements CLIScanner.
type cliScanner struct {
	binaryPath string
	timeout    time.Duration
}

// CLIScannerConfig contains configuration for the CLI scanner.
type CLIScannerConfig struct {
	// BinaryPath is the path to the osv-scanner binary.
	// If empty, it will be looked up in PATH.
	BinaryPath string
	// Timeout is the maximum time for a scan operation.
	Timeout time.Duration
}

// DefaultCLIScannerConfig returns the default configuration.
func DefaultCLIScannerConfig() CLIScannerConfig {
	binaryPath := os.Getenv("OSV_SCANNER_PATH")
	if binaryPath == "" {
		binaryPath = "osv-scanner"
	}
	return CLIScannerConfig{
		BinaryPath: binaryPath,
		Timeout:    10 * time.Minute,
	}
}

// NewCLIScanner creates a new CLI scanner.
func NewCLIScanner(cfg CLIScannerConfig) CLIScanner {
	if cfg.BinaryPath == "" {
		// Check environment variable first
		cfg.BinaryPath = os.Getenv("OSV_SCANNER_PATH")
		if cfg.BinaryPath == "" {
			cfg.BinaryPath = "osv-scanner"
		}
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Minute
	}

	return &cliScanner{
		binaryPath: cfg.BinaryPath,
		timeout:    cfg.Timeout,
	}
}

// IsAvailable checks if the osv-scanner binary is available.
func (s *cliScanner) IsAvailable() bool {
	_, err := exec.LookPath(s.binaryPath)
	return err == nil
}

// Version returns the osv-scanner version.
func (s *cliScanner) Version() (string, error) {
	cmd := exec.Command(s.binaryPath, "--version")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get version: %w", err)
	}
	return strings.TrimSpace(string(output)), nil
}

// ScanDirectory scans a directory for vulnerabilities.
func (s *cliScanner) ScanDirectory(ctx context.Context, path string, opts *CLIScanOptions) (*CLIScanOutput, error) {
	args := []string{"scan", "source", "--format", "json"}
	
	if opts != nil {
		if opts.Recursive {
			args = append(args, "-r")
		}
		for _, skip := range opts.SkipDirectories {
			args = append(args, "--skip-git", skip)
		}
		if opts.ExperimentalCallAnalysis {
			args = append(args, "--experimental-call-analysis")
		}
	}
	
	args = append(args, path)

	return s.runScan(ctx, args)
}

// ScanImage scans a container image for vulnerabilities.
func (s *cliScanner) ScanImage(ctx context.Context, image string, opts *CLIScanOptions) (*CLIScanOutput, error) {
	args := []string{"scan", "image", "--format", "json", image}
	return s.runScan(ctx, args)
}

// ScanSBOM scans a standalone SBOM file.
func (s *cliScanner) ScanSBOM(ctx context.Context, path string) (*CLIScanOutput, error) {
	// Treat SBOM as a source for scanning
	args := []string{"scan", "source", "--format", "json", "--sbom", path}
	return s.runScan(ctx, args)
}

// ScanLicenses scans a directory for license information.
func (s *cliScanner) ScanLicenses(ctx context.Context, path string, allowedLicenses []string) (*CLILicenseOutput, error) {
	args := []string{"--format", "json", "--licenses"}
	
	if len(allowedLicenses) > 0 {
		args = append(args, "--licenses="+strings.Join(allowedLicenses, ","))
	}
	
	args = append(args, path)

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.binaryPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Run the command - note that osv-scanner returns non-zero on findings
	err := cmd.Run()
	
	// Check for timeout
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("scan timed out after %v", s.timeout)
	}

	// Try to parse output even on exit code != 0 (findings cause non-zero exit)
	output := stdout.Bytes()
	if len(output) == 0 {
		if err != nil {
			return nil, fmt.Errorf("osv-scanner failed: %w\nStderr: %s", err, stderr.String())
		}
		return &CLILicenseOutput{}, nil
	}

	var result CLILicenseOutput
	if err := json.Unmarshal(output, &result); err != nil {
		return nil, fmt.Errorf("failed to parse output: %w\nOutput: %s", err, string(output))
	}

	return &result, nil
}

// runScan executes the osv-scanner command and parses the output.
func (s *cliScanner) runScan(ctx context.Context, args []string) (*CLIScanOutput, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.binaryPath, args...)
	
	// Capture stdout and stderr
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Set environment
	cmd.Env = append(os.Environ(),
		"OSV_SCANNER_ADDITIONAL_METADATA=true",
	)

	// Run the command
	err := cmd.Run()
	
	// Check for timeout
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("scan timed out after %v", s.timeout)
	}

	// osv-scanner returns exit code 1 when vulnerabilities are found
	// This is not an error for us
	output := stdout.Bytes()
	if len(output) == 0 {
		// No output - check if there was an actual error
		if err != nil && stderr.Len() > 0 {
			return nil, fmt.Errorf("osv-scanner failed: %w\nStderr: %s", err, stderr.String())
		}
		// No vulnerabilities found
		return &CLIScanOutput{}, nil
	}

	var result CLIScanOutput
	if err := json.Unmarshal(output, &result); err != nil {
		return nil, fmt.Errorf("failed to parse output: %w\nOutput: %s", err, string(output))
	}

	return &result, nil
}

// ConvertCLIOutputToScanResult converts CLI output to ScanResult format.
func ConvertCLIOutputToScanResult(output *CLIScanOutput, repo *GitHubRepo, startTime time.Time) *ScanResult {
	var vulns []Vulnerability
	var packagesScanned int
	filesScanned := 0

	if output == nil {
		fmt.Println("Warning: ConvertCLIOutputToScanResult received nil output")
		return &ScanResult{
			Vulnerabilities: []Vulnerability{},
			ScannedAt:       startTime,
			ScanDurationMs:  time.Since(startTime).Milliseconds(),
			Repository: RepositoryInfo{
				Owner:    repo.Owner,
				Name:     repo.Name,
				URL:      repo.HTMLURL,
				Branch:   repo.Branch,
				Tag:      repo.Tag,
				ClonedAt: startTime,
			},
			Summary: ScanSummary{
				TotalVulnerabilities: 0,
			},
		}
	}

	for _, result := range output.Results {
		filesScanned++
		for _, pkg := range result.Packages {
			packagesScanned++
			vulns = append(vulns, pkg.Vulnerabilities...)
		}
	}

	// Calculate summary
	summary := calculateSummary(vulns)

	return &ScanResult{
		Vulnerabilities: vulns,
		ScannedAt:       startTime,
		ScanDurationMs:  time.Since(startTime).Milliseconds(),
		Repository: RepositoryInfo{
			Owner:    repo.Owner,
			Name:     repo.Name,
			URL:      repo.HTMLURL,
			Branch:   repo.Branch,
			Tag:      repo.Tag,
			ClonedAt: startTime,
		},
		Summary:         summary,
		PackagesScanned: packagesScanned,
		FilesScanned:    filesScanned,
	}
}

// calculateSummary calculates severity summary from vulnerabilities.
func calculateSummary(vulns []Vulnerability) ScanSummary {
	summary := ScanSummary{
		TotalVulnerabilities: len(vulns),
	}

	for _, v := range vulns {
		level := v.GetSeverityLevel()
		switch level {
		case SeverityLevelCritical:
			summary.Critical++
		case SeverityLevelHigh:
			summary.High++
		case SeverityLevelMedium:
			summary.Medium++
		case SeverityLevelLow:
			summary.Low++
		default:
			summary.Unknown++
		}
	}

	return summary
}
