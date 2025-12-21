package scanner

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

// ScannerService is the main interface for vulnerability scanning operations.
type ScannerService interface {
	// ScanSource scans a GitHub repository for vulnerabilities.
	ScanSource(ctx context.Context, req *ScanRequest) (*ScanResult, error)
	// ScanContainer scans a container image for vulnerabilities.
	ScanContainer(ctx context.Context, image string) (*ContainerScanResult, error)
	// ScanLicense scans a GitHub repository for license compliance.
	ScanLicense(ctx context.Context, req *ScanRequest) (*LicenseResult, error)
	// GetVulnerability retrieves a vulnerability by ID from the OSV API.
	GetVulnerability(ctx context.Context, id string) (*Vulnerability, error)
}

// scannerService implements ScannerService.
type scannerService struct {
	validator     *Validator
	githubService GitHubService
	osvClient     OSVClient
	cliScanner    CLIScanner
	sbomGenerator SBOMGenerator
}

// ScannerConfig contains configuration for the scanner service.
type ScannerConfig struct {
	GitHub         GitHubServiceConfig
	OSVClient      OSVClientConfig
	CLI            CLIScannerConfig
	SyftBinaryPath string
}

// DefaultScannerConfig returns the default scanner configuration.
func DefaultScannerConfig() ScannerConfig {
	return ScannerConfig{
		GitHub:         DefaultGitHubServiceConfig(),
		OSVClient:      DefaultOSVClientConfig(),
		CLI:            DefaultCLIScannerConfig(),
		SyftBinaryPath: os.Getenv("SYFT_BINARY_PATH"),
	}
}

// NewScannerService creates a new scanner service.
func NewScannerService(cfg ScannerConfig) ScannerService {
	return &scannerService{
		validator:     NewValidator(),
		githubService: NewGitHubService(cfg.GitHub),
		osvClient:     NewOSVClient(cfg.OSVClient),
		cliScanner:    NewCLIScanner(cfg.CLI),
		sbomGenerator: NewSyftGenerator(cfg.SyftBinaryPath),
	}
}

// NewScanner creates a new scanner service with default configuration.
func NewScanner() ScannerService {
	return NewScannerService(DefaultScannerConfig())
}

// ScanSource scans a GitHub repository for vulnerabilities.
func (s *scannerService) ScanSource(ctx context.Context, req *ScanRequest) (*ScanResult, error) {
	startTime := time.Now()

	// Validate request
	if errors := s.validator.ValidateScanRequest(req); len(errors) > 0 {
		return nil, errors
	}

	// Parse GitHub URL
	repo, err := s.githubService.ValidateAndParse(req.GitHubURL)
	if err != nil {
		return nil, fmt.Errorf("invalid GitHub URL: %w", err)
	}

	// Apply options
	if req.Options != nil {
		if req.Options.Branch != "" {
			repo.Branch = req.Options.Branch
		}
		if req.Options.Tag != "" {
			repo.Tag = req.Options.Tag
		}
	}

	// Clone repository
	clonePath, err := s.githubService.Clone(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("failed to clone repository: %w", err)
	}
	defer s.githubService.Cleanup(clonePath)

	// Get commit SHA
	commitSHA, _ := GetCommitSHA(clonePath)
	repo.Branch, _ = GetDefaultBranch(clonePath)

	// Check if CLI scanner is available
	if !s.cliScanner.IsAvailable() {
		return nil, fmt.Errorf("osv-scanner is not available on this system")
	}

	// Build CLI options
	cliOpts := &CLIScanOptions{
		Recursive: true, // Default to recursive
	}
	if req.Options != nil {
		if req.Options.Recursive {
			cliOpts.Recursive = true
		}
		cliOpts.SkipDirectories = req.Options.SkipDirectories
	}

	// Run scan
	var cliOutput *CLIScanOutput
	var sbomContent []byte

	if req.Options != nil && req.Options.IncludeSBOM {
		// Generate SBOM
		sbomContent, err = s.sbomGenerator.Generate(ctx, clonePath)
		if err != nil {
			return nil, fmt.Errorf("failed to generate SBOM: %w", err)
		}

		// Write SBOM to temp file for scanning
		sbomFile, err := os.CreateTemp(s.githubService.(*gitHubService).tempBaseDir, "sbom-*.json")
		if err != nil {
			return nil, fmt.Errorf("failed to create temp sbom file: %w", err)
		}
		defer func() {
			sbomFile.Close()
			os.Remove(sbomFile.Name())
		}()

		if _, err := sbomFile.Write(sbomContent); err != nil {
			return nil, fmt.Errorf("failed to write sbom file: %w", err)
		}
		
		// Ensure it's written to disk before scanning
		if err := sbomFile.Close(); err != nil {
			return nil, err
		}

		// Scan the SBOM
		cliOutput, err = s.cliScanner.ScanSBOM(ctx, sbomFile.Name())
	} else {
		cliOutput, err = s.cliScanner.ScanDirectory(ctx, clonePath, cliOpts)
	}

	if err != nil {
		return nil, fmt.Errorf("scan failed: %w", err)
	}

	// Convert to scan result
	result := ConvertCLIOutputToScanResult(cliOutput, repo, startTime)
	result.Repository.CommitSHA = commitSHA
	if len(sbomContent) > 0 {
		result.SBOM = string(sbomContent)
	}

	return result, nil
}

// ScanContainer scans a container image for vulnerabilities.
func (s *scannerService) ScanContainer(ctx context.Context, image string) (*ContainerScanResult, error) {
	startTime := time.Now()

	// Validate image reference
	if errors := s.validator.ValidateContainerImage(image); len(errors) > 0 {
		return nil, errors
	}

	// Check if CLI scanner is available
	if !s.cliScanner.IsAvailable() {
		return nil, fmt.Errorf("osv-scanner is not available on this system")
	}

	// Run container scan
	cliOutput, err := s.cliScanner.ScanImage(ctx, image, nil)
	if err != nil {
		return nil, fmt.Errorf("container scan failed: %w", err)
	}

	// Convert output
	var vulns []Vulnerability
	var packagesScanned int

	for _, result := range cliOutput.Results {
		for _, pkg := range result.Packages {
			packagesScanned++
			vulns = append(vulns, pkg.Vulnerabilities...)
		}
	}

	// Parse image name and tag
	imageName, imageTag := parseImageReference(image)

	return &ContainerScanResult{
		ScanResult: ScanResult{
			Vulnerabilities: vulns,
			ScannedAt:       startTime,
			ScanDurationMs:  time.Since(startTime).Milliseconds(),
			Summary:         calculateSummary(vulns),
			PackagesScanned: packagesScanned,
		},
		ImageInfo: ContainerImageInfo{
			Name: imageName,
			Tag:  imageTag,
		},
	}, nil
}

// ScanLicense scans a GitHub repository for license compliance.
func (s *scannerService) ScanLicense(ctx context.Context, req *ScanRequest) (*LicenseResult, error) {
	startTime := time.Now()

	// Validate request
	if errors := s.validator.ValidateScanRequest(req); len(errors) > 0 {
		return nil, errors
	}

	// Parse GitHub URL
	repo, err := s.githubService.ValidateAndParse(req.GitHubURL)
	if err != nil {
		return nil, fmt.Errorf("invalid GitHub URL: %w", err)
	}

	// Apply options
	if req.Options != nil {
		if req.Options.Branch != "" {
			repo.Branch = req.Options.Branch
		}
		if req.Options.Tag != "" {
			repo.Tag = req.Options.Tag
		}
	}

	// Clone repository
	clonePath, err := s.githubService.Clone(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("failed to clone repository: %w", err)
	}
	defer s.githubService.Cleanup(clonePath)

	// Check if CLI scanner is available
	if !s.cliScanner.IsAvailable() {
		return nil, fmt.Errorf("osv-scanner is not available on this system")
	}

	// Get allowed licenses from options
	var allowedLicenses []string
	if req.Options != nil {
		allowedLicenses = req.Options.AllowedLicenses
	}

	// Run license scan
	cliOutput, err := s.cliScanner.ScanLicenses(ctx, clonePath, allowedLicenses)
	if err != nil {
		return nil, fmt.Errorf("license scan failed: %w", err)
	}

	// Convert output
	var licenses []LicenseInfo
	uniqueLicenses := make(map[string]struct{})
	unknownCount := 0

	for _, pkg := range cliOutput.Packages {
		licenses = append(licenses, LicenseInfo{
			Package:   pkg.Name,
			Ecosystem: pkg.Ecosystem,
			Licenses:  pkg.Licenses,
			FilePath:  pkg.FilePath,
		})

		for _, lic := range pkg.Licenses {
			uniqueLicenses[lic] = struct{}{}
			if lic == "UNKNOWN" || lic == "" {
				unknownCount++
			}
		}
	}

	// Build unique license list
	var uniqueList []string
	for lic := range uniqueLicenses {
		uniqueList = append(uniqueList, lic)
	}

	// Check for violations if allowed licenses specified
	var violations []LicenseViolation
	if len(allowedLicenses) > 0 {
		allowedSet := make(map[string]struct{})
		for _, lic := range allowedLicenses {
			allowedSet[lic] = struct{}{}
		}

		for _, pkg := range cliOutput.Packages {
			for _, lic := range pkg.Licenses {
				if _, ok := allowedSet[lic]; !ok && lic != "" && lic != "UNKNOWN" {
					violations = append(violations, LicenseViolation{
						Package:         pkg.Name,
						DetectedLicense: lic,
						AllowedLicenses: allowedLicenses,
						Reason:          fmt.Sprintf("License %s is not in the allowed list", lic),
					})
				}
			}
		}
	}

	return &LicenseResult{
		Licenses:       licenses,
		ScannedAt:      startTime,
		ScanDurationMs: time.Since(startTime).Milliseconds(),
		Repository: RepositoryInfo{
			Owner:    repo.Owner,
			Name:     repo.Name,
			URL:      repo.HTMLURL,
			Branch:   repo.Branch,
			Tag:      repo.Tag,
			ClonedAt: startTime,
		},
		Summary: LicenseSummary{
			TotalPackages:   len(licenses),
			UniqueLicenses:  uniqueList,
			UnknownLicenses: unknownCount,
			ViolationCount:  len(violations),
		},
		Violations: violations,
	}, nil
}

// GetVulnerability retrieves a vulnerability by ID from the OSV API.
func (s *scannerService) GetVulnerability(ctx context.Context, id string) (*Vulnerability, error) {
	if id == "" {
		return nil, fmt.Errorf("vulnerability ID is required")
	}
	return s.osvClient.GetVulnByID(ctx, id)
}

// parseImageReference parses a container image reference into name and tag.
func parseImageReference(image string) (string, string) {
	// Basic parsing - in production use a proper parser
	name := image
	tag := "latest"

	// Check for digest
	if idx := strings.Index(image, "@"); idx != -1 {
		name = image[:idx]
		tag = image[idx+1:]
		return name, tag
	}

	// Check for tag
	if idx := strings.LastIndex(image, ":"); idx != -1 {
		// Make sure it's not a port number (check for /)
		afterColon := image[idx+1:]
		if !strings.Contains(afterColon, "/") {
			name = image[:idx]
			tag = afterColon
		}
	}

	return name, tag
}

