package scanner

import "time"

// ScanType represents the type of scan to perform.
type ScanType string

const (
	ScanTypeSource    ScanType = "source"
	ScanTypeContainer ScanType = "container"
	ScanTypeLicense   ScanType = "license"
)

// ScanRequest represents a request to scan a GitHub repository.
type ScanRequest struct {
	GitHubURL string       `json:"github_url" binding:"required"`
	ScanType  ScanType     `json:"scan_type" binding:"required"`
	Options   *ScanOptions `json:"options,omitempty"`
}

// ScanOptions contains optional configuration for scans.
type ScanOptions struct {
	// Branch to scan (defaults to default branch)
	Branch string `json:"branch,omitempty"`
	// Tag to scan (takes precedence over branch)
	Tag string `json:"tag,omitempty"`
	// Recursive scanning of subdirectories
	Recursive bool `json:"recursive,omitempty"`
	// AllowedLicenses for license scanning (SPDX format)
	AllowedLicenses []string `json:"allowed_licenses,omitempty"`
	// SkipDirectories to exclude from scanning
	SkipDirectories []string `json:"skip_directories,omitempty"`
	// IncludeSBOM generates and includes an SBOM in the results
	IncludeSBOM bool `json:"include_sbom,omitempty"`
}

// ScanResult represents the result of a vulnerability scan.
type ScanResult struct {
	Vulnerabilities  []Vulnerability `json:"vulnerabilities"`
	ScannedAt        time.Time       `json:"scanned_at"`
	ScanDurationMs   int64           `json:"scan_duration_ms"`
	Repository       RepositoryInfo  `json:"repository"`
	Summary          ScanSummary     `json:"summary"`
	PackagesScanned  int             `json:"packages_scanned"`
	FilesScanned     int             `json:"files_scanned"`
	// SBOM contains the generated SBOM in CycloneDX JSON format
	SBOM string `json:"sbom,omitempty"`
}

// RepositoryInfo contains information about the scanned repository.
type RepositoryInfo struct {
	Owner       string `json:"owner"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Branch      string `json:"branch,omitempty"`
	Tag         string `json:"tag,omitempty"`
	CommitSHA   string `json:"commit_sha,omitempty"`
	ClonedAt    time.Time `json:"cloned_at"`
}

// ScanSummary provides aggregate statistics about the scan.
type ScanSummary struct {
	TotalVulnerabilities int `json:"total_vulnerabilities"`
	Critical             int `json:"critical"`
	High                 int `json:"high"`
	Medium               int `json:"medium"`
	Low                  int `json:"low"`
	Unknown              int `json:"unknown"`
}

// LicenseResult represents the result of a license scan.
type LicenseResult struct {
	Licenses        []LicenseInfo  `json:"licenses"`
	ScannedAt       time.Time      `json:"scanned_at"`
	ScanDurationMs  int64          `json:"scan_duration_ms"`
	Repository      RepositoryInfo `json:"repository"`
	Summary         LicenseSummary `json:"summary"`
	Violations      []LicenseViolation `json:"violations,omitempty"`
}

// LicenseInfo represents license information for a package.
type LicenseInfo struct {
	Package    string   `json:"package"`
	Ecosystem  string   `json:"ecosystem"`
	Licenses   []string `json:"licenses"` // SPDX identifiers
	FilePath   string   `json:"file_path,omitempty"`
}

// LicenseSummary provides aggregate statistics about licenses.
type LicenseSummary struct {
	TotalPackages    int      `json:"total_packages"`
	UniqueLicenses   []string `json:"unique_licenses"`
	UnknownLicenses  int      `json:"unknown_licenses"`
	ViolationCount   int      `json:"violation_count"`
}

// LicenseViolation represents a license policy violation.
type LicenseViolation struct {
	Package         string   `json:"package"`
	DetectedLicense string   `json:"detected_license"`
	AllowedLicenses []string `json:"allowed_licenses"`
	Reason          string   `json:"reason"`
}

// ContainerScanResult represents the result of a container image scan.
type ContainerScanResult struct {
	ScanResult
	ImageInfo ContainerImageInfo `json:"image_info"`
	Layers    []LayerInfo        `json:"layers,omitempty"`
}

// ContainerImageInfo contains information about the scanned container image.
type ContainerImageInfo struct {
	Name       string   `json:"name"`
	Tag        string   `json:"tag"`
	Digest     string   `json:"digest,omitempty"`
	OS         string   `json:"os,omitempty"`
	Arch       string   `json:"arch,omitempty"`
	Size       int64    `json:"size,omitempty"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
}

// LayerInfo contains vulnerability information for a container layer.
type LayerInfo struct {
	Digest          string          `json:"digest"`
	Size            int64           `json:"size"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}
