package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// BootstrapConfig contains configuration for the scanner bootstrap.
type BootstrapConfig struct {
	// InstallDir is where osv-scanner will be installed.
	// Defaults to ~/.osv-scanner/bin
	InstallDir string

	// ForceDownload forces a fresh download even if binary exists.
	ForceDownload bool

	// CheckForUpdates checks GitHub for newer versions.
	CheckForUpdates bool

	// Timeout for download operations.
	Timeout time.Duration

	// SkipVerification skips checksum verification (not recommended).
	SkipVerification bool
}

// DefaultBootstrapConfig returns the default bootstrap configuration.
func DefaultBootstrapConfig() BootstrapConfig {
	homeDir, _ := os.UserHomeDir()
	return BootstrapConfig{
		InstallDir:       filepath.Join(homeDir, ".osv-scanner", "bin"),
		ForceDownload:    false,
		CheckForUpdates:  true,
		Timeout:          5 * time.Minute,
		SkipVerification: false,
	}
}

// BootstrapResult contains the result of the bootstrap operation.
type BootstrapResult struct {
	BinaryPath      string
	Version         string
	WasDownloaded   bool
	WasUpdated      bool
	PreviousVersion string
}

// GitHubRelease represents a GitHub release API response.
type GitHubRelease struct {
	TagName string        `json:"tag_name"`
	Name    string        `json:"name"`
	Assets  []GitHubAsset `json:"assets"`
}

// GitHubAsset represents a release asset.
type GitHubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

const (
	githubReleasesAPI = "https://api.github.com/repos/google/osv-scanner/releases/latest"
	binaryName        = "osv-scanner"
)

// normalizeVersion strips the "v" prefix and whitespace from a version string
// to ensure consistent comparison between different version formats.
func normalizeVersion(version string) string {
	v := strings.TrimSpace(version)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

// Bootstrap ensures osv-scanner is available on the system.
// It will download and install if missing, and optionally check for updates.
func Bootstrap(ctx context.Context, cfg BootstrapConfig) (*BootstrapResult, error) {
	result := &BootstrapResult{}

	// Ensure install directory exists
	if err := os.MkdirAll(cfg.InstallDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create install directory: %w", err)
	}

	binaryPath := getBinaryPath(cfg.InstallDir)
	result.BinaryPath = binaryPath

	// Check if binary already exists
	existingVersion := ""
	if !cfg.ForceDownload {
		if version, err := getInstalledVersion(binaryPath); err == nil {
			existingVersion = version
			result.Version = version
			result.PreviousVersion = version

			// If not checking for updates, we're done
			if !cfg.CheckForUpdates {
				return result, nil
			}
		}
	}

	// Fetch latest release info from GitHub
	release, err := fetchLatestRelease(ctx, cfg.Timeout)
	if err != nil {
		// If we have an existing binary and just can't check for updates, that's OK
		if existingVersion != "" {
			return result, nil
		}
		return nil, fmt.Errorf("failed to fetch latest release: %w", err)
	}

	latestVersion := release.TagName

	// Check if update is needed using normalized versions for comparison
	normalizedExisting := normalizeVersion(existingVersion)
	normalizedLatest := normalizeVersion(latestVersion)

	if existingVersion != "" && normalizedExisting == normalizedLatest && !cfg.ForceDownload {
		// Already up to date
		return result, nil
	}

	// Find the appropriate asset for this platform
	asset, checksumAsset, err := findPlatformAssets(release)
	if err != nil {
		return nil, err
	}

	// Download the binary
	fmt.Printf("📦 Downloading osv-scanner %s...\n", latestVersion)
	tempPath := binaryPath + ".tmp"
	if err := downloadFile(ctx, asset.BrowserDownloadURL, tempPath, cfg.Timeout); err != nil {
		os.Remove(tempPath)
		return nil, fmt.Errorf("failed to download binary: %w", err)
	}

	// Verify checksum if not skipped
	if !cfg.SkipVerification && checksumAsset != nil {
		fmt.Println("🔐 Verifying checksum...")
		if err := verifyChecksum(ctx, tempPath, asset.Name, checksumAsset.BrowserDownloadURL, cfg.Timeout); err != nil {
			os.Remove(tempPath)
			return nil, fmt.Errorf("checksum verification failed: %w", err)
		}
	}

	// Make executable
	if err := os.Chmod(tempPath, 0755); err != nil {
		os.Remove(tempPath)
		return nil, fmt.Errorf("failed to make binary executable: %w", err)
	}

	// Move to final location (atomic on most systems)
	if err := os.Rename(tempPath, binaryPath); err != nil {
		os.Remove(tempPath)
		return nil, fmt.Errorf("failed to install binary: %w", err)
	}

	// Verify installation
	installedVersion, err := getInstalledVersion(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("failed to verify installation: %w", err)
	}

	result.Version = installedVersion
	result.WasDownloaded = existingVersion == ""
	result.WasUpdated = existingVersion != "" && existingVersion != installedVersion

	if result.WasDownloaded {
		fmt.Printf("✅ osv-scanner %s installed successfully\n", installedVersion)
	} else if result.WasUpdated {
		fmt.Printf("✅ osv-scanner updated from %s to %s\n", existingVersion, installedVersion)
	}

	return result, nil
}

// getBinaryPath returns the full path to the osv-scanner binary.
func getBinaryPath(installDir string) string {
	name := binaryName
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(installDir, name)
}

// getInstalledVersion returns the version of the installed osv-scanner.
func getInstalledVersion(binaryPath string) (string, error) {
	if _, err := os.Stat(binaryPath); os.IsNotExist(err) {
		return "", fmt.Errorf("binary not found")
	}

	cmd := exec.Command(binaryPath, "--version")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get version: %w", err)
	}

	// Parse version from output
	// Output format:
	//   osv-scanner version: 2.3.1
	//   osv-scalibr version: 0.4.0
	//   commit: d03774202cbaf17a260c2f4a073585baee524b45
	//   built at: 2025-12-11T05:34:53Z
	//
	// We need to extract "2.3.1" from the first line and prefix with "v"
	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "osv-scanner version:") {
			parts := strings.Split(line, ":")
			if len(parts) >= 2 {
				version := strings.TrimSpace(parts[1])
				// Add "v" prefix if not present (GitHub tags are v2.3.1)
				if !strings.HasPrefix(version, "v") {
					version = "v" + version
				}
				return version, nil
			}
		}
	}

	return "", fmt.Errorf("could not parse version from output: %s", string(output))
}

// fetchLatestRelease fetches the latest release information from GitHub.
func fetchLatestRelease(ctx context.Context, timeout time.Duration) (*GitHubRelease, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", githubReleasesAPI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "osv-web-bootstrap")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned status %d", resp.StatusCode)
	}

	var release GitHubRelease
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return nil, err
	}

	return &release, nil
}

// findPlatformAssets finds the appropriate binary and checksum assets for the current platform.
func findPlatformAssets(release *GitHubRelease) (*GitHubAsset, *GitHubAsset, error) {
	os := runtime.GOOS
	arch := runtime.GOARCH

	// Map Go arch names to osv-scanner asset names
	assetArch := arch
	if arch == "amd64" {
		assetArch = "amd64"
	} else if arch == "arm64" {
		assetArch = "arm64"
	}

	// Build expected asset name
	var expectedName string
	switch os {
	case "darwin":
		expectedName = fmt.Sprintf("osv-scanner_darwin_%s", assetArch)
	case "linux":
		expectedName = fmt.Sprintf("osv-scanner_linux_%s", assetArch)
	case "windows":
		expectedName = fmt.Sprintf("osv-scanner_windows_%s.exe", assetArch)
	default:
		return nil, nil, fmt.Errorf("unsupported operating system: %s", os)
	}

	var binaryAsset, checksumAsset *GitHubAsset
	for i := range release.Assets {
		asset := &release.Assets[i]
		if asset.Name == expectedName {
			binaryAsset = asset
		} else if asset.Name == "osv-scanner_SHA256SUMS" {
			checksumAsset = asset
		}
	}

	if binaryAsset == nil {
		return nil, nil, fmt.Errorf("no binary found for %s/%s", os, arch)
	}

	return binaryAsset, checksumAsset, nil
}

// downloadFile downloads a file from a URL to a local path.
func downloadFile(ctx context.Context, url, destPath string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "osv-web-bootstrap")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed with status %d", resp.StatusCode)
	}

	out, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, resp.Body)
	return err
}

// verifyChecksum verifies the SHA256 checksum of a downloaded file.
func verifyChecksum(ctx context.Context, filePath, assetName, checksumURL string, timeout time.Duration) error {
	// Download checksum file
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", checksumURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "osv-web-bootstrap")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to download checksum file: status %d", resp.StatusCode)
	}

	checksumData, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Parse checksum file to find our asset's checksum
	expectedChecksum := ""
	for _, line := range strings.Split(string(checksumData), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 2 && parts[1] == assetName {
			expectedChecksum = parts[0]
			break
		}
	}

	if expectedChecksum == "" {
		return fmt.Errorf("checksum not found for %s", assetName)
	}

	// Calculate actual checksum
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return err
	}

	actualChecksum := hex.EncodeToString(hasher.Sum(nil))

	if actualChecksum != expectedChecksum {
		return fmt.Errorf("checksum mismatch: expected %s, got %s", expectedChecksum, actualChecksum)
	}

	return nil
}

// EnsureScanner is a convenience function that bootstraps osv-scanner
// and returns the path to the binary.
func EnsureScanner(ctx context.Context) (string, error) {
	cfg := DefaultBootstrapConfig()
	result, err := Bootstrap(ctx, cfg)
	if err != nil {
		return "", err
	}
	return result.BinaryPath, nil
}

// EnsureSyft ensures syft is available on the system.
// It returns the path to the binary.
func EnsureSyft(ctx context.Context) (string, error) {
	// Use same directory as osv-scanner
	homeDir, _ := os.UserHomeDir()
	installDir := filepath.Join(homeDir, ".osv-scanner", "bin")
	binaryPath := filepath.Join(installDir, "syft")
	
	if runtime.GOOS == "windows" {
		binaryPath += ".exe"
	}

	// Check if already installed
	if _, err := os.Stat(binaryPath); err == nil {
		return binaryPath, nil
	}

	// Create directory if needed
	if err := os.MkdirAll(installDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create install directory: %w", err)
	}

	fmt.Println("📦 Download/Install Syft...")

	// Use the official install script
	// curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b <install_dir>
	
	installCmd := exec.CommandContext(ctx, "sh", "-c", 
		fmt.Sprintf("curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b %s", installDir))
	
	// Stream output to stdout/stderr for visibility
	installCmd.Stdout = os.Stdout
	installCmd.Stderr = os.Stderr
	
	if err := installCmd.Run(); err != nil {
		return "", fmt.Errorf("failed to install syft: %w", err)
	}

	fmt.Printf("✅ Syft installed to %s\n", binaryPath)
	return binaryPath, nil
}
