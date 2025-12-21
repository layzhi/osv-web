package scanner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// GitHubService provides GitHub repository operations.
type GitHubService interface {
	// ValidateAndParse validates a GitHub URL and parses it into components.
	ValidateAndParse(url string) (*GitHubRepo, error)
	// Clone clones a repository to a temporary directory.
	Clone(ctx context.Context, repo *GitHubRepo) (string, error)
	// Cleanup removes a cloned repository directory.
	Cleanup(path string) error
}

// gitHubService implements GitHubService.
type gitHubService struct {
	validator   *Validator
	tempBaseDir string
	timeout     time.Duration
}

// GitHubServiceConfig contains configuration for the GitHub service.
type GitHubServiceConfig struct {
	// TempBaseDir is the base directory for temporary clones.
	TempBaseDir string
	// CloneTimeout is the maximum time allowed for cloning.
	CloneTimeout time.Duration
}

// DefaultGitHubServiceConfig returns the default configuration.
func DefaultGitHubServiceConfig() GitHubServiceConfig {
	return GitHubServiceConfig{
		TempBaseDir:  os.TempDir(),
		CloneTimeout: 5 * time.Minute,
	}
}

// NewGitHubService creates a new GitHubService.
func NewGitHubService(cfg GitHubServiceConfig) GitHubService {
	if cfg.TempBaseDir == "" {
		cfg.TempBaseDir = os.TempDir()
	}
	if cfg.CloneTimeout == 0 {
		cfg.CloneTimeout = 5 * time.Minute
	}

	return &gitHubService{
		validator:   NewValidator(),
		tempBaseDir: cfg.TempBaseDir,
		timeout:     cfg.CloneTimeout,
	}
}

// ValidateAndParse validates and parses a GitHub URL.
func (s *gitHubService) ValidateAndParse(url string) (*GitHubRepo, error) {
	return s.validator.ParseGitHubURL(url)
}

// Clone clones a repository to a temporary directory.
func (s *gitHubService) Clone(ctx context.Context, repo *GitHubRepo) (string, error) {
	// Create a unique temporary directory
	dirName := fmt.Sprintf("osv-scan-%s-%s-%d", repo.Owner, repo.Name, time.Now().UnixNano())
	destDir := filepath.Join(s.tempBaseDir, dirName)

	// Create the directory
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create temp directory: %w", err)
	}

	// Build git clone command
	args := []string{"clone", "--depth", "1"}
	
	// Add branch or tag if specified
	if repo.Tag != "" {
		args = append(args, "--branch", repo.Tag)
	} else if repo.Branch != "" {
		args = append(args, "--branch", repo.Branch)
	}

	args = append(args, repo.CloneURL, destDir)

	// Create command with timeout context
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0", // Disable interactive prompts
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		// Clean up on failure
		os.RemoveAll(destDir)
		
		if ctx.Err() == context.DeadlineExceeded {
			return "", fmt.Errorf("clone timed out after %v", s.timeout)
		}

		// Check for authentication errors
		outputStr := string(output)
		if strings.Contains(outputStr, "could not read Username") || 
		   strings.Contains(outputStr, "Authentication failed") ||
		   strings.Contains(outputStr, "fatal: could not read Password") {
			return "", ErrAuthRequired("Authentication required for private repository (or invalid credentials)")
		}

		return "", fmt.Errorf("git clone failed: %w\nOutput: %s", err, outputStr)
	}

	return destDir, nil
}

// Cleanup removes a cloned repository directory.
func (s *gitHubService) Cleanup(path string) error {
	// Validate the path is within our temp directory to prevent accidents
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("failed to get absolute path: %w", err)
	}

	absTempDir, err := filepath.Abs(s.tempBaseDir)
	if err != nil {
		return fmt.Errorf("failed to get absolute temp dir: %w", err)
	}

	if !strings.HasPrefix(absPath, absTempDir) {
		return fmt.Errorf("refusing to delete path outside temp directory: %s", path)
	}

	return os.RemoveAll(path)
}

// GetCommitSHA gets the current HEAD commit SHA for a cloned repository.
func GetCommitSHA(repoPath string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = repoPath

	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get commit SHA: %w", err)
	}

	return strings.TrimSpace(string(output)), nil
}

// GetDefaultBranch gets the default branch name for a cloned repository.
func GetDefaultBranch(repoPath string) (string, error) {
	cmd := exec.Command("git", "symbolic-ref", "--short", "HEAD")
	cmd.Dir = repoPath

	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get default branch: %w", err)
	}

	return strings.TrimSpace(string(output)), nil
}
