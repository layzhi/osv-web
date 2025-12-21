package scanner

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ValidationError represents a validation error with details.
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
	Code    string `json:"code"`
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// ValidationErrors is a collection of validation errors.
type ValidationErrors []ValidationError

func (ve ValidationErrors) Error() string {
	if len(ve) == 0 {
		return ""
	}
	var msgs []string
	for _, e := range ve {
		msgs = append(msgs, e.Error())
	}
	return strings.Join(msgs, "; ")
}

// Validator provides input validation for scan requests.
type Validator struct {
	// MaxURLLength is the maximum allowed GitHub URL length.
	MaxURLLength int
	// AllowedHosts are the allowed GitHub hosts.
	AllowedHosts []string
}

// NewValidator creates a new Validator with default settings.
func NewValidator() *Validator {
	return &Validator{
		MaxURLLength: 2048,
		AllowedHosts: []string{"github.com", "www.github.com"},
	}
}

// GitHubRepo represents a parsed GitHub repository URL.
type GitHubRepo struct {
	Owner    string
	Name     string
	Branch   string
	Tag      string
	Path     string
	CloneURL string
	HTMLURL  string
}

// Regular expressions for validation
var (
	// GitHub owner/repo name pattern: alphanumeric, hyphens, underscores
	// Owner cannot start with hyphen, repo can contain dots
	ownerPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	repoPattern  = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	
	// Branch/tag name pattern: no path traversal, no special chars
	refPattern = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)
	
	// Path traversal detection
	pathTraversalPattern = regexp.MustCompile(`\.\.`)
)

// ValidateScanRequest validates a scan request.
func (v *Validator) ValidateScanRequest(req *ScanRequest) ValidationErrors {
	var errors ValidationErrors

	// Validate GitHub URL
	if req.GitHubURL == "" {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: "GitHub URL is required",
			Code:    "REQUIRED",
		})
	} else {
		if urlErrors := v.ValidateGitHubURL(req.GitHubURL); len(urlErrors) > 0 {
			errors = append(errors, urlErrors...)
		}
	}

	// Validate scan type
	if !isValidScanType(req.ScanType) {
		errors = append(errors, ValidationError{
			Field:   "scan_type",
			Message: fmt.Sprintf("invalid scan type: %s (must be one of: source, container, license)", req.ScanType),
			Code:    "INVALID_ENUM",
		})
	}

	// Validate options if provided
	if req.Options != nil {
		if optErrors := v.ValidateScanOptions(req.Options); len(optErrors) > 0 {
			errors = append(errors, optErrors...)
		}
	}

	return errors
}

// ValidateGitHubURL validates a GitHub URL and returns any errors.
func (v *Validator) ValidateGitHubURL(rawURL string) ValidationErrors {
	var errors ValidationErrors

	// Check length
	if len(rawURL) > v.MaxURLLength {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: fmt.Sprintf("URL exceeds maximum length of %d characters", v.MaxURLLength),
			Code:    "MAX_LENGTH",
		})
		return errors
	}

	// Parse URL
	parsed, err := url.Parse(rawURL)
	if err != nil {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: "invalid URL format",
			Code:    "INVALID_FORMAT",
		})
		return errors
	}

	// Check scheme
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: "URL must use http or https scheme",
			Code:    "INVALID_SCHEME",
		})
	}

	// Check host
	if !v.isAllowedHost(parsed.Host) {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: fmt.Sprintf("URL must be from github.com, got: %s", parsed.Host),
			Code:    "INVALID_HOST",
		})
	}

	// Parse and validate path
	pathParts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(pathParts) < 2 {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: "URL must include owner and repository (e.g., github.com/owner/repo)",
			Code:    "MISSING_PATH",
		})
		return errors
	}

	owner := pathParts[0]
	repo := pathParts[1]

	// Remove .git suffix if present
	repo = strings.TrimSuffix(repo, ".git")

	// Validate owner
	if !ownerPattern.MatchString(owner) {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: fmt.Sprintf("invalid repository owner: %s", owner),
			Code:    "INVALID_OWNER",
		})
	}

	// Validate repo name
	if !repoPattern.MatchString(repo) {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: fmt.Sprintf("invalid repository name: %s", repo),
			Code:    "INVALID_REPO_NAME",
		})
	}

	// Check for path traversal
	if pathTraversalPattern.MatchString(parsed.Path) {
		errors = append(errors, ValidationError{
			Field:   "github_url",
			Message: "URL contains path traversal sequences",
			Code:    "PATH_TRAVERSAL",
		})
	}

	return errors
}

// ParseGitHubURL parses a GitHub URL into its components.
func (v *Validator) ParseGitHubURL(rawURL string) (*GitHubRepo, error) {
	// Validate first
	if errors := v.ValidateGitHubURL(rawURL); len(errors) > 0 {
		return nil, errors
	}

	parsed, _ := url.Parse(rawURL)
	pathParts := strings.Split(strings.Trim(parsed.Path, "/"), "/")

	owner := pathParts[0]
	repo := strings.TrimSuffix(pathParts[1], ".git")

	result := &GitHubRepo{
		Owner:    owner,
		Name:     repo,
		CloneURL: fmt.Sprintf("https://github.com/%s/%s.git", owner, repo),
		HTMLURL:  fmt.Sprintf("https://github.com/%s/%s", owner, repo),
	}

	// Parse additional path components (tree/blob/branch/tag)
	if len(pathParts) >= 4 {
		pathType := pathParts[2] // "tree", "blob", "releases", etc.

		switch pathType {
		case "tree", "blob":
			// Branch/tag could contain slashes (e.g., feature/new-feature)
			// Everything after "tree/" or "blob/" up to a file path is the ref
			result.Branch = strings.Join(pathParts[3:], "/")
		case "releases":
			if pathParts[3] == "tag" && len(pathParts) >= 5 {
				result.Tag = strings.Join(pathParts[4:], "/")
			}
		}
	}

	return result, nil
}

// ValidateScanOptions validates scan options.
func (v *Validator) ValidateScanOptions(opts *ScanOptions) ValidationErrors {
	var errors ValidationErrors

	// Validate branch name if provided
	if opts.Branch != "" {
		if !refPattern.MatchString(opts.Branch) {
			errors = append(errors, ValidationError{
				Field:   "options.branch",
				Message: "invalid branch name",
				Code:    "INVALID_BRANCH",
			})
		}
		if pathTraversalPattern.MatchString(opts.Branch) {
			errors = append(errors, ValidationError{
				Field:   "options.branch",
				Message: "branch name contains path traversal",
				Code:    "PATH_TRAVERSAL",
			})
		}
	}

	// Validate tag name if provided
	if opts.Tag != "" {
		if !refPattern.MatchString(opts.Tag) {
			errors = append(errors, ValidationError{
				Field:   "options.tag",
				Message: "invalid tag name",
				Code:    "INVALID_TAG",
			})
		}
		if pathTraversalPattern.MatchString(opts.Tag) {
			errors = append(errors, ValidationError{
				Field:   "options.tag",
				Message: "tag name contains path traversal",
				Code:    "PATH_TRAVERSAL",
			})
		}
	}

	// Validate skip directories
	for i, dir := range opts.SkipDirectories {
		if pathTraversalPattern.MatchString(dir) {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("options.skip_directories[%d]", i),
				Message: "directory path contains path traversal",
				Code:    "PATH_TRAVERSAL",
			})
		}
	}

	// Validate license format (SPDX)
	for i, license := range opts.AllowedLicenses {
		if license == "" {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("options.allowed_licenses[%d]", i),
				Message: "license identifier cannot be empty",
				Code:    "EMPTY_VALUE",
			})
		}
	}

	return errors
}

// ValidateContainerImage validates a container image reference.
func (v *Validator) ValidateContainerImage(image string) ValidationErrors {
	var errors ValidationErrors

	if image == "" {
		errors = append(errors, ValidationError{
			Field:   "image",
			Message: "container image reference is required",
			Code:    "REQUIRED",
		})
		return errors
	}

	// Basic container image validation
	// Format: [registry/][namespace/]name[:tag][@digest]
	if len(image) > 512 {
		errors = append(errors, ValidationError{
			Field:   "image",
			Message: "image reference exceeds maximum length",
			Code:    "MAX_LENGTH",
		})
	}

	// Check for path traversal
	if pathTraversalPattern.MatchString(image) {
		errors = append(errors, ValidationError{
			Field:   "image",
			Message: "image reference contains path traversal",
			Code:    "PATH_TRAVERSAL",
		})
	}

	return errors
}

// isAllowedHost checks if a host is in the allowed list.
func (v *Validator) isAllowedHost(host string) bool {
	host = strings.ToLower(host)
	for _, allowed := range v.AllowedHosts {
		if host == allowed {
			return true
		}
	}
	return false
}

// isValidScanType checks if a scan type is valid.
func isValidScanType(st ScanType) bool {
	switch st {
	case ScanTypeSource, ScanTypeContainer, ScanTypeLicense:
		return true
	default:
		return false
	}
}
