package scanner

import (
	"testing"
)

func TestValidator_ValidateGitHubURL(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name      string
		url       string
		wantError bool
		errorCode string
	}{
		{
			name:      "valid simple URL",
			url:       "https://github.com/google/osv-scanner",
			wantError: false,
		},
		{
			name:      "valid URL with .git suffix",
			url:       "https://github.com/google/osv-scanner.git",
			wantError: false,
		},
		{
			name:      "valid URL with branch",
			url:       "https://github.com/google/osv-scanner/tree/main",
			wantError: false,
		},
		{
			name:      "valid URL with tag",
			url:       "https://github.com/google/osv-scanner/releases/tag/v1.0.0",
			wantError: false,
		},
		{
			name:      "valid URL with http",
			url:       "http://github.com/owner/repo",
			wantError: false,
		},
		{
			name:      "invalid - empty URL",
			url:       "",
			wantError: true,
			// Empty URL triggers multiple validation errors
		},
		{
			name:      "invalid - non-github host",
			url:       "https://gitlab.com/owner/repo",
			wantError: true,
			errorCode: "INVALID_HOST",
		},
		{
			name:      "invalid - missing repo",
			url:       "https://github.com/owner",
			wantError: true,
			errorCode: "MISSING_PATH",
		},
		{
			name:      "invalid - path traversal",
			url:       "https://github.com/owner/../repo",
			wantError: true,
			errorCode: "PATH_TRAVERSAL",
		},
		{
			name:      "invalid - owner starts with hyphen",
			url:       "https://github.com/-owner/repo",
			wantError: true,
			errorCode: "INVALID_OWNER",
		},
		{
			name:      "invalid - ftp scheme",
			url:       "ftp://github.com/owner/repo",
			wantError: true,
			errorCode: "INVALID_SCHEME",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errors := v.ValidateGitHubURL(tt.url)
			
			if tt.wantError {
				if len(errors) == 0 {
					t.Errorf("ValidateGitHubURL(%q) expected error, got none", tt.url)
				} else if tt.errorCode != "" {
					found := false
					for _, e := range errors {
						if e.Code == tt.errorCode {
							found = true
							break
						}
					}
					if !found {
						t.Errorf("ValidateGitHubURL(%q) expected error code %s, got %v", tt.url, tt.errorCode, errors)
					}
				}
			} else {
				if len(errors) > 0 {
					t.Errorf("ValidateGitHubURL(%q) unexpected errors: %v", tt.url, errors)
				}
			}
		})
	}
}

func TestValidator_ParseGitHubURL(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name       string
		url        string
		wantOwner  string
		wantRepo   string
		wantBranch string
		wantError  bool
	}{
		{
			name:      "simple URL",
			url:       "https://github.com/google/osv-scanner",
			wantOwner: "google",
			wantRepo:  "osv-scanner",
		},
		{
			name:      "URL with .git suffix",
			url:       "https://github.com/google/osv-scanner.git",
			wantOwner: "google",
			wantRepo:  "osv-scanner",
		},
		{
			name:       "URL with branch",
			url:        "https://github.com/google/osv-scanner/tree/main",
			wantOwner:  "google",
			wantRepo:   "osv-scanner",
			wantBranch: "main",
		},
		{
			name:       "URL with feature branch",
			url:        "https://github.com/owner/repo/tree/feature/new-feature",
			wantOwner:  "owner",
			wantRepo:   "repo",
			wantBranch: "feature/new-feature",
		},
		{
			name:      "invalid URL",
			url:       "https://gitlab.com/owner/repo",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := v.ParseGitHubURL(tt.url)
			
			if tt.wantError {
				if err == nil {
					t.Errorf("ParseGitHubURL(%q) expected error, got none", tt.url)
				}
				return
			}

			if err != nil {
				t.Errorf("ParseGitHubURL(%q) unexpected error: %v", tt.url, err)
				return
			}

			if result.Owner != tt.wantOwner {
				t.Errorf("ParseGitHubURL(%q) owner = %q, want %q", tt.url, result.Owner, tt.wantOwner)
			}
			if result.Name != tt.wantRepo {
				t.Errorf("ParseGitHubURL(%q) repo = %q, want %q", tt.url, result.Name, tt.wantRepo)
			}
			if tt.wantBranch != "" && result.Branch != tt.wantBranch {
				t.Errorf("ParseGitHubURL(%q) branch = %q, want %q", tt.url, result.Branch, tt.wantBranch)
			}
		})
	}
}

func TestValidator_ValidateScanRequest(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name      string
		req       *ScanRequest
		wantError bool
	}{
		{
			name: "valid source scan request",
			req: &ScanRequest{
				GitHubURL: "https://github.com/google/osv-scanner",
				ScanType:  ScanTypeSource,
			},
			wantError: false,
		},
		{
			name: "valid container scan request",
			req: &ScanRequest{
				GitHubURL: "https://github.com/google/osv-scanner",
				ScanType:  ScanTypeContainer,
			},
			wantError: false,
		},
		{
			name: "valid license scan with options",
			req: &ScanRequest{
				GitHubURL: "https://github.com/google/osv-scanner",
				ScanType:  ScanTypeLicense,
				Options: &ScanOptions{
					Branch:          "main",
					AllowedLicenses: []string{"MIT", "Apache-2.0"},
				},
			},
			wantError: false,
		},
		{
			name: "missing URL",
			req: &ScanRequest{
				ScanType: ScanTypeSource,
			},
			wantError: true,
		},
		{
			name: "invalid scan type",
			req: &ScanRequest{
				GitHubURL: "https://github.com/google/osv-scanner",
				ScanType:  "invalid",
			},
			wantError: true,
		},
		{
			name: "invalid branch with path traversal",
			req: &ScanRequest{
				GitHubURL: "https://github.com/google/osv-scanner",
				ScanType:  ScanTypeSource,
				Options: &ScanOptions{
					Branch: "../etc/passwd",
				},
			},
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errors := v.ValidateScanRequest(tt.req)
			
			if tt.wantError && len(errors) == 0 {
				t.Errorf("ValidateScanRequest() expected error, got none")
			}
			if !tt.wantError && len(errors) > 0 {
				t.Errorf("ValidateScanRequest() unexpected errors: %v", errors)
			}
		})
	}
}

func TestValidator_ValidateContainerImage(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name      string
		image     string
		wantError bool
	}{
		{
			name:      "valid image with tag",
			image:     "nginx:latest",
			wantError: false,
		},
		{
			name:      "valid image with registry",
			image:     "gcr.io/my-project/my-image:v1.0.0",
			wantError: false,
		},
		{
			name:      "valid image with digest",
			image:     "nginx@sha256:abc123",
			wantError: false,
		},
		{
			name:      "empty image",
			image:     "",
			wantError: true,
		},
		{
			name:      "image with path traversal",
			image:     "nginx/../passwd:latest",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errors := v.ValidateContainerImage(tt.image)
			
			if tt.wantError && len(errors) == 0 {
				t.Errorf("ValidateContainerImage(%q) expected error, got none", tt.image)
			}
			if !tt.wantError && len(errors) > 0 {
				t.Errorf("ValidateContainerImage(%q) unexpected errors: %v", tt.image, errors)
			}
		})
	}
}
