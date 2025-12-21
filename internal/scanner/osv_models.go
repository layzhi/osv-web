// Package scanner provides OSV vulnerability scanning services.
package scanner

import "time"

// SchemaVersion is the current OSV schema version supported.
const SchemaVersion = "1.7.4"

// Vulnerability represents an OSV-format vulnerability entry.
// See: https://ossf.github.io/osv-schema/
type Vulnerability struct {
	SchemaVersion    string            `json:"schema_version"`
	ID               string            `json:"id"`
	Modified         time.Time         `json:"modified"`
	Published        *time.Time        `json:"published,omitempty"`
	Withdrawn        *time.Time        `json:"withdrawn,omitempty"`
	Aliases          []string          `json:"aliases,omitempty"`
	Related          []string          `json:"related,omitempty"`
	Summary          string            `json:"summary"`
	Details          string            `json:"details"`
	Severity         []Severity        `json:"severity,omitempty"`
	Affected         []Affected        `json:"affected"`
	References       []Reference       `json:"references,omitempty"`
	Credits          []Credit          `json:"credits,omitempty"`
	DatabaseSpecific map[string]any    `json:"database_specific,omitempty"`
}

// SeverityType represents the type of severity scoring system.
type SeverityType string

const (
	SeverityTypeUnspecified SeverityType = "UNSPECIFIED"
	SeverityTypeCVSSV4      SeverityType = "CVSS_V4"
	SeverityTypeCVSSV3      SeverityType = "CVSS_V3"
	SeverityTypeCVSSV2      SeverityType = "CVSS_V2"
)

// Severity represents a vulnerability severity score.
type Severity struct {
	Type  SeverityType `json:"type"`
	Score string       `json:"score"` // CVSS vector string
}

// Affected represents an affected package version range.
type Affected struct {
	Package           Package           `json:"package"`
	Ranges            []Range           `json:"ranges,omitempty"`
	Versions          []string          `json:"versions,omitempty"`
	Severity          []Severity        `json:"severity,omitempty"`
	EcosystemSpecific map[string]any    `json:"ecosystem_specific,omitempty"`
	DatabaseSpecific  map[string]any    `json:"database_specific,omitempty"`
}

// Package represents package identification information.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Purl      string `json:"purl,omitempty"`
}

// RangeType represents the type of version range specification.
type RangeType string

const (
	RangeTypeUnspecified RangeType = "UNSPECIFIED"
	RangeTypeGit         RangeType = "GIT"
	RangeTypeSemver      RangeType = "SEMVER"
	RangeTypeEcosystem   RangeType = "ECOSYSTEM"
)

// Range represents a version range for affected packages.
type Range struct {
	Type             RangeType      `json:"type"`
	Repo             string         `json:"repo,omitempty"` // Required if type is GIT
	Events           []Event        `json:"events"`
	DatabaseSpecific map[string]any `json:"database_specific,omitempty"`
}

// Event represents a version event in a range.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// ReferenceType represents the type of reference URL.
type ReferenceType string

const (
	ReferenceTypeNone     ReferenceType = "NONE"
	ReferenceTypeWeb      ReferenceType = "WEB"
	ReferenceTypeAdvisory ReferenceType = "ADVISORY"
	ReferenceTypeReport   ReferenceType = "REPORT"
	ReferenceTypeFix      ReferenceType = "FIX"
	ReferenceTypePackage  ReferenceType = "PACKAGE"
	ReferenceTypeArticle  ReferenceType = "ARTICLE"
	ReferenceTypeEvidence ReferenceType = "EVIDENCE"
)

// Reference represents a reference URL for a vulnerability.
type Reference struct {
	Type ReferenceType `json:"type"`
	URL  string        `json:"url"`
}

// CreditType represents the type of credit.
type CreditType string

const (
	CreditTypeUnspecified          CreditType = "UNSPECIFIED"
	CreditTypeOther                CreditType = "OTHER"
	CreditTypeFinder               CreditType = "FINDER"
	CreditTypeReporter             CreditType = "REPORTER"
	CreditTypeAnalyst              CreditType = "ANALYST"
	CreditTypeCoordinator          CreditType = "COORDINATOR"
	CreditTypeRemediationDeveloper CreditType = "REMEDIATION_DEVELOPER"
	CreditTypeRemediationReviewer  CreditType = "REMEDIATION_REVIEWER"
	CreditTypeRemediationVerifier  CreditType = "REMEDIATION_VERIFIER"
	CreditTypeTool                 CreditType = "TOOL"
	CreditTypeSponsor              CreditType = "SPONSOR"
)

// Credit represents credit information for vulnerability discovery/fix.
type Credit struct {
	Name    string     `json:"name"`
	Contact []string   `json:"contact,omitempty"`
	Type    CreditType `json:"type,omitempty"`
}

// SeverityLevel represents a human-readable severity level.
type SeverityLevel string

const (
	SeverityLevelCritical SeverityLevel = "CRITICAL"
	SeverityLevelHigh     SeverityLevel = "HIGH"
	SeverityLevelMedium   SeverityLevel = "MEDIUM"
	SeverityLevelLow      SeverityLevel = "LOW"
	SeverityLevelUnknown  SeverityLevel = "UNKNOWN"
)

// GetSeverityLevel extracts a human-readable severity level from CVSS score.
func (v *Vulnerability) GetSeverityLevel() SeverityLevel {
	if len(v.Severity) == 0 {
		return SeverityLevelUnknown
	}

	// Parse CVSS score from the vector string
	score := v.Severity[0].Score
	if score == "" {
		return SeverityLevelUnknown
	}

	// Try to extract numeric score from CVSS vector
	// CVSS v3/v4 vectors contain the base score
	// For simplicity, we look for common patterns
	cvssScore := extractCVSSScore(score)

	switch {
	case cvssScore >= 9.0:
		return SeverityLevelCritical
	case cvssScore >= 7.0:
		return SeverityLevelHigh
	case cvssScore >= 4.0:
		return SeverityLevelMedium
	case cvssScore > 0:
		return SeverityLevelLow
	default:
		return SeverityLevelUnknown
	}
}

// extractCVSSScore attempts to extract a numeric CVSS score from a vector string.
// Returns 0 if unable to parse.
func extractCVSSScore(vector string) float64 {
	// This is a simplified implementation
	// In production, you'd use a proper CVSS parser
	// For now, we return 0 to indicate unknown
	// The actual scoring would require parsing the full CVSS vector
	return 0
}
