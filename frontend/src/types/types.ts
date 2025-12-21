// OSV Schema Types
// Based on https://ossf.github.io/osv-schema/

export type SeverityType = 'UNSPECIFIED' | 'CVSS_V4' | 'CVSS_V3' | 'CVSS_V2';
export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type ReferenceType = 'NONE' | 'WEB' | 'ADVISORY' | 'REPORT' | 'FIX' | 'PACKAGE' | 'ARTICLE' | 'EVIDENCE';
export type CreditType = 'UNSPECIFIED' | 'OTHER' | 'FINDER' | 'REPORTER' | 'ANALYST' | 'COORDINATOR' | 'REMEDIATION_DEVELOPER' | 'REMEDIATION_REVIEWER' | 'REMEDIATION_VERIFIER' | 'TOOL' | 'SPONSOR';

export interface Severity {
  type: SeverityType;
  score: string;
}

export interface Package {
  ecosystem: string;
  name: string;
  purl?: string;
}

export interface Event {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface Range {
  type: string;
  repo?: string;
  events: Event[];
  database_specific?: Record<string, unknown>;
}

export interface Affected {
  package: Package;
  ranges?: Range[];
  versions?: string[];
  severity?: Severity[];
  ecosystem_specific?: Record<string, unknown>;
  database_specific?: Record<string, unknown>;
}

export interface Reference {
  type: ReferenceType;
  url: string;
}

export interface Credit {
  name: string;
  contact?: string[];
  type?: CreditType;
}

export interface Vulnerability {
  schema_version: string;
  id: string;
  modified: string;
  published?: string;
  withdrawn?: string;
  aliases?: string[];
  related?: string[];
  summary: string;
  details: string;
  severity?: Severity[];
  affected: Affected[];
  references?: Reference[];
  credits?: Credit[];
  database_specific?: Record<string, unknown>;
}

// Scan Types
export type ScanType = 'source' | 'container' | 'license';

export interface ScanOptions {
  branch?: string;
  tag?: string;
  recursive?: boolean;
  allowed_licenses?: string[];
  skip_directories?: string[];
  include_sbom?: boolean;
}

export interface ScanRequest {
  github_url: string;
  scan_type: ScanType;
  options?: ScanOptions;
}

export interface ContainerScanRequest {
  image: string;
}

export interface RepositoryInfo {
  owner: string;
  name: string;
  url: string;
  branch?: string;
  tag?: string;
  commit_sha?: string;
  cloned_at: string;
}

export interface ScanSummary {
  total_vulnerabilities: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}

export interface ScanResult {
  vulnerabilities: Vulnerability[];
  scanned_at: string;
  scan_duration_ms: number;
  repository: RepositoryInfo;
  summary: ScanSummary;
  packages_scanned: number;
  files_scanned: number;
  sbom?: string;
}

export interface ContainerImageInfo {
  name: string;
  tag: string;
  digest?: string;
  os?: string;
  arch?: string;
  size?: number;
  created_at?: string;
}

export interface ContainerScanResult extends ScanResult {
  image_info: ContainerImageInfo;
}

export interface LicenseInfo {
  package: string;
  ecosystem: string;
  licenses: string[];
  file_path?: string;
}

export interface LicenseViolation {
  package: string;
  detected_license: string;
  allowed_licenses: string[];
  reason: string;
}

export interface LicenseSummary {
  total_packages: number;
  unique_licenses: string[];
  unknown_licenses: number;
  violation_count: number;
}

export interface LicenseResult {
  licenses: LicenseInfo[];
  scanned_at: string;
  scan_duration_ms: number;
  repository: RepositoryInfo;
  summary: LicenseSummary;
  violations?: LicenseViolation[];
}

// API Error
export interface ApiError {
  error: string;
  code?: string;
  details?: string;
  errors?: Array<{
    field: string;
    message: string;
    code: string;
  }>;
}

// Helper function to get severity level from CVSS score
export function getSeverityLevel(severity?: Severity[]): SeverityLevel {
  if (!severity || severity.length === 0) {
    return 'UNKNOWN';
  }
  
  // This is a simplified implementation
  // In production, you'd parse the CVSS vector properly
  const score = severity[0].score;
  if (!score) return 'UNKNOWN';
  
  // Try to extract numeric score if it's in the format "CVSS:3.1/AV:N/..."
  // or just a number
  const numericMatch = score.match(/(\d+\.?\d*)/);
  if (numericMatch) {
    const numScore = parseFloat(numericMatch[1]);
    if (numScore >= 9.0) return 'CRITICAL';
    if (numScore >= 7.0) return 'HIGH';
    if (numScore >= 4.0) return 'MEDIUM';
    if (numScore > 0) return 'LOW';
  }
  
  return 'UNKNOWN';
}

// Helper to get severity color
export function getSeverityColor(level: SeverityLevel): string {
  switch (level) {
    case 'CRITICAL': return 'var(--color-critical)';
    case 'HIGH': return 'var(--color-high)';
    case 'MEDIUM': return 'var(--color-medium)';
    case 'LOW': return 'var(--color-low)';
    default: return 'var(--color-unknown)';
  }
}
