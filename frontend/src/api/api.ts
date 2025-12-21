import type { 
  ScanRequest, 
  ScanResult, 
  ContainerScanRequest, 
  ContainerScanResult, 
  LicenseResult,
  Vulnerability,
  ApiError 
} from '../types/types';

const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8080';

// Timeout for scan operations (5 minutes)
const SCAN_TIMEOUT_MS = 5 * 60 * 1000;
// Timeout for quick operations (30 seconds)
const DEFAULT_TIMEOUT_MS = 30 * 1000;

class ApiClientError extends Error {
  status: number;
  data: ApiError;

  constructor(status: number, data: ApiError) {
    super(data.error || 'An error occurred');
    this.name = 'ApiClientError';
    this.status = status;
    this.data = data;
  }
}

async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({ error: 'Unknown error' }));
    throw new ApiClientError(response.status, errorData);
  }
  return response.json();
}

/**
 * Creates a fetch request with timeout support
 */
async function fetchWithTimeout(
  url: string, 
  options: RequestInit = {}, 
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
    });
    return response;
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new ApiClientError(408, { 
        error: 'Request timed out. Large repositories may take several minutes to scan.',
        code: 'TIMEOUT'
      });
    }
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Scan a GitHub repository for vulnerabilities
 * Uses extended timeout for potentially long-running scans
 */
export async function scanSource(request: ScanRequest): Promise<ScanResult> {
  const response = await fetchWithTimeout(
    `${API_BASE}/api/v1/scan/source`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    },
    SCAN_TIMEOUT_MS
  );
  return handleResponse<ScanResult>(response);
}

/**
 * Scan a container image for vulnerabilities
 * Uses extended timeout for potentially long-running scans
 */
export async function scanContainer(request: ContainerScanRequest): Promise<ContainerScanResult> {
  const response = await fetchWithTimeout(
    `${API_BASE}/api/v1/scan/container`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    },
    SCAN_TIMEOUT_MS
  );
  return handleResponse<ContainerScanResult>(response);
}

/**
 * Scan a GitHub repository for license compliance
 * Uses extended timeout for potentially long-running scans
 */
export async function scanLicense(request: ScanRequest): Promise<LicenseResult> {
  const response = await fetchWithTimeout(
    `${API_BASE}/api/v1/scan/license`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    },
    SCAN_TIMEOUT_MS
  );
  return handleResponse<LicenseResult>(response);
}

/**
 * Get vulnerability details by ID
 */
export async function getVulnerability(id: string): Promise<Vulnerability> {
  const response = await fetchWithTimeout(
    `${API_BASE}/api/v1/vulnerability/${encodeURIComponent(id)}`
  );
  return handleResponse<Vulnerability>(response);
}

/**
 * Check API health
 */
export async function healthCheck(): Promise<{ status: string; message: string }> {
  const response = await fetchWithTimeout(`${API_BASE}/health`);
  return handleResponse(response);
}

export { ApiClientError };
