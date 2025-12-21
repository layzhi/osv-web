import { useState, useCallback, type FormEvent, type ChangeEvent } from 'react';
import type { ScanType, ScanOptions } from '../types/types';
import './ScanForm.css';

interface ScanFormProps {
  onScan: (url: string, scanType: ScanType, options?: ScanOptions) => void;
  isLoading: boolean;
}

// GitHub URL validation regex
const GITHUB_URL_PATTERN = /^https?:\/\/(www\.)?github\.com\/[\w.-]+\/[\w.-]+/i;

export function ScanForm({ onScan, isLoading }: ScanFormProps) {
  const [url, setUrl] = useState('');
  const [scanType, setScanType] = useState<ScanType>('source');
  const [includeSbom, setIncludeSbom] = useState(false);
  const [urlError, setUrlError] = useState<string | null>(null);
  const [touched, setTouched] = useState(false);

  const validateUrl = useCallback((value: string): string | null => {
    if (!value.trim()) {
      return 'GitHub URL is required';
    }
    if (!GITHUB_URL_PATTERN.test(value)) {
      return 'Please enter a valid GitHub repository URL (e.g., https://github.com/owner/repo)';
    }
    return null;
  }, []);

  const handleUrlChange = useCallback((e: ChangeEvent<HTMLInputElement>) => {
    const value = e.target.value;
    setUrl(value);
    if (touched) {
      setUrlError(validateUrl(value));
    }
  }, [touched, validateUrl]);

  const handleUrlBlur = useCallback(() => {
    setTouched(true);
    setUrlError(validateUrl(url));
  }, [url, validateUrl]);

  const handleSubmit = useCallback((e: FormEvent) => {
    e.preventDefault();
    const error = validateUrl(url);
    if (error) {
      setUrlError(error);
      setTouched(true);
      return;
    }
    onScan(url, scanType, { include_sbom: includeSbom });
  }, [url, scanType, includeSbom, validateUrl, onScan]);

  const isValid = !urlError && url.trim().length > 0;

  return (
    <form className="scan-form" onSubmit={handleSubmit}>
      <div className="form-header">
        <h2 className="form-title">Scan for Vulnerabilities</h2>
        <p className="form-subtitle">
          Enter a GitHub repository URL to scan for security vulnerabilities using OSV-Scanner
        </p>
      </div>

      <div className="form-group">
        <label htmlFor="github-url" className="form-label">
          GitHub Repository URL
        </label>
        <div className={`input-wrapper ${urlError && touched ? 'has-error' : ''} ${isValid && touched ? 'is-valid' : ''}`}>
          <svg viewBox="0 0 24 24" fill="currentColor" className="input-icon">
            <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"/>
          </svg>
          <input
            type="url"
            id="github-url"
            className="form-input"
            placeholder="https://github.com/owner/repository"
            value={url}
            onChange={handleUrlChange}
            onBlur={handleUrlBlur}
            disabled={isLoading}
            autoComplete="url"
          />
          {isValid && touched && (
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="input-status valid">
              <polyline points="20 6 9 17 4 12" />
            </svg>
          )}
          {urlError && touched && (
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="input-status error">
              <circle cx="12" cy="12" r="10" />
              <line x1="15" y1="9" x2="9" y2="15" />
              <line x1="9" y1="9" x2="15" y2="15" />
            </svg>
          )}
        </div>
        {urlError && touched && (
          <p className="error-message">{urlError}</p>
        )}
      </div>

      <div className="form-group">
        <label className="form-label">Scan Type</label>
        <div className="scan-type-options">
          <label className={`scan-type-option ${scanType === 'source' ? 'selected' : ''}`}>
            <input
              type="radio"
              name="scanType"
              value="source"
              checked={scanType === 'source'}
              onChange={() => setScanType('source')}
              disabled={isLoading}
            />
            <div className="option-content">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="option-icon">
                <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z" />
                <polyline points="14 2 14 8 20 8" />
                <line x1="16" y1="13" x2="8" y2="13" />
                <line x1="16" y1="17" x2="8" y2="17" />
                <line x1="10" y1="9" x2="8" y2="9" />
              </svg>
              <span className="option-label">Source Scan</span>
              <span className="option-description">Scan project dependencies</span>
            </div>
          </label>
          
          <label className={`scan-type-option ${scanType === 'license' ? 'selected' : ''}`}>
            <input
              type="radio"
              name="scanType"
              value="license"
              checked={scanType === 'license'}
              onChange={() => setScanType('license')}
              disabled={isLoading}
            />
            <div className="option-content">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="option-icon">
                <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                <path d="M14 2v6h6" />
                <path d="M9 15v-1h6v1" />
                <path d="M11 13v4" />
                <path d="M9 17h4" />
              </svg>
              <span className="option-label">License Scan</span>
              <span className="option-description">Check license compliance</span>
            </div>
          </label>
        </div>
      </div>

      {scanType === 'source' && (
        <div className="form-group checkbox-group">
          <label className="checkbox-label">
            <input
              type="checkbox"
              checked={includeSbom}
              onChange={(e) => setIncludeSbom(e.target.checked)}
              disabled={isLoading}
            />
            <span className="checkbox-text">Generate SBOM (CycloneDX)</span>
            <span className="badge-new">New</span>
          </label>
        </div>
      )}

      <button 
        type="submit" 
        className="submit-button"
        disabled={isLoading || (!isValid && touched)}
      >
        {isLoading ? (
          <>
            <span className="spinner" />
            Scanning...
          </>
        ) : (
          <>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="button-icon">
              <circle cx="11" cy="11" r="8" />
              <path d="M21 21l-4.35-4.35" />
            </svg>
            Start Scan
          </>
        )}
      </button>
    </form>
  );
}
