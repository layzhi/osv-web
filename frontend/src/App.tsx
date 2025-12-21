import { ErrorBoundary } from './components/ErrorBoundary';
import { Header } from './components/Header';
import { ScanForm } from './components/ScanForm';
import { ScanResults } from './components/ScanResults';
import { useScan } from './hooks/useScan';
import type { ScanResult } from './types/types';
import './App.css';

function AppContent() {
  const { result, isLoading, error, validationErrors, scan, reset } = useScan();

  // Type guard to check if result is a ScanResult
  const isScanResult = (r: typeof result): r is ScanResult => {
    return r !== null && 'vulnerabilities' in r;
  };

  return (
    <div className="app">
      <Header />
      
      <main className="main-content">
        <div className="container">
          <ScanForm onScan={scan} isLoading={isLoading} />

          {error && (
            <div className="error-banner">
              <div className="error-content">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="error-icon">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="15" y1="9" x2="9" y2="15" />
                  <line x1="9" y1="9" x2="15" y2="15" />
                </svg>
                <div className="error-text">
                  <h4>Scan Failed</h4>
                  <p>{error}</p>
                  {validationErrors && validationErrors.length > 0 && (
                    <ul className="validation-errors">
                      {validationErrors.map((err, index) => (
                        <li key={index}>
                          <strong>{err.field}:</strong> {err.message}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
              <button className="dismiss-button" onClick={reset} aria-label="Dismiss error">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <line x1="18" y1="6" x2="6" y2="18" />
                  <line x1="6" y1="6" x2="18" y2="18" />
                </svg>
              </button>
            </div>
          )}

          {result && isScanResult(result) && (
            <ScanResults result={result} />
          )}

          {!result && !isLoading && !error && (
            <div className="welcome-section">
              <div className="feature-cards">
                <div className="feature-card">
                  <div className="feature-icon">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                    </svg>
                  </div>
                  <h3>Vulnerability Detection</h3>
                  <p>Scan your GitHub repositories for known security vulnerabilities in dependencies</p>
                </div>
                
                <div className="feature-card">
                  <div className="feature-icon">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                      <path d="M12 8v4l3 3" />
                    </svg>
                  </div>
                  <h3>Real-time Analysis</h3>
                  <p>Get instant results powered by Google's OSV-Scanner and the OSV database</p>
                </div>
                
                <div className="feature-card">
                  <div className="feature-icon">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                      <polyline points="14 2 14 8 20 8" />
                      <line x1="16" y1="13" x2="8" y2="13" />
                      <line x1="16" y1="17" x2="8" y2="17" />
                    </svg>
                  </div>
                  <h3>License Compliance</h3>
                  <p>Verify your dependencies meet license requirements with built-in license scanning</p>
                </div>
              </div>

              <div className="supported-ecosystems">
                <h4>Supported Ecosystems</h4>
                <div className="ecosystem-tags">
                  <span className="ecosystem-tag">npm</span>
                  <span className="ecosystem-tag">PyPI</span>
                  <span className="ecosystem-tag">Go</span>
                  <span className="ecosystem-tag">Maven</span>
                  <span className="ecosystem-tag">Cargo</span>
                  <span className="ecosystem-tag">RubyGems</span>
                  <span className="ecosystem-tag">NuGet</span>
                  <span className="ecosystem-tag">Packagist</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>

      <footer className="footer">
        <div className="container">
          <p>
            Powered by{' '}
            <a href="https://github.com/google/osv-scanner" target="_blank" rel="noopener noreferrer">
              OSV-Scanner
            </a>
            {' '}and the{' '}
            <a href="https://osv.dev" target="_blank" rel="noopener noreferrer">
              OSV Database
            </a>
          </p>
        </div>
      </footer>
    </div>
  );
}

function App() {
  return (
    <ErrorBoundary>
      <AppContent />
    </ErrorBoundary>
  );
}

export default App;

