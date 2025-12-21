import { useState, useMemo } from 'react';
import type { ScanResult, SeverityLevel } from '../types/types';
import { VulnerabilityCard } from './VulnerabilityCard';
import { SeverityBadge } from './SeverityBadge';
import { getSeverityLevel } from '../types/types';
import './ScanResults.css';

interface ScanResultsProps {
  result: ScanResult;
}

type SortOption = 'severity' | 'id' | 'package';
type FilterSeverity = SeverityLevel | 'ALL';

export function ScanResults({ result }: ScanResultsProps) {
  const [sortBy, setSortBy] = useState<SortOption>('severity');
  const [filterSeverity, setFilterSeverity] = useState<FilterSeverity>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeTab, setActiveTab] = useState<'vulnerabilities' | 'sbom'>('vulnerabilities');

  const severityOrder: Record<SeverityLevel, number> = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    UNKNOWN: 4,
  };

  const filteredAndSortedVulns = useMemo(() => {
    let vulns = [...result.vulnerabilities];

    // Filter by severity
    if (filterSeverity !== 'ALL') {
      vulns = vulns.filter(v => getSeverityLevel(v.severity) === filterSeverity);
    }

    // Filter by search query
    if (searchQuery.trim()) {
      const query = searchQuery.toLowerCase();
      vulns = vulns.filter(v => 
        v.id.toLowerCase().includes(query) ||
        v.summary.toLowerCase().includes(query) ||
        v.affected.some(a => a.package.name.toLowerCase().includes(query))
      );
    }

    // Sort
    vulns.sort((a, b) => {
      switch (sortBy) {
        case 'severity':
          return severityOrder[getSeverityLevel(a.severity)] - severityOrder[getSeverityLevel(b.severity)];
        case 'id':
          return a.id.localeCompare(b.id);
        case 'package':
          const aPackage = a.affected[0]?.package.name || '';
          const bPackage = b.affected[0]?.package.name || '';
          return aPackage.localeCompare(bPackage);
        default:
          return 0;
      }
    });

    return vulns;
  }, [result.vulnerabilities, sortBy, filterSeverity, searchQuery]);

  const sbomContent = useMemo(() => {
    if (!result.sbom) return null;
    try {
      return JSON.stringify(JSON.parse(result.sbom), null, 2);
    } catch (e) {
      return result.sbom;
    }
  }, [result.sbom]);

  const formatDuration = (ms: number): string => {
    if (ms < 1000) return `${ms}ms`;
    return `${(ms / 1000).toFixed(1)}s`;
  };

  const formatDate = (dateString: string): string => {
    return new Date(dateString).toLocaleString();
  };

  const handleDownloadSBOM = () => {
    if (!result.sbom) return;
    const blob = new Blob([result.sbom], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sbom-${result.repository.name}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="scan-results">

      {/* Summary Cards and Helper Functions ... (keep existing headers/cards) */}
      <div className="results-header">
         {/* ... (keep existing) ... */}
         <h2 className="results-title">Scan Results</h2>
         <div className="scan-info">
             {/* ... (keep existing info items) ... */}
            <span className="info-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10" />
              <polyline points="12 6 12 12 16 14" />
            </svg>
            {formatDuration(result.scan_duration_ms)}
          </span>
          <span className="info-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="4" width="18" height="18" rx="2" ry="2" />
              <line x1="16" y1="2" x2="16" y2="6" />
              <line x1="8" y1="2" x2="8" y2="6" />
              <line x1="3" y1="10" x2="21" y2="10" />
            </svg>
            {formatDate(result.scanned_at)}
          </span>
         </div>
      </div>
      
      <div className="summary-cards">
        {/* ... (keep summary cards) ... */}
        <SummaryCard 
          label="Total" 
          count={result.summary.total_vulnerabilities} 
          color="var(--text-primary)"
        />
        <SummaryCard 
          label="Critical" 
          count={result.summary.critical} 
          color="var(--color-critical)"
          onClick={() => setFilterSeverity(filterSeverity === 'CRITICAL' ? 'ALL' : 'CRITICAL')}
          active={filterSeverity === 'CRITICAL'}
        />
        <SummaryCard 
          label="High" 
          count={result.summary.high} 
          color="var(--color-high)"
          onClick={() => setFilterSeverity(filterSeverity === 'HIGH' ? 'ALL' : 'HIGH')}
          active={filterSeverity === 'HIGH'}
        />
        <SummaryCard 
          label="Medium" 
          count={result.summary.medium} 
          color="var(--color-medium)"
          onClick={() => setFilterSeverity(filterSeverity === 'MEDIUM' ? 'ALL' : 'MEDIUM')}
          active={filterSeverity === 'MEDIUM'}
        />
        <SummaryCard 
          label="Low" 
          count={result.summary.low} 
          color="var(--color-low)"
          onClick={() => setFilterSeverity(filterSeverity === 'LOW' ? 'ALL' : 'LOW')}
          active={filterSeverity === 'LOW'}
        />
      </div>

      {/* Repository Info */}
      <div className="repo-info">
        <a 
          href={result.repository.url} 
          target="_blank" 
          rel="noopener noreferrer"
          className="repo-link"
        >
          <svg viewBox="0 0 24 24" fill="currentColor" className="repo-icon">
            <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"/>
          </svg>
          {result.repository.owner}/{result.repository.name}
        </a>
        {result.repository.branch && (
          <span className="repo-branch">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <line x1="6" y1="3" x2="6" y2="15" />
              <circle cx="18" cy="6" r="3" />
              <circle cx="6" cy="18" r="3" />
              <path d="M18 9a9 9 0 0 1-9 9" />
            </svg>
            {result.repository.branch}
          </span>
        )}
        <span className="repo-stats">
          {result.packages_scanned} packages • {result.files_scanned} files scanned
        </span>
        
        {/* Download Button is now also available in the Preview tab, but can stay here globally */}
        {result.sbom && (
          <button className="download-sbom-button" onClick={handleDownloadSBOM} title="Download SBOM (CycloneDX JSON)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="7 10 12 15 17 10" />
              <line x1="12" y1="15" x2="12" y2="3" />
            </svg>
            Download SBOM
          </button>
        )}
      </div>

      {/* Tabs */}
      <div className="view-tabs">
        <button 
          className={`tab-button ${activeTab === 'vulnerabilities' ? 'active' : ''}`}
          onClick={() => setActiveTab('vulnerabilities')}
        >
          Vulnerabilities
        </button>
        {result.sbom && (
          <button 
            className={`tab-button ${activeTab === 'sbom' ? 'active' : ''}`}
            onClick={() => setActiveTab('sbom')}
          >
            SBOM Preview
          </button>
        )}
      </div>

      {/* Vulnerabilities View */}
      {activeTab === 'vulnerabilities' && (
        <>
          {/* Filters and Sort */}
          <div className="controls">
            <div className="search-box">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="search-icon">
                <circle cx="11" cy="11" r="8" />
                <path d="M21 21l-4.35-4.35" />
              </svg>
              <input
                type="text"
                placeholder="Search vulnerabilities..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="search-input"
              />
            </div>

            <div className="sort-control">
              <label htmlFor="sort-select" className="sort-label">Sort by:</label>
              <select
                id="sort-select"
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as SortOption)}
                className="sort-select"
              >
                <option value="severity">Severity</option>
                <option value="id">ID</option>
                <option value="package">Package</option>
              </select>
            </div>

            {filterSeverity !== 'ALL' && (
              <button 
                className="clear-filter"
                onClick={() => setFilterSeverity('ALL')}
              >
                <SeverityBadge level={filterSeverity} size="small" />
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <line x1="18" y1="6" x2="6" y2="18" />
                  <line x1="6" y1="6" x2="18" y2="18" />
                </svg>
              </button>
            )}
          </div>

          {/* Results List */}
          <div className="results-list">
            {filteredAndSortedVulns.length === 0 ? (
              <div className="no-results">
                {result.vulnerabilities.length === 0 ? (
                  <>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="no-results-icon success">
                      <path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z" />
                      <path d="M9 12l2 2 4-4" />
                    </svg>
                    <h3>No vulnerabilities found!</h3>
                    <p>Great news! No known vulnerabilities were detected in this repository.</p>
                  </>
                ) : (
                  <>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="no-results-icon">
                      <circle cx="11" cy="11" r="8" />
                      <path d="M21 21l-4.35-4.35" />
                    </svg>
                    <h3>No matching vulnerabilities</h3>
                    <p>Try adjusting your search or filter criteria.</p>
                  </>
                )}
              </div>
            ) : (
              filteredAndSortedVulns.map((vuln) => (
                <VulnerabilityCard key={vuln.id} vulnerability={vuln} />
              ))
            )}
          </div>
          
          {filteredAndSortedVulns.length > 0 && (
            <div className="results-footer">
              Showing {filteredAndSortedVulns.length} of {result.vulnerabilities.length} vulnerabilities
            </div>
          )}
        </>
      )}

      {/* SBOM Preview View */}
      {activeTab === 'sbom' && result.sbom && (
        <div className="sbom-preview">
          <pre className="sbom-code">
            {sbomContent}
          </pre>
        </div>
      )}
    </div>
  );
}

interface SummaryCardProps {
  label: string;
  count: number;
  color: string;
  onClick?: () => void;
  active?: boolean;
}

function SummaryCard({ label, count, color, onClick, active }: SummaryCardProps) {
  return (
    <button 
      className={`summary-card ${onClick ? 'clickable' : ''} ${active ? 'active' : ''}`}
      onClick={onClick}
      style={{ '--card-color': color } as React.CSSProperties}
    >
      <span className="summary-count">{count}</span>
      <span className="summary-label">{label}</span>
    </button>
  );
}
