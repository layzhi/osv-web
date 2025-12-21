import './Header.css';

export function Header() {
  return (
    <header className="header">
      <div className="header-content">
        <div className="logo">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="logo-icon">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            <path d="M12 8v4" />
            <path d="M12 16h.01" />
          </svg>
          <span className="logo-text">OSV Scanner</span>
        </div>
        <nav className="nav">
          <a href="https://osv.dev" target="_blank" rel="noopener noreferrer" className="nav-link">
            OSV Database
          </a>
          <a href="https://github.com/google/osv-scanner" target="_blank" rel="noopener noreferrer" className="nav-link">
            GitHub
          </a>
          <a href="https://ossf.github.io/osv-schema/" target="_blank" rel="noopener noreferrer" className="nav-link">
            Schema
          </a>
        </nav>
      </div>
    </header>
  );
}
