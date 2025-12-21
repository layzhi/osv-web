import type { SeverityLevel } from '../types/types';
import './SeverityBadge.css';

interface SeverityBadgeProps {
  level: SeverityLevel;
  size?: 'small' | 'medium' | 'large';
}

export function SeverityBadge({ level, size = 'medium' }: SeverityBadgeProps) {
  return (
    <span className={`severity-badge severity-${level.toLowerCase()} size-${size}`}>
      {level}
    </span>
  );
}
