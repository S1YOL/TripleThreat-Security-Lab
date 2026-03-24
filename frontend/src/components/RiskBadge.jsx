const LEVELS = {
  none: { label: 'NONE', cls: 'risk-none' },
  low: { label: 'LOW', cls: 'risk-low' },
  medium: { label: 'MEDIUM', cls: 'risk-medium' },
  high: { label: 'HIGH', cls: 'risk-high' },
  critical: { label: 'CRITICAL', cls: 'risk-critical' },
};

export default function RiskBadge({ level, score }) {
  const key = (level || 'none').toLowerCase();
  const l = LEVELS[key] || LEVELS.none;
  return (
    <span className={`risk-badge ${l.cls}`}>
      {l.label}
      {score !== undefined && <span className="risk-score"> ({score})</span>}
    </span>
  );
}
