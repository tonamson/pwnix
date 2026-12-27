import {statusLabel} from '@/lib/status.mjs';
import {Badge} from './Badge';

export interface StatusBadgeProps {
  domain: string;
  value: string;
  t?: (key: string) => string;
  className?: string;
}

export function StatusBadge({domain, value, t, className}: StatusBadgeProps) {
  const result = statusLabel(domain, value, t);
  const tone = result.tone === 'critical' ? 'danger' : result.tone;
  return (
    <Badge tone={tone} className={className} data-status-value={result.unknown ? 'unknown' : value}>
      {result.label}
    </Badge>
  );
}

export default StatusBadge;
