export type ConfidenceBucket = 'high' | 'medium' | 'low';

export function confidenceBucket(value: number | null | undefined): ConfidenceBucket | null;
export function cweUrl(id: string): string | null;
export function cveUrl(id: string): string | null;
export function attackUrl(id: string): string | null;
export function trustLabelKey(trust: string): 'trustVerified' | 'trustDerived' | 'trustUntrusted' | null;
