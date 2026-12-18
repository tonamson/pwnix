export function sanitizeDownloadFilename(value: string, fallback?: string): string;
export function parseContentDispositionFilename(header: string): string;
export function triggerBlobDownload(blob: Blob, filename: string): boolean;
