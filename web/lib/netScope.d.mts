/**
 * isPrivateHost reports whether a target host is loopback or an RFC1918
 * private address (a lab/internal target). Accepts a bare host, host:port,
 * or full URL.
 */
export function isPrivateHost(input: string): boolean;
