export type CloudAllowlistProvider = 'aws' | 'azure' | 'gcp';

export type CloudAllowlistHosts = Record<CloudAllowlistProvider, string>;
export type CloudAllowlistPresent = Record<CloudAllowlistProvider, boolean>;

export const CLOUD_ALLOWLIST_PROVIDERS: CloudAllowlistProvider[];

export function splitList(value: unknown): string[];

export function allowlistFormFromSettings(
  allowlist: Record<string, string[]> | null | undefined,
): {
  hosts: CloudAllowlistHosts;
  present: CloudAllowlistPresent;
};

export function allowlistFromForm(
  hosts: Partial<CloudAllowlistHosts> | null | undefined,
  present?: Partial<CloudAllowlistPresent> | null,
): Record<string, string[]>;
