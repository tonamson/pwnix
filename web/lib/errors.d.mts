export declare function classificationForStatus(status: number): {
  kind: 'bad_request' | 'unauthorized' | 'forbidden' | 'not_found' | 'conflict' | 'rate_limited' | 'server' | 'network' | 'unknown';
  action: 'none' | 'token' | 'conflict' | 'retry';
  retryable: boolean;
};
export declare function errorPresentation(
  error: unknown,
  t?: (key: string) => string,
): {
  titleKey: string;
  bodyKey: string;
  detail?: string;
  retryable: boolean;
  action: 'none' | 'token' | 'conflict' | 'retry';
  status: number;
};
