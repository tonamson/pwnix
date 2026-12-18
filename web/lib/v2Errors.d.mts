export type V2ErrorClassification = {
  kind: string;
  field: string;
};

export function classifyV2Error(input: unknown): V2ErrorClassification;
