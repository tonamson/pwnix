export type CuratorRoutingEntry = {
  provider_profile_id?: string;
  profile_id?: string;
  model?: string;
};

export type CuratorRoutingParseResult =
  | {ok: true; routing: Record<string, CuratorRoutingEntry>}
  | {ok: false; routing: null};

export function parseCuratorRoutingText(text: unknown): CuratorRoutingParseResult;
