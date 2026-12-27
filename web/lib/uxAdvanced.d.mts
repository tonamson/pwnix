export interface AdvancedDisclosureContract {
  readonly defaultOpen: boolean;
  readonly summaryKey: string;
  readonly hintKey: string;
  readonly disclosureTestId: string;
}
export declare const ADVANCED_DISCLOSURE: AdvancedDisclosureContract;
export declare const PAGE_BATCHES: Readonly<Record<string, readonly string[]>>;
export declare function advancedInitialOpen(state?: unknown): boolean;
export declare function advancedDisclosureAudit(source: string): {
  hasDisclosure: boolean;
  detailCount: number;
  hasLiteralOpen: boolean;
  hasSummary: boolean;
  exposesRawJsonAtTopLevel: boolean;
};
export declare function advancedVisibility(source: string): {
  simpleByDefault: boolean;
  advancedReachable: boolean;
  allParametersReachable: boolean;
};
export declare function isAdvancedTestHookPresent(source: string): boolean;
