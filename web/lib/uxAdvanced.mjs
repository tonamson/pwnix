// Phase A progressive-disclosure contract: default views are simple, technical
// parameters live under a closed Advanced disclosure, and expanding it restores
// full operator functionality.
export const ADVANCED_DISCLOSURE = Object.freeze({
  defaultOpen: false,
  summaryKey: 'advancedSummary',
  hintKey: 'advancedHint',
  disclosureTestId: 'advanced-disclosure',
});

export const PAGE_BATCHES = Object.freeze({
  batch1: ['web/components/DashboardClient.tsx', 'web/components/EngagementsClient.tsx', 'web/components/EngagementDetail.tsx', 'web/components/EngagementFormModal.tsx', 'web/components/ScopePolicyPanel.tsx', 'web/components/TopologyClient.tsx', 'web/components/CampaignChat.tsx', 'web/components/CoveragePanel.tsx', 'web/components/LabReplayPanel.tsx'],
  batch2: ['web/components/RunsClient.tsx', 'web/components/RunView.tsx', 'web/components/ApprovalList.tsx', 'web/components/ApprovalsClient.tsx', 'web/components/FindingsClient.tsx', 'web/components/ReportsClient.tsx', 'web/components/ReportProfilePanel.tsx', 'web/components/POCPackagePanel.tsx'],
  batch3: ['web/components/GeneralClient.tsx', 'web/components/ProvidersClient.tsx', 'web/components/SupervisorChat.tsx'],
  batch4b: ['web/components/SessionsClient.tsx'],
});

export function advancedInitialOpen(state) {
  if (state === undefined || state === null || state === '') return ADVANCED_DISCLOSURE.defaultOpen;
  return state === true || state === 'true' || state === '1' || state === 'open';
}

export function advancedDisclosureAudit(source) {
  const text = String(source ?? '');
  const detailsMatches = [...text.matchAll(/<details\b([^>]*)>/g)];
  return {
    hasDisclosure: detailsMatches.length > 0 || /advancedSummary|AdvancedSection|advanced-disclosure/.test(text),
    detailCount: detailsMatches.length,
    hasLiteralOpen: detailsMatches.some((m) => /\bopen(?:\s|=|$)/.test(m[1] ?? '')),
    hasSummary: /<summary\b/.test(text) || /advancedSummary/.test(text),
    exposesRawJsonAtTopLevel: /JSON\.stringify\(/.test(text) && !(detailsMatches.length > 0 || /advancedSummary|AdvancedSection|advanced-disclosure/.test(text)),
  };
}

export function advancedVisibility(source) {
  const audit = advancedDisclosureAudit(source);
  return {
    simpleByDefault: !audit.hasLiteralOpen,
    advancedReachable: audit.hasDisclosure,
    allParametersReachable: audit.hasDisclosure,
  };
}

export function isAdvancedTestHookPresent(source) {
  const text = String(source ?? '');
  return /advancedSummary|data-testid=["']advanced-disclosure["']|AdvancedSection|<details\b|mode\s*===\s*["']advanced["']/.test(text);
}
