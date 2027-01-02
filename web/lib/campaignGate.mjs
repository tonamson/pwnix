// Operator-facing gate for the campaign plan Approve button. Mirrors the
// backend precedence in internal/store/campaign_confirm.go ConfirmCampaignPlan
// for an initial plan: the engagement must be active, the brief must be
// approved, and the campaign state must be `planned` before confirming the
// plan is allowed. Confirming out of order returns HTTP 409; this gate stops
// the operator before that happens and names the missing step.
//
// @param {{engagementActive: boolean, briefApproved: boolean, campaignState: string}} input
// @returns {{enabled: boolean, reasonKey: string | null}}
export function planConfirmGate(input) {
  const engagementActive = Boolean(input && input.engagementActive);
  const briefApproved = Boolean(input && input.briefApproved);
  const campaignState = input && typeof input.campaignState === 'string' ? input.campaignState : '';

  if (!engagementActive) return {enabled: false, reasonKey: 'needsActiveEngagement'};
  if (!briefApproved) return {enabled: false, reasonKey: 'needsApprovedBrief'};
  if (campaignState !== 'planned') return {enabled: false, reasonKey: 'needsPlannedState'};
  return {enabled: true, reasonKey: null};
}
