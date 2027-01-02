// Operator-facing gate for the campaign plan Approve button. Mirrors the
// backend precedence in internal/store/campaign_confirm.go ConfirmCampaignPlan:
// the engagement must be active and the brief approved, then the required
// campaign state depends on the plan's kind —
//   initial  -> planned
//   update   -> iterating
//   followup -> iterating, blocked or converged
// and the plan's brief must be the latest approved brief. Confirming out of
// order returns HTTP 409; this gate stops the operator before that happens and
// names the missing step. planKind defaults to 'initial'; planBriefCurrent
// defaults to true so callers that do not track brief versions keep working.
//
// @param {{engagementActive: boolean, briefApproved: boolean, campaignState: string, planKind?: string, planBriefCurrent?: boolean}} input
// @returns {{enabled: boolean, reasonKey: string | null}}
export function planConfirmGate(input) {
  const engagementActive = Boolean(input && input.engagementActive);
  const briefApproved = Boolean(input && input.briefApproved);
  const campaignState = input && typeof input.campaignState === 'string' ? input.campaignState : '';
  const planKind = input && typeof input.planKind === 'string' && input.planKind ? input.planKind : 'initial';
  const planBriefCurrent = input && input.planBriefCurrent === false ? false : true;

  if (!engagementActive) return {enabled: false, reasonKey: 'needsActiveEngagement'};
  if (!briefApproved) return {enabled: false, reasonKey: 'needsApprovedBrief'};
  if (!planBriefCurrent) return {enabled: false, reasonKey: 'needsCurrentBriefPlan'};
  if (planKind === 'initial') {
    if (campaignState !== 'planned') return {enabled: false, reasonKey: 'needsPlannedState'};
  } else if (planKind === 'update') {
    if (campaignState !== 'iterating') return {enabled: false, reasonKey: 'needsIteratingState'};
  } else {
    // followup (and any other iterating-loop kind)
    if (campaignState !== 'iterating' && campaignState !== 'blocked' && campaignState !== 'converged') {
      return {enabled: false, reasonKey: 'needsIteratingState'};
    }
  }
  return {enabled: true, reasonKey: null};
}
