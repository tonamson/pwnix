export type PlanConfirmGateInput = {
  engagementActive: boolean;
  briefApproved: boolean;
  campaignState: string;
  planKind?: string;
  planBriefCurrent?: boolean;
};

export type PlanConfirmGateReason =
  | 'needsActiveEngagement'
  | 'needsApprovedBrief'
  | 'needsCurrentBriefPlan'
  | 'needsPlannedState'
  | 'needsIteratingState';

export function planConfirmGate(input: PlanConfirmGateInput): {
  enabled: boolean;
  reasonKey: PlanConfirmGateReason | null;
};
