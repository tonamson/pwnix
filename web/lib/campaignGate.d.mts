export type PlanConfirmGateInput = {
  engagementActive: boolean;
  briefApproved: boolean;
  campaignState: string;
  planKind?: string;
};

export type PlanConfirmGateReason =
  | 'needsActiveEngagement'
  | 'needsApprovedBrief'
  | 'needsPlannedState'
  | 'needsIteratingState';

export function planConfirmGate(input: PlanConfirmGateInput): {
  enabled: boolean;
  reasonKey: PlanConfirmGateReason | null;
};
