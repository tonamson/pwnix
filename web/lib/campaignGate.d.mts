export type PlanConfirmGateInput = {
  engagementActive: boolean;
  briefApproved: boolean;
  campaignState: string;
};

export type PlanConfirmGateReason =
  | 'needsActiveEngagement'
  | 'needsApprovedBrief'
  | 'needsPlannedState';

export function planConfirmGate(input: PlanConfirmGateInput): {
  enabled: boolean;
  reasonKey: PlanConfirmGateReason | null;
};
