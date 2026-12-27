// Compatibility class map for the folded global Tactical Telemetry harness.
// Styles live in app/globals.css; no per-screen token overrides remain.
const harness = {
  harness: 'pwnix-harness',
  marker: 'pwnix-marker',
  microLabel: 'pwnix-micro-label',
  data: 'pwnix-data',
  verified: 'pwnix-verified',
  readoutGrid: 'pwnix-readout-grid',
  readoutCell: 'pwnix-readout-cell',
  notice: 'pwnix-notice',
  actions: 'pwnix-actions',
} as const;

export default harness;
