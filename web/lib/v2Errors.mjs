// Classifies stable V2 API validation/error responses (mostly the generic
// `bad_request` / `conflict` / `not_found` codes with English server messages)
// into UI-translatable semantic kinds. Components map these kinds to localized
// message keys so a VI locale never falls back to raw English server text.

const FIELD_MATCHERS = [
  ['campaign_rules', /campaign_rules/],
  ['step_up_classes', /step_up_classes/],
  ['allowed_capabilities', /allowed_capabilities/],
  ['caps', /\bcaps\b|caps_json/],
  ['metadata_json', /metadata_json/],
  ['ports_services_json', /ports_services_json/],
  ['tech_json', /tech_json/],
  ['attributes_json', /attributes_json/],
  ['valid_until', /valid_until/],
  ['first_seen', /first_seen/],
  ['last_seen', /last_seen/],
  ['segment_id', /segment_id/],
  ['asset_id', /asset_id/],
  ['artifact_id', /artifact_id/],
  ['title', /\btitle\b/],
  ['name', /\bname\b/],
  ['cidr', /\bcidr\b/],
  ['ip', /\bip\b/],
  ['kind', /\bkind\b/],
  ['confidence', /\bconfidence\b/],
  ['engagement_id', /engagement_id/],
];

function detectField(lower) {
  for (const [field, pattern] of FIELD_MATCHERS) {
    if (pattern.test(lower)) return field;
  }
  return '';
}

export function classifyV2Error(input) {
  if (!input || typeof input !== 'object') return {kind: '', field: ''};
  const status = typeof input.status === 'number' ? input.status : 0;
  const code = typeof input.code === 'string' ? input.code.trim().toLowerCase() : '';
  const message = typeof input.message === 'string' ? input.message.trim() : '';
  const lower = message.toLowerCase();
  const field = detectField(lower);

  if (status === 404 || code === 'not_found') return {kind: 'notFound', field};
  if (status === 409 || code === 'conflict') return {kind: 'conflict', field};
  if (
    /another engagement|belongs to another|unknown (asset|artifact|segment|run|node|credential|loot|finding|evidence)|references? (an )?unknown/.test(
      lower,
    )
  ) {
    return {kind: 'invalidReference', field};
  }
  if (/metadata(?:_json)?/.test(lower) && /(json|object)/.test(lower)) {
    return {kind: 'validationMetadataJson', field: field || 'metadata_json'};
  }
  if (/secret[_ ]kind/.test(lower)) return {kind: 'validationSecretKindRequired', field};
  if (/\bsecret is required\b|\bsecret must not be empty\b/.test(lower)) {
    return {kind: 'validationSecretRequired', field};
  }
  if (/confidence/.test(lower) && /(outside|between|must)/.test(lower)) {
    return {kind: 'validationConfidence', field: field || 'confidence'};
  }
  if (/rfc3339|valid_until|first_seen|last_seen/.test(lower)) {
    return {kind: 'validationTimestamp', field};
  }
  if (/exceeds .*bytes|exceeds size limit|too long|exceeds \d+ characters/.test(lower)) {
    return {kind: 'validationTooLarge', field};
  }
  if (/must be a json array|not a json array|must be an array/.test(lower)) {
    return {kind: 'validationJsonArray', field};
  }
  if (/must be a json object|not a json object|must be an object/.test(lower)) {
    return {kind: 'validationJsonObject', field};
  }
  if (/valid json|invalid json|unexpected trailing json|json syntax|json input/.test(lower)) {
    return {kind: 'validationJson', field};
  }
  if (/step[-_ ]up class|step_up_classes/.test(lower)) {
    return {kind: 'validationStepUpClasses', field: field || 'step_up_classes'};
  }
  if (/allowed_capabilities|unknown capability|duplicate capability/.test(lower)) {
    return {kind: 'validationCapabilities', field: field || 'allowed_capabilities'};
  }
  if (/campaign_rules|campaign rule|duplicate rule/.test(lower)) {
    return {kind: 'validationCampaignRules', field: field || 'campaign_rules'};
  }
  if (/\bcaps\b|caps_json/.test(lower)) {
    return {kind: 'validationCaps', field: field || 'caps'};
  }
  if (/unknown .*kind|invalid .*kind|kind is required/.test(lower)) {
    return {kind: 'validationKind', field};
  }
  if (/unknown segment zone|unknown segment profile/.test(lower)) {
    return {kind: 'validationKind', field};
  }
  if (/\b(title|name) (is required|must not be empty|must be)/.test(lower)) {
    return {kind: 'validationName', field};
  }
  if (/\bcidr\b/.test(lower) && /invalid|must|required/.test(lower)) {
    return {kind: 'validationCidr', field};
  }
  if (/\bip\b/.test(lower) && /invalid|must/.test(lower)) {
    return {kind: 'validationIp', field};
  }
  if (/engagement_id is required/.test(lower)) {
    return {kind: 'engagementRequired', field: field || 'engagement_id'};
  }
  return {kind: '', field};
}
