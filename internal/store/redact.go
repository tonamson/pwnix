package store

import (
	"bytes"
	"encoding/json"
	"strings"

	"pwnix/internal/domain"
)

// StringRedactor is the minimal redaction surface used by the store. It is an
// interface so store does not import vault (vault imports store); *vault.Redactor
// satisfies it. The shared redactor is concurrency-safe and may gain exact
// operator secrets after SetRedactor is called.
type StringRedactor interface {
	RedactString(string) string
}

// storeRedactionMarker mirrors vault.RedactionMarker without creating an
// import cycle.
const storeRedactionMarker = "[REDACTED]"

// SetRedactor installs the operator redactor used as a defensive redaction
// floor for campaign rows and audit events. A nil redactor disables the floor.
func (s *Store) SetRedactor(r StringRedactor) {
	if s == nil {
		return
	}
	s.redactorMu.Lock()
	s.redactor = r
	s.redactorMu.Unlock()
}

func (s *Store) currentRedactor() StringRedactor {
	if s == nil {
		return nil
	}
	s.redactorMu.RLock()
	r := s.redactor
	s.redactorMu.RUnlock()
	return r
}

// redactString redacts one user-controlled string when a redactor is set.
func (s *Store) redactString(raw string) string {
	if raw == "" {
		return raw
	}
	r := s.currentRedactor()
	if r == nil {
		return raw
	}
	return r.RedactString(raw)
}

// redactJSONDocument redacts string values (and sensitive keys) in a JSON
// document while keeping it valid JSON. When nothing changes it returns raw
// byte-for-byte so canonical JSON hashes stay stable.
func (s *Store) redactJSONDocument(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	r := s.currentRedactor()
	if r == nil {
		return raw
	}
	trimmed := strings.TrimSpace(raw)
	if !json.Valid([]byte(trimmed)) {
		return r.RedactString(raw)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return r.RedactString(raw)
	}
	redacted, changed := redactStoreJSONValue(value, r)
	if !changed {
		return raw
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redacted); err != nil {
		return r.RedactString(raw)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func storeSensitiveJSONKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	k = strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(k)
	switch k {
	case "password", "passwd", "pwd", "secret", "token", "apikey", "privatekey",
		"passphrase", "secretkey", "clientsecret", "accesstoken", "refreshtoken",
		"idtoken", "authtoken", "cookie", "setcookie", "authorization", "bearer":
		return true
	}
	return false
}

func redactStoreJSONValue(value any, r StringRedactor) (any, bool) {
	switch v := value.(type) {
	case string:
		out := r.RedactString(v)
		return out, out != v
	case []any:
		changed := false
		for i := range v {
			item, ch := redactStoreJSONValue(v[i], r)
			if ch {
				v[i] = item
				changed = true
			}
		}
		return v, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(v))
		for key, item := range v {
			safeKey := r.RedactString(key)
			if safeKey != key {
				changed = true
				if strings.TrimSpace(safeKey) == "" {
					safeKey = "_"
				}
			}
			var safeItem any
			if storeSensitiveJSONKey(key) {
				if s, ok := item.(string); !ok || s != storeRedactionMarker {
					safeItem = storeRedactionMarker
					changed = true
				} else {
					safeItem = s
				}
			} else {
				var ch bool
				safeItem, ch = redactStoreJSONValue(item, r)
				if ch {
					changed = true
				}
			}
			out[safeKey] = safeItem
		}
		return out, changed
	default:
		return value, false
	}
}

func (s *Store) redactCampaignState(state domain.CampaignState) domain.CampaignState {
	state.ConvergenceJSON = s.redactJSONDocument(state.ConvergenceJSON)
	state.WaiverJSON = s.redactJSONDocument(state.WaiverJSON)
	return state
}

func (s *Store) redactCampaignBrief(brief domain.CampaignBrief) domain.CampaignBrief {
	brief.BriefJSON = s.redactJSONDocument(brief.BriefJSON)
	brief.ScopeJSON = s.redactJSONDocument(brief.ScopeJSON)
	brief.ImpactGoalsJSON = s.redactJSONDocument(brief.ImpactGoalsJSON)
	brief.ConfirmationText = s.redactString(brief.ConfirmationText)
	brief.CreatedBy = s.redactString(brief.CreatedBy)
	brief.ApprovedBy = s.redactString(brief.ApprovedBy)
	return brief
}

func (s *Store) redactCampaignPlan(plan domain.CampaignPlan) domain.CampaignPlan {
	plan.PlanJSON = s.redactJSONDocument(plan.PlanJSON)
	plan.ReasonJSON = s.redactJSONDocument(plan.ReasonJSON)
	plan.ApprovedBy = s.redactString(plan.ApprovedBy)
	return plan
}

func (s *Store) redactCampaignCoverageItem(item domain.CampaignCoverageItem) domain.CampaignCoverageItem {
	item.DedupeKey = s.redactString(item.DedupeKey)
	item.Title = s.redactString(item.Title)
	item.Source = s.redactString(item.Source)
	item.Reason = s.redactString(item.Reason)
	item.EvidenceRefsJSON = s.redactJSONDocument(item.EvidenceRefsJSON)
	item.FindingIDsJSON = s.redactJSONDocument(item.FindingIDsJSON)
	item.MetadataJSON = s.redactJSONDocument(item.MetadataJSON)
	return item
}

func (s *Store) redactCampaignLab(lab domain.CampaignLab) domain.CampaignLab {
	lab.SpecJSON = s.redactJSONDocument(lab.SpecJSON)
	lab.CredentialsRefsJSON = s.redactJSONDocument(lab.CredentialsRefsJSON)
	lab.RuntimeRefsJSON = s.redactJSONDocument(lab.RuntimeRefsJSON)
	lab.EvidenceRefsJSON = s.redactJSONDocument(lab.EvidenceRefsJSON)
	return lab
}

func (s *Store) redactCampaignTrigger(trig domain.CampaignTrigger) domain.CampaignTrigger {
	trig.DedupeKey = s.redactString(trig.DedupeKey)
	trig.PayloadRedactedJSON = s.redactJSONDocument(trig.PayloadRedactedJSON)
	trig.NotifyError = s.redactString(trig.NotifyError)
	return trig
}

func (s *Store) redactCampaignScopeProposal(proposal domain.CampaignScopeProposal) domain.CampaignScopeProposal {
	proposal.DeltaJSON = s.redactJSONDocument(proposal.DeltaJSON)
	proposal.AttestationText = s.redactString(proposal.AttestationText)
	proposal.ApprovedBy = s.redactString(proposal.ApprovedBy)
	return proposal
}
