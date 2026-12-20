package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/iaplab"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

type iapFixtureView struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	Name         string    `json:"name"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (s *Server) iapFixtureViewFrom(f domain.IAPFixture) iapFixtureView {
	return iapFixtureView{
		ID: f.ID, EngagementID: f.EngagementID, Name: s.v4RedactString(f.Name),
		Status: string(f.Status), CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt,
	}
}

func (s *Server) listIAPFixtures(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engagementID != "" {
		if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
			writeV4Err(w, err, "engagement not found")
			return
		}
		rows, err := s.deps.Store.ListIAPFixtures(r.Context(), engagementID)
		if err != nil {
			writeV4Err(w, err, "IAP fixtures not found")
			return
		}
		out := make([]iapFixtureView, 0, len(rows))
		for _, row := range rows {
			out = append(out, s.iapFixtureViewFrom(row))
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": out})
		return
	}
	engagements, err := s.deps.Store.ListEngagements(r.Context())
	if err != nil {
		writeV4Err(w, err, "IAP fixtures not found")
		return
	}
	out := []iapFixtureView{}
	for _, eng := range engagements {
		rows, lerr := s.deps.Store.ListIAPFixtures(r.Context(), eng.ID)
		if lerr != nil {
			writeV4Err(w, lerr, "IAP fixtures not found")
			return
		}
		for _, row := range rows {
			out = append(out, s.iapFixtureViewFrom(row))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getIAPFixtureLedger(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	fixture, err := s.deps.Store.GetIAPFixture(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "IAP fixture not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
	if len(accountID) > 128 || strings.ContainsAny(accountID, "\x00\r\n") {
		writeError(w, http.StatusBadRequest, "bad_request", "account_id is invalid")
		return
	}
	ledger, err := s.deps.Store.ListIAPLedgerEntries(r.Context(), fixture.ID, accountID)
	if err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	catalog, err := s.deps.Store.ListIAPSKUs(r.Context(), fixture.ID)
	if err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	orders, err := s.deps.Store.ListIAPOrders(r.Context(), fixture.ID, accountID)
	if err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	receipts, err := s.deps.Store.ListIAPReceipts(r.Context(), fixture.ID)
	if err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	red := s.v4Redactor()
	ledgerOut := make([]domain.IAPLedgerEntry, 0, len(ledger))
	for _, entry := range ledger {
		entry.Reason = red.RedactString(entry.Reason)
		entry.AccountID = red.RedactString(entry.AccountID)
		ledgerOut = append(ledgerOut, entry)
	}
	catalogOut := make([]domain.IAPSKU, 0, len(catalog))
	for _, sku := range catalog {
		sku.MetadataJSON = red.RedactString(sku.MetadataJSON)
		sku.SKU = red.RedactString(sku.SKU)
		catalogOut = append(catalogOut, sku)
	}
	ordersOut := make([]domain.IAPOrder, 0, len(orders))
	for _, order := range orders {
		order.AccountID = red.RedactString(order.AccountID)
		order.SKU = red.RedactString(order.SKU)
		ordersOut = append(ordersOut, order)
	}
	receiptsOut := make([]domain.IAPReceipt, 0, len(receipts))
	for _, receipt := range receipts {
		if accountID != "" && receipt.AccountID != accountID {
			continue
		}
		receipt.AccountID = red.RedactString(receipt.AccountID)
		receipt.SKU = red.RedactString(receipt.SKU)
		receiptsOut = append(receiptsOut, receipt)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"fixture":    s.iapFixtureViewFrom(*fixture),
		"account_id": accountID,
		"ledger":     ledgerOut,
		"catalog":    catalogOut,
		"orders":     ordersOut,
		"receipts":   receiptsOut,
	})
}

func proposedIAPResetApproval(raw, fixtureID string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" || strings.TrimSpace(fixtureID) == "" {
		return false
	}
	var proposed map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&proposed); err != nil || proposed == nil {
		return false
	}
	classFound := false
	for _, field := range []string{"approval_class", "approvalClass", "action_class", "actionClass"} {
		rawVal, exists := proposed[field]
		if !exists {
			continue
		}
		value, ok := rawVal.(string)
		if !ok || strings.ToLower(strings.TrimSpace(value)) != "iap_replay" {
			return false
		}
		classFound = true
	}
	if !classFound {
		return false
	}
	rawTool, toolExists := proposed["tool"]
	if !toolExists {
		return false
	}
	tool, ok := rawTool.(string)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "iap_server_replay", "iap_fixture_reset", "iap_replay":
	default:
		return false
	}
	if rawAction, actionExists := proposed["action"]; actionExists {
		action, ok := rawAction.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(action)) {
		case "reset", "iap_fixture_reset", "iap_replay", "purchase", "receipt_verify", "grant":
		default:
			return false
		}
	}
	rawFixture, fixtureExists := proposed["fixture_id"]
	if !fixtureExists {
		return false
	}
	boundFixture, ok := rawFixture.(string)
	if !ok || strings.TrimSpace(boundFixture) != fixtureID || boundFixture != strings.TrimSpace(boundFixture) {
		return false
	}
	return true
}

func (s *Server) validateIAPResetApproval(ctx context.Context, engagementID, fixtureID, approvalID string) error {
	if strings.TrimSpace(approvalID) == "" {
		return platform.NewError(platform.CodeApprovalRequired, "approval_id is required")
	}
	apr, err := s.deps.Store.GetApproval(ctx, approvalID)
	if errors.Is(err, store.ErrNotFound) {
		return platform.NewError(platform.CodeApprovalRequired, "approval is not registered")
	}
	if err != nil {
		return err
	}
	if apr.EngagementID != engagementID {
		return platform.NewError(platform.CodeApprovalRequired, "approval belongs to another engagement")
	}
	if apr.ApprovalKind != domain.ApprovalKindToolInvocation {
		return platform.NewError(platform.CodeApprovalRequired, "approval kind is not tool_invocation")
	}
	if apr.Status != domain.ApprovalApproved {
		return platform.NewError(platform.CodeApprovalRequired, "approval is not approved")
	}
	if !apr.ExpiresAt.IsZero() && !s.v4Now().Before(apr.ExpiresAt.UTC()) {
		return platform.NewError(platform.CodeApprovalRequired, "approval is expired")
	}
	if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
		return platform.NewError(platform.CodeApprovalRequired, "approval was already consumed")
	}
	if !proposedIAPResetApproval(apr.ProposedActionJSON, fixtureID) {
		return platform.NewError(platform.CodeApprovalRequired, "approval is not a bound iap_replay approval for this fixture")
	}
	return nil
}

type iapFixtureResetRequest struct {
	ApprovalID string `json:"approval_id"`
}

func (s *Server) postIAPFixtureReset(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	fixture, err := s.deps.Store.GetIAPFixture(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "IAP fixture not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	engagement, err := s.deps.Store.GetEngagement(r.Context(), fixture.EngagementID)
	if err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	if !engagement.Authorized(s.v4Now()) {
		writeV4Code(w, http.StatusForbidden, platform.CodeScopeDenied)
		return
	}
	var req iapFixtureResetRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if err := s.validateIAPResetApproval(r.Context(), fixture.EngagementID, fixture.ID, approvalID); err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	if _, err := platform.RequireCapability(r.Context(), s.deps.Store, platform.CapIAPFixture); err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	if _, err := s.deps.Store.ConsumeApprovalForRef(r.Context(), approvalID, "iap_fixture_reset:"+fixture.ID, s.v4Now()); err != nil {
		if errors.Is(err, store.ErrApprovalConsumed) || errors.Is(err, store.ErrApprovalExpired) ||
			errors.Is(err, store.ErrApprovalInvalid) {
			writeV4Err(w, platform.NewError(platform.CodeApprovalRequired, "approval cannot be consumed"), "IAP fixture not found")
		} else {
			writeV4Err(w, err, "IAP fixture not found")
		}
		return
	}
	if live, ok := iaplab.LookupFixture(fixture.ID); ok {
		if live.EngagementID != fixture.EngagementID {
			writeV4Code(w, http.StatusForbidden, platform.CodeScopeDenied)
			return
		}
		if err := live.Reset(r.Context()); err != nil {
			if platform.Code(err) == "" {
				err = platform.Wrap(platform.CodeIAPFixtureUnavailable, err, "IAP fixture reset failed")
			}
			writeV4Err(w, err, "IAP fixture not found")
			return
		}
		if err := s.deps.Store.UpdateIAPFixtureStatus(r.Context(), fixture.ID, domain.IAPFixtureReady); err != nil && !errors.Is(err, store.ErrNotFound) {
			writeV4Err(w, err, "IAP fixture not found")
			return
		}
	} else {
		now := s.v4Now()
		err := s.deps.Store.WithImmediateTx(r.Context(), func(conn *sql.Conn) error {
			for _, table := range []string{"iap_ledger_entries", "iap_orders"} {
				if _, derr := conn.ExecContext(r.Context(), `DELETE FROM `+table+` WHERE fixture_id=?`, fixture.ID); derr != nil {
					return derr
				}
			}
			if _, uerr := conn.ExecContext(r.Context(),
				`UPDATE iap_receipts SET status='issued', consumed_at='' WHERE fixture_id=?`, fixture.ID); uerr != nil {
				return uerr
			}
			if _, uerr := conn.ExecContext(r.Context(),
				`UPDATE iap_fixtures SET status=?, updated_at=? WHERE id=?`,
				string(domain.IAPFixtureReady), formatAPIStoreTime(now), fixture.ID); uerr != nil {
				return uerr
			}
			return nil
		})
		if err != nil {
			writeV4Err(w, err, "IAP fixture not found")
			return
		}
	}
	updated, err := s.deps.Store.GetIAPFixture(r.Context(), fixture.ID)
	if err != nil {
		writeV4Err(w, err, "IAP fixture not found")
		return
	}
	s.recordOperatorAuditEvent(r, "iap_fixture_reset", map[string]any{
		"engagement_id": updated.EngagementID, "fixture_id": updated.ID,
		"approval_id": approvalID, "status": string(updated.Status),
	}, s.v4Now())
	writeJSON(w, http.StatusOK, map[string]any{
		"fixture": s.iapFixtureViewFrom(*updated),
		"reset":   true,
		"status":  string(updated.Status),
	})
}

func formatAPIStoreTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}
