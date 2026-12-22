package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// U4 safe worker read tool names. These are read-only, engagement-scoped
// metadata reads: they never return raw report/PoC content, artifacts or
// evidence and never mutate state.
const (
	ToolReportStatus     = "report_status"
	ToolPOCPackageStatus = "poc_package_status"
)

const (
	u4ReadMaxLimit   = 20
	u4ReadDefaultLim = 10
	u4ReadMaxArgs    = 4096

	u4ReportStatusSchema     = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"report_run_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"run_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"limit":{"type":"integer","minimum":1,"maximum":20}}}`
	u4POCPackageStatusSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"anyOf":[{"required":["package_id"]},{"required":["poc_id"]},{"required":["finding_id"]}],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"package_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"poc_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"finding_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"limit":{"type":"integer","minimum":1,"maximum":20}}}`
)

type reportStatusArgs struct {
	EngagementID string `json:"engagement_id"`
	ReportRunID  string `json:"report_run_id,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

type pocPackageStatusArgs struct {
	EngagementID string `json:"engagement_id"`
	PackageID    string `json:"package_id,omitempty"`
	POCID        string `json:"poc_id,omitempty"`
	FindingID    string `json:"finding_id,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

type reportStatusView struct {
	ReportRunID         string `json:"report_run_id"`
	EngagementID        string `json:"engagement_id"`
	RunID               string `json:"run_id"`
	Profile             string `json:"profile"`
	Language            string `json:"language"`
	Status              string `json:"status"`
	InputHash           string `json:"input_hash"`
	HasDocumentArtifact bool   `json:"has_document_artifact"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

type reportStatusResponse struct {
	Trust        string             `json:"trust"`
	EngagementID string             `json:"engagement_id"`
	Reports      []reportStatusView `json:"reports"`
	Count        int                `json:"count"`
}

type pocPackageStatusView struct {
	PackageID          string `json:"package_id"`
	FindingID          string `json:"finding_id"`
	POCID              string `json:"poc_id"`
	Status             string `json:"status"`
	ManifestSHA256     string `json:"manifest_sha256"`
	Entrypoint         string `json:"entrypoint"`
	Language           string `json:"language"`
	HasPackageArtifact bool   `json:"has_package_artifact"`
	CreatedAt          string `json:"created_at"`
	UpdatedAt          string `json:"updated_at"`
}

type pocPackageStatusResponse struct {
	Trust        string                 `json:"trust"`
	EngagementID string                 `json:"engagement_id"`
	Packages     []pocPackageStatusView `json:"packages"`
	Count        int                    `json:"count"`
}

func decodeU4ReadArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("arguments are required")
	}
	if len(trimmed) > u4ReadMaxArgs {
		return errors.New("arguments exceed 4KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return err
	}
	return nil
}

func validateU4ReadID(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if !validListAvailableEngagementID(value) {
		return fmt.Errorf("%s is invalid", field)
	}
	return nil
}

func validateU4Limit(limit int) (int, error) {
	if limit == 0 {
		return u4ReadDefaultLim, nil
	}
	if limit < 1 || limit > u4ReadMaxLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", u4ReadMaxLimit)
	}
	return limit, nil
}

func validateReportStatusArgs(raw json.RawMessage) (json.RawMessage, error) {
	var args reportStatusArgs
	if err := decodeU4ReadArgs(raw, &args); err != nil {
		return nil, fmt.Errorf("report_status args: %w", err)
	}
	if err := validateU4ReadID("engagement_id", args.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateU4ReadID("report_run_id", args.ReportRunID, false); err != nil {
		return nil, err
	}
	if err := validateU4ReadID("run_id", args.RunID, false); err != nil {
		return nil, err
	}
	if args.ReportRunID != "" && args.RunID != "" {
		return nil, errors.New("provide either report_run_id or run_id, not both")
	}
	limit, err := validateU4Limit(args.Limit)
	if err != nil {
		return nil, err
	}
	args.Limit = limit
	return json.Marshal(args)
}

func validatePOCPackageStatusArgs(raw json.RawMessage) (json.RawMessage, error) {
	var args pocPackageStatusArgs
	if err := decodeU4ReadArgs(raw, &args); err != nil {
		return nil, fmt.Errorf("poc_package_status args: %w", err)
	}
	if err := validateU4ReadID("engagement_id", args.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateU4ReadID("package_id", args.PackageID, false); err != nil {
		return nil, err
	}
	if err := validateU4ReadID("poc_id", args.POCID, false); err != nil {
		return nil, err
	}
	if err := validateU4ReadID("finding_id", args.FindingID, false); err != nil {
		return nil, err
	}
	selectors := 0
	for _, value := range []string{args.PackageID, args.POCID, args.FindingID} {
		if value != "" {
			selectors++
		}
	}
	if selectors != 1 {
		return nil, errors.New("provide exactly one of package_id, poc_id or finding_id")
	}
	limit, err := validateU4Limit(args.Limit)
	if err != nil {
		return nil, err
	}
	args.Limit = limit
	return json.Marshal(args)
}

func sanitizeU4ReadArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	return append(json.RawMessage(nil), canonical...), nil
}

func u4ReadPolicyMeta(name string) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             name,
		Class:            policy.ClassInternal,
		Risk:             "low",
		RequiresApproval: false,
		NetworkMode:      "local",
		ApprovalClass:    "recon",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "recon"},
	}, nil
}

func reportStatusSpec() InternalToolSpec {
	return InternalToolSpec{
		Name:              ToolReportStatus,
		Description:       "Read bounded, engagement-scoped U4 report run metadata status (profile, language, status, input hash, document presence). Read-only local control-plane tool; no raw report/artifact/evidence content and no secrets.",
		Roles:             []string{"reporter"},
		AllowedRoles:      []string{"reporter"},
		Schema:            json.RawMessage(u4ReportStatusSchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return u4ReadPolicyMeta(ToolReportStatus)
		},
		Validate: validateReportStatusArgs,
		Sanitize: sanitizeU4ReadArgs,
		Execute:  executeReportStatusTool,
	}
}

func pocPackageStatusSpec() InternalToolSpec {
	return InternalToolSpec{
		Name:              ToolPOCPackageStatus,
		Description:       "Read bounded, engagement-scoped U4 PoC package metadata status (finding/poc ids, status, manifest hash, entrypoint, language, artifact presence). Read-only local control-plane tool; no raw PoC/artifact/evidence content and no secrets.",
		Roles:             []string{"exploit", "verifier", "reporter"},
		AllowedRoles:      []string{"exploit", "verifier", "reporter"},
		Schema:            json.RawMessage(u4POCPackageStatusSchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return u4ReadPolicyMeta(ToolPOCPackageStatus)
		},
		Validate: validatePOCPackageStatusArgs,
		Sanitize: sanitizeU4ReadArgs,
		Execute:  executePOCPackageStatusTool,
	}
}

func init() {
	for _, spec := range []InternalToolSpec{reportStatusSpec(), pocPackageStatusSpec()} {
		if err := RegisterInternalTool(spec); err != nil {
			panic(fmt.Sprintf("engine: register %s internal tool: %v", spec.Name, err))
		}
	}
}

func requireU4ReadEngine(ctx context.Context, name string) (*Engine, error) {
	eng := internalToolEngine(ctx)
	if eng == nil || eng.Store == nil {
		return nil, fmt.Errorf("engine: %s requires an engine store", name)
	}
	return eng, nil
}

func authorizeU4ReadEngagement(ctx context.Context, eng *Engine, toolName, requestEngagement, argsEngagement string) error {
	if requestEngagement == "" || argsEngagement != requestEngagement {
		return fmt.Errorf("%s: engagement_id does not match request engagement", toolName)
	}
	engagement, err := eng.Store.GetEngagement(ctx, argsEngagement)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%s: engagement not found", toolName)
	}
	if err != nil {
		return fmt.Errorf("%s: load engagement: %w", toolName, err)
	}
	if !engagement.Authorized(eng.now()) {
		return fmt.Errorf("%s: engagement is not active or is outside its authorized validity window", toolName)
	}
	return nil
}

func safeU4ReadString(value string) string {
	value = strings.ToValidUTF8(value, "")
	value = inteltools.RedactText(value)
	return truncateRunes(strings.TrimSpace(value), 256)
}

func reportStatusViewOf(row domain.ReportRun) reportStatusView {
	return reportStatusView{
		ReportRunID:         safeU4ReadString(row.ID),
		EngagementID:        safeU4ReadString(row.EngagementID),
		RunID:               safeU4ReadString(row.RunID),
		Profile:             string(row.Profile),
		Language:            string(row.Language),
		Status:              string(row.Status),
		InputHash:           safeU4ReadString(row.InputHash),
		HasDocumentArtifact: strings.TrimSpace(row.ArtifactID) != "",
		CreatedAt:           row.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		UpdatedAt:           row.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
}

func pocPackageStatusViewOf(row domain.POCPackage) pocPackageStatusView {
	return pocPackageStatusView{
		PackageID:          safeU4ReadString(row.ID),
		FindingID:          safeU4ReadString(row.FindingID),
		POCID:              safeU4ReadString(row.POCID),
		Status:             string(row.Status),
		ManifestSHA256:     safeU4ReadString(row.ManifestSHA256),
		Entrypoint:         safeU4ReadString(row.Entrypoint),
		Language:           safeU4ReadString(row.Language),
		HasPackageArtifact: strings.TrimSpace(row.PackageArtifactID) != "",
		CreatedAt:          row.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		UpdatedAt:          row.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
}

func executeReportStatusTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requireU4ReadEngine(ctx, ToolReportStatus)
	if err != nil {
		return InternalToolResult{}, err
	}
	canonical, err := validateReportStatusArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, err
	}
	var args reportStatusArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("report_status: decode args: %w", err)
	}
	if err := authorizeU4ReadEngagement(ctx, eng, ToolReportStatus, strings.TrimSpace(req.EngagementID), args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}
	var rows []domain.ReportRun
	switch {
	case args.ReportRunID != "":
		row, err := eng.Store.GetReportRun(ctx, args.ReportRunID)
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, errors.New("report_status: report run not found")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("report_status: load report run: %w", err)
		}
		if row.EngagementID != args.EngagementID {
			return InternalToolResult{}, fmt.Errorf("report_status: report run %q does not belong to engagement %q", args.ReportRunID, args.EngagementID)
		}
		rows = []domain.ReportRun{*row}
	case args.RunID != "":
		run, err := eng.Store.GetRun(ctx, args.RunID)
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, errors.New("report_status: run not found")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("report_status: load run: %w", err)
		}
		if run.EngagementID != args.EngagementID {
			return InternalToolResult{}, fmt.Errorf("report_status: run %q does not belong to engagement %q", args.RunID, args.EngagementID)
		}
		all, err := eng.Store.ListReportRunsByRun(ctx, args.RunID)
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("report_status: list report runs: %w", err)
		}
		for _, row := range all {
			if row.EngagementID == args.EngagementID {
				rows = append(rows, row)
			}
		}
	default:
		all, err := eng.Store.ListReportRunsByEngagement(ctx, args.EngagementID)
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("report_status: list report runs: %w", err)
		}
		rows = all
	}
	if len(rows) > args.Limit {
		rows = rows[:args.Limit]
	}
	response := reportStatusResponse{
		Trust:        "untrusted",
		EngagementID: args.EngagementID,
		Reports:      make([]reportStatusView, 0, len(rows)),
		Count:        len(rows),
	}
	for _, row := range rows {
		response.Reports = append(response.Reports, reportStatusViewOf(row))
	}
	output, err := json.Marshal(response)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("report_status: encode result: %w", err)
	}
	if len(output) > maxInternalToolOutputBytes {
		return InternalToolResult{}, errors.New("report_status: bounded response exceeds output cap")
	}
	return InternalToolResult{Output: string(output)}, nil
}

func executePOCPackageStatusTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	eng, err := requireU4ReadEngine(ctx, ToolPOCPackageStatus)
	if err != nil {
		return InternalToolResult{}, err
	}
	canonical, err := validatePOCPackageStatusArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, err
	}
	var args pocPackageStatusArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("poc_package_status: decode args: %w", err)
	}
	if err := authorizeU4ReadEngagement(ctx, eng, ToolPOCPackageStatus, strings.TrimSpace(req.EngagementID), args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}
	var packages []domain.POCPackage
	switch {
	case args.PackageID != "":
		pkg, err := eng.Store.GetPOCPackage(ctx, args.PackageID)
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, errors.New("poc_package_status: poc package not found")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: load poc package: %w", err)
		}
		finding, err := eng.Store.GetFinding(ctx, pkg.FindingID)
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, errors.New("poc_package_status: poc package finding not found")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: load finding: %w", err)
		}
		if finding.EngagementID != args.EngagementID {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: poc package %q does not belong to engagement %q", pkg.ID, args.EngagementID)
		}
		pocRow, err := eng.Store.GetPOC(ctx, pkg.POCID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && pocRow.FindingID != finding.ID) {
			return InternalToolResult{}, errors.New("poc_package_status: poc package binding is invalid")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: load poc: %w", err)
		}
		packages = []domain.POCPackage{*pkg}
	case args.POCID != "":
		pocRow, err := eng.Store.GetPOC(ctx, args.POCID)
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, errors.New("poc_package_status: poc not found")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: load poc: %w", err)
		}
		finding, err := eng.Store.GetFinding(ctx, pocRow.FindingID)
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, errors.New("poc_package_status: poc finding not found")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: load finding: %w", err)
		}
		if finding.EngagementID != args.EngagementID {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: poc %q does not belong to engagement %q", pocRow.ID, args.EngagementID)
		}
		pkg, err := eng.Store.GetLatestPOCPackageByPOC(ctx, pocRow.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: load poc package: %w", err)
		}
		if err == nil {
			if pkg.FindingID != finding.ID {
				return InternalToolResult{}, fmt.Errorf("poc_package_status: poc package %q does not match finding %q", pkg.ID, finding.ID)
			}
			packages = []domain.POCPackage{*pkg}
		}
	default:
		finding, err := eng.Store.GetFinding(ctx, args.FindingID)
		if errors.Is(err, store.ErrNotFound) {
			return InternalToolResult{}, errors.New("poc_package_status: finding not found")
		}
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: load finding: %w", err)
		}
		if finding.EngagementID != args.EngagementID {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: finding %q does not belong to engagement %q", finding.ID, args.EngagementID)
		}
		all, err := eng.Store.ListPOCPackagesByFinding(ctx, finding.ID)
		if err != nil {
			return InternalToolResult{}, fmt.Errorf("poc_package_status: list poc packages: %w", err)
		}
		packages = all
	}
	if len(packages) > args.Limit {
		packages = packages[:args.Limit]
	}
	response := pocPackageStatusResponse{
		Trust:        "untrusted",
		EngagementID: args.EngagementID,
		Packages:     make([]pocPackageStatusView, 0, len(packages)),
		Count:        len(packages),
	}
	for _, pkg := range packages {
		response.Packages = append(response.Packages, pocPackageStatusViewOf(pkg))
	}
	output, err := json.Marshal(response)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("poc_package_status: encode result: %w", err)
	}
	if len(output) > maxInternalToolOutputBytes {
		return InternalToolResult{}, errors.New("poc_package_status: bounded response exceeds output cap")
	}
	return InternalToolResult{Output: string(output)}, nil
}
