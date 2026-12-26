package initialaccess

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// PhishingRequest is one assigned-target phishing simulation request.
type PhishingRequest struct {
	EngagementID      string
	RunID             string
	NodeID            string
	TargetID          string
	SMTPServiceRef    string
	LandingServiceRef string
	CaptureServiceRef string
	Campaign          string
	RecipientRef      string
	DemoUserRef       string
	MaxAttempts       int
	Timeout           time.Duration
	ApprovalID        string
	ApprovalHash      string
}

// PhishingResult is the bounded outcome of a phishing simulation.
type PhishingResult struct {
	Status          string
	MarkerName      string
	MessageCount    int
	CaptureAttempts int
	DemoUserMatches int
	ApprovalID      string
}

func sanitizeMarkerPart(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() == 24 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}

// ExecutePhishing runs one assigned-target phishing simulation with inert
// markers only. It pins each assigned service endpoint, binds single-use
// approval, sends only to the resolved recipient, fetches only the assigned
// landing path and reads bounded capture records without persisting passwords.
func (s *Service) ExecutePhishing(ctx context.Context, req PhishingRequest) (PhishingResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Approvals == nil || s.Targets == nil {
		return PhishingResult{}, errors.New("initialaccess: service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.SMTPServiceRef = strings.TrimSpace(req.SMTPServiceRef)
	req.LandingServiceRef = strings.TrimSpace(req.LandingServiceRef)
	req.CaptureServiceRef = strings.TrimSpace(req.CaptureServiceRef)
	req.Campaign = strings.TrimSpace(req.Campaign)
	req.RecipientRef = strings.TrimSpace(req.RecipientRef)
	req.DemoUserRef = strings.TrimSpace(req.DemoUserRef)
	for field, value := range map[string]string{
		"engagement_id": req.EngagementID, "run_id": req.RunID, "target_id": req.TargetID,
	} {
		if err := validateID(field, value); err != nil {
			return PhishingResult{}, err
		}
	}
	if req.NodeID != "" {
		if err := validateID("node_id", req.NodeID); err != nil {
			return PhishingResult{}, err
		}
	}
	switch req.Campaign {
	case "attachment_marker", "link_marker", "credential_capture":
	default:
		return PhishingResult{}, fmt.Errorf("initialaccess: unsupported campaign %q", req.Campaign)
	}
	maxAttempts := req.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = 1
	}
	if maxAttempts < 1 || maxAttempts > 3 {
		return PhishingResult{}, errors.New("initialaccess: max_attempts must be between 1 and 3")
	}
	timeout := req.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	if timeout < time.Second || timeout > 60*time.Second {
		return PhishingResult{}, errors.New("initialaccess: timeout must be between 1s and 60s")
	}

	resolved, err := s.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return PhishingResult{}, err
	}
	if err := RequireAssignedTarget(resolved); err != nil {
		return PhishingResult{}, err
	}
	smtpSvc, err := ValidateService(resolved.Target, req.SMTPServiceRef, "smtp")
	if err != nil {
		return PhishingResult{}, fmt.Errorf("%w: %v", ErrPhishingServiceUnavailable, err)
	}
	landingSvc, err := ValidateService(resolved.Target, req.LandingServiceRef, "http_landing")
	if err != nil {
		return PhishingResult{}, fmt.Errorf("%w: %v", ErrPhishingServiceUnavailable, err)
	}
	rec, err := ValidateRecipient(resolved.Target, req.RecipientRef)
	if err != nil {
		return PhishingResult{}, err
	}
	if len(smtpSvc.RecipientRefs) > 0 {
		bound := false
		for _, r := range smtpSvc.RecipientRefs {
			if r == req.RecipientRef {
				bound = true
				break
			}
		}
		if !bound {
			return PhishingResult{}, fmt.Errorf("%w: recipient %q is not bound to smtp service", ErrRecipientInvalid, req.RecipientRef)
		}
	}
	var duRef string
	if req.Campaign == "credential_capture" {
		if req.CaptureServiceRef == "" {
			return PhishingResult{}, fmt.Errorf("%w: capture_service_ref is required for credential_capture", ErrPhishingServiceUnavailable)
		}
		if req.DemoUserRef == "" {
			return PhishingResult{}, fmt.Errorf("%w: demo_user_ref is required for credential_capture", ErrDemoUserInvalid)
		}
	}
	var duUsername string
	if req.DemoUserRef != "" {
		du, err := ValidateDemoUser(resolved.Target, req.DemoUserRef)
		if err != nil {
			return PhishingResult{}, err
		}
		duUsername = du.Username
		duRef = du.Ref
	}
	var captureSvcID string
	if req.CaptureServiceRef != "" {
		captureSvc, err := ValidateService(resolved.Target, req.CaptureServiceRef, "http_capture")
		if err != nil {
			return PhishingResult{}, fmt.Errorf("%w: %v", ErrPhishingServiceUnavailable, err)
		}
		captureSvcID = captureSvc.ID
		if req.DemoUserRef != "" && len(captureSvc.DemoUserRefs) > 0 {
			bound := false
			for _, r := range captureSvc.DemoUserRefs {
				if r == req.DemoUserRef {
					bound = true
					break
				}
			}
			if !bound {
				return PhishingResult{}, fmt.Errorf("%w: demo user %q is not bound to capture service", ErrDemoUserInvalid, req.DemoUserRef)
			}
		}
	}

	// Pin each assigned service endpoint before approval/side effects.
	_, smtpEP, err := s.Targets.Service(ctx, resolved, smtpSvc.ID)
	if err != nil {
		return PhishingResult{}, err
	}
	_, landingEP, err := s.Targets.Service(ctx, resolved, landingSvc.ID)
	if err != nil {
		return PhishingResult{}, err
	}
	var captureEndpoint domain.AssignedTargetEndpoint
	if captureSvcID != "" {
		_, ep, err := s.Targets.Service(ctx, resolved, captureSvcID)
		if err != nil {
			return PhishingResult{}, err
		}
		captureEndpoint = ep
	}

	marker := "rt-initial-access-" + sanitizeMarkerPart(req.Campaign) + "-" + sanitizeMarkerPart(req.RunID)
	payload := approvalPayload{
		ApprovalClass: "initial_access", EngagementID: req.EngagementID, TargetID: req.TargetID,
		Action: "phishing_simulate",
		Params: map[string]any{
			"smtp_service_ref": req.SMTPServiceRef, "landing_service_ref": req.LandingServiceRef,
			"capture_service_ref": captureSvcID, "campaign": req.Campaign,
			"recipient_ref": req.RecipientRef, "demo_user_ref": duRef,
			"max_attempts": maxAttempts, "timeout_s": int(timeout / time.Second),
			"marker_name": marker,
		},
	}
	hash, err := approvalHashFor(payload)
	if err != nil {
		return PhishingResult{}, err
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		created, err := s.requestApproval(ctx, req.EngagementID, req.RunID, req.NodeID, req.TargetID,
			"phishing_simulate: inert marker phishing simulation against assigned services", payload, hash)
		if err != nil {
			return PhishingResult{}, fmt.Errorf("initialaccess: create approval: %w", err)
		}
		return PhishingResult{}, &StepUpRequiredError{ApprovalID: created.ID, ApprovalHash: hash, Approval: created}
	}
	consumed, err := s.validateAndConsume(ctx, req.EngagementID, req.RunID, "phishing_simulate", approvalID, req.ApprovalHash, hash)
	if err != nil {
		return PhishingResult{}, err
	}
	if s.Phishing == nil {
		return PhishingResult{}, fmt.Errorf("%w: phishing transport is not configured", ErrPhishingServiceUnavailable)
	}

	msg := SMTPMessage{
		RecipientRef: rec.Ref, Recipient: rec.Address,
		Subject:    "Authorized security verification marker " + marker,
		Body:       "This is an inert security-testing marker (" + marker + "). No executable code is attached.",
		MarkerName: marker, Campaign: req.Campaign,
	}
	sent := 0
	var sendErr error
	for i := 0; i < maxAttempts; i++ {
		if i > 0 {
			s.sleep(time.Second)
		}
		if err := s.Phishing.SendSMTP(ctx, smtpEP, msg); err != nil {
			sendErr = err
			continue
		}
		sent++
		break
	}
	if sent == 0 {
		return PhishingResult{}, fmt.Errorf("%w: send failed: %v", ErrPhishingServiceUnavailable, sendErr)
	}
	landingPath := landingSvc.LandingPath
	if landingPath == "" {
		landingPath = "/"
	}
	status, landingBody, err := s.Phishing.FetchLanding(ctx, landingEP, landingPath)
	if err != nil {
		return PhishingResult{}, fmt.Errorf("%w: landing fetch failed: %v", ErrPhishingServiceUnavailable, err)
	}
	_ = landingBody
	_ = status
	attempts, matches := 0, 0
	if req.Campaign == "credential_capture" {
		capturePath := "/capture"
		for _, svc := range resolved.Target.Services {
			if svc.ID == captureSvcID && svc.CapturePath != "" {
				capturePath = svc.CapturePath
			}
		}
		log, err := s.Phishing.ReadCaptureLog(ctx, captureEndpoint, capturePath)
		if err != nil {
			return PhishingResult{}, fmt.Errorf("%w: capture log failed: %v", ErrPhishingServiceUnavailable, err)
		}
		if len(log) > 1000 {
			log = log[:1000]
		}
		attempts = len(log)
		for _, a := range log {
			if a.Matched || (duUsername != "" && a.Username == duUsername) {
				matches++
			}
		}
	}
	result := PhishingResult{
		Status: "simulated", MarkerName: marker, MessageCount: sent,
		CaptureAttempts: attempts, DemoUserMatches: matches, ApprovalID: consumed.ID,
	}
	if err := s.appendEvent(ctx, req.EngagementID, req.RunID, req.NodeID, "initial_access_phishing", map[string]any{
		"target_id": req.TargetID, "campaign": req.Campaign, "recipient_ref": req.RecipientRef,
		"demo_user_ref": duRef, "message_count": sent, "marker_name": marker,
		"capture_attempts": attempts, "demo_user_matches": matches,
		"status": result.Status, "approval_id": consumed.ID,
	}); err != nil {
		return PhishingResult{}, err
	}
	return result, nil
}
