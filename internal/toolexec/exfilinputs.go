package toolexec

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/exfil"
	"pwnix/internal/toolcatalog"
)

const (
	exfilStagedInputPath = "/work/input/staged.bin"
	exfilDNSLabelsPath   = "/work/input/dns-labels.txt"
	exfilCredentialPath  = "/run/rt-cred/cred"
)

// prepareExfilInputs binds the staged canary artifact before sandbox
// execution: only exfil_stage canary artifacts with matching manifest,
// expiry and destination/channel plan are staged read-only into /work/input.
func (e *Executor) prepareExfilInputs(ctx context.Context, argsObj map[string]any) (map[string][]byte, error) {
	stagedID, _ := argsObj["staged_artifact_id"].(string)
	destinationID, _ := argsObj["destination_id"].(string)
	action, _ := argsObj["action"].(string)
	plan, err := exfil.ResolveStagedArtifact(ctx, e.Store, e.Artifacts, stagedID, destinationID, exfil.Channel(strings.TrimSpace(action)), e.now())
	if err != nil {
		return nil, fmt.Errorf("toolexec: exfil staged artifact: %w", err)
	}
	data, rec, err := e.Artifacts.Read(ctx, plan.ArtifactID, exfil.MaxMaxBytes+1)
	if err != nil || rec == nil {
		return nil, fmt.Errorf("toolexec: read staged canary: %v", err)
	}
	if int64(len(data)) != plan.Bytes || len(data) == 0 {
		return nil, errors.New("toolexec: staged canary size mismatch")
	}
	files := map[string][]byte{exfilStagedInputPath: data}
	if plan.Plan.Channel == exfil.ChannelDNS {
		labels := strings.Join(plan.Plan.DNSLabels, "\n") + "\n"
		files[exfilDNSLabelsPath] = []byte(labels)
	}
	return files, nil
}

// stageExfilSMBCredentialFile formats the resolved transient SMB credential
// as an smbclient authfile staged at /run/rt-cred/cred with 0400 (never in
// argv/env/logs/events).
func stageExfilSMBCredentialFile(material CredentialMaterial) (map[string][]byte, error) {
	user := strings.TrimSpace(material.User)
	password := material.Password
	if user == "" || password == "" {
		return nil, credentialUnavailable("smb_credential_incomplete")
	}
	if strings.ContainsAny(user+password, "\r\n\x00") {
		return nil, credentialUnavailable("smb_credential_invalid")
	}
	var b strings.Builder
	b.WriteString("username = ")
	b.WriteString(user)
	b.WriteString("\n")
	if domain := strings.TrimSpace(material.Domain); domain != "" {
		b.WriteString("domain = ")
		b.WriteString(domain)
		b.WriteString("\n")
	}
	b.WriteString("password = ")
	b.WriteString(password)
	b.WriteString("\n")
	return map[string][]byte{exfilCredentialPath: []byte(b.String())}, nil
}

// resolveExfilArgContext resolves the fixed allowlisted destination endpoint
// for exfil_send argv building. The endpoint is never taken from agent input:
// OAST destinations come from the assigned running U5 OAST session and
// target-smb comes from the assigned-target descriptor with scope/fingerprint
// validation.
func (e *Executor) resolveExfilArgContext(ctx context.Context, engagementID string, argsObj map[string]any) (toolcatalog.ArgBuildContext, error) {
	action, _ := argsObj["action"].(string)
	destinationID, _ := argsObj["destination_id"].(string)
	stagedID, _ := argsObj["staged_artifact_id"].(string)
	plan, err := exfil.ResolveStagedArtifact(ctx, e.Store, e.Artifacts, stagedID, destinationID, exfil.Channel(strings.TrimSpace(action)), e.now())
	if err != nil {
		return toolcatalog.ArgBuildContext{}, err
	}
	buildCtx := toolcatalog.ArgBuildContext{DestinationPath: plan.Plan.HTTPPath}
	if action == "smb" {
		buildCtx.DestinationPath = plan.Plan.SMBName
	}
	switch destinationID {
	case "target-smb":
		targetID, _ := argsObj["target_id"].(string)
		resolver := &assignedtarget.Resolver{Store: e.Store, Vault: e.Vault, Now: e.now}
		resolved, err := resolver.Resolve(ctx, engagementID, strings.TrimSpace(targetID))
		if err != nil {
			return toolcatalog.ArgBuildContext{}, err
		}
		if err := exfil.ValidateDestination("target-smb", resolved); err != nil {
			return toolcatalog.ArgBuildContext{}, err
		}
		for _, svc := range resolved.Target.Services {
			if svc.Kind != "smb" {
				continue
			}
			ep, ok := resolved.Target.Endpoint(svc.EndpointRef)
			if ok && ep.Port == exfil.SMBPort {
				buildCtx.Endpoint = ep.Host + ":" + fmt.Sprintf("%d", ep.Port)
				return buildCtx, nil
			}
		}
		return toolcatalog.ArgBuildContext{}, exfil.ErrDestinationUnavailable
	case "oast-http", "oast-dns":
		sessionID, _ := argsObj["oast_session_id"].(string)
		session, err := e.Store.GetOASTSession(ctx, strings.TrimSpace(sessionID))
		if err != nil || session == nil {
			return toolcatalog.ArgBuildContext{}, fmt.Errorf("exfil_send: OAST session %q unavailable", sessionID)
		}
		if session.EngagementID != engagementID || session.Status != domain.OASTStatusRunning {
			return toolcatalog.ArgBuildContext{}, errors.New("exfil_send: OAST session is not running for this engagement")
		}
		u, err := url.Parse(strings.TrimSpace(session.ServerURL))
		if err != nil || u.Hostname() == "" {
			return toolcatalog.ArgBuildContext{}, errors.New("exfil_send: OAST session endpoint is invalid")
		}
		host := u.Hostname()
		if destinationID == "oast-dns" {
			buildCtx.Endpoint = host + ":53"
		} else {
			port := u.Port()
			if port == "" {
				if u.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
			buildCtx.Endpoint = host + ":" + port
		}
		return buildCtx, nil
	default:
		return toolcatalog.ArgBuildContext{}, fmt.Errorf("%w: %q", exfil.ErrUnknownDestination, destinationID)
	}
}
