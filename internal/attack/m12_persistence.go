package attack

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// M12PersistenceInput is the narrow M12 Task 4 adapter over the canonical
// RecordPersistence/cleanup-action registration path. The persistence
// definition carries only non-secret metadata and an explicit bounded
// rollback argv; no secret plaintext is accepted.
type M12PersistenceInput struct {
	EngagementID      string
	RunID             string
	NodeID            string
	TechniqueID       string
	Target            string
	ScopeTarget       string
	TargetPort        int
	Description       string
	DetectionGuidance string
	ArtifactID        string
	SessionID         string
	RollbackArgv      []string
	VerifyType        string
}

// RecordM12Persistence registers M12 persistent module metadata plus one
// mandatory persistence cleanup action using the existing U1/U3 recorder.
func (r *Recorder) RecordM12Persistence(ctx context.Context, in M12PersistenceInput) (string, error) {
	if len(in.RollbackArgv) == 0 {
		return "", errors.New("attack: M12 persistence rollback argv is required")
	}
	for _, arg := range in.RollbackArgv {
		if strings.ContainsAny(arg, "\x00\r\n") || len(arg) > 1024 {
			return "", errors.New("attack: M12 persistence rollback argv is invalid")
		}
	}
	verifyType := strings.TrimSpace(in.VerifyType)
	if verifyType == "" {
		verifyType = "exit_zero"
	}
	spec := map[string]any{
		"session_id": strings.TrimSpace(in.SessionID),
		"argv":       append([]string(nil), in.RollbackArgv...),
		"verify":     map[string]any{"type": verifyType},
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	return r.RecordPersistence(ctx, PersistenceInput{
		EngagementID: in.EngagementID, RunID: in.RunID, NodeID: in.NodeID,
		TechniqueID: in.TechniqueID, Target: in.Target, ScopeTarget: in.ScopeTarget,
		TargetPort: in.TargetPort, Description: in.Description,
		DetectionGuidance: in.DetectionGuidance, ArtifactID: in.ArtifactID,
		CleanupKind: "persistence", TargetRef: in.Target, CommandJSON: string(raw),
		SessionID: in.SessionID,
	})
}
