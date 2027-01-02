package toolexec

import (
	"fmt"

	"pwnix/internal/argvgate"
	"pwnix/internal/toolcatalog"
)

// damagingPayload denies a manifest tool call whose arguments would damage the
// target. Every manifest tool passes here, including the approved resume path.
// Local tools are classified by the action policy instead.
func damagingPayload(manifest toolcatalog.Manifest, req ExecuteRequest) error {
	raw := req.Args
	if len(raw) == 0 && len(req.ValidatedArgs) > 0 {
		encoded, err := marshalJSONNoEscape(req.ValidatedArgs)
		if err != nil {
			return fmt.Errorf("toolexec: encode validated args for %s: %w", manifest.Name, err)
		}
		raw = encoded
	}
	mode := manifest.NetworkMode
	if manifest.Name == argvgate.ToolName {
		// gated_bash picks its network per command.
		mode = "gateway"
	}
	if !toolcatalog.IsTargetNetworkMode(mode) {
		return nil
	}
	if value, rule, blocked := toolcatalog.BlockedArgs(mode, raw); blocked {
		return fmt.Errorf("%w: payload would damage the target, blocked by rule %q (settings/command-guard): %s", ErrDenied, rule, value)
	}
	return nil
}
