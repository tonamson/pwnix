package poc

import (
	"fmt"
	"strings"
)

func expectedCheckDescription(ec ExpectedCheck) string {
	switch ec.Kind {
	case "marker":
		return fmt.Sprintf("stdout or stderr contains the exact case-sensitive marker: %s", ec.Value)
	case "status":
		return fmt.Sprintf("process exit code equals %s", ec.Value)
	case "http_status":
		return fmt.Sprintf("HTTP response status equals %d", ec.StatusCode)
	case "json_path":
		return fmt.Sprintf("stdout JSON path %s equals %s", ec.JSONPath, ec.Value)
	default:
		return "expected check"
	}
}

func buildReadme(findingID, pocID, title, language, entrypoint, interpreter string, ec ExpectedCheck, licenseNote, explanation string) string {
	cmd := ""
	switch language {
	case "python":
		cmd = fmt.Sprintf("%s %s <TARGET> <TOKEN>", interpreter, entrypoint)
	case "bash":
		cmd = fmt.Sprintf("%s %s <TARGET> <TOKEN>", interpreter, entrypoint)
	case "http":
		cmd = fmt.Sprintf("%s -sS --config %s", interpreter, entrypoint)
	}
	explanation = strings.TrimSpace(explanation)
	if explanation == "" {
		explanation = fmt.Sprintf("This proof-of-concept reproduces verified finding %s (%s) using the packaged %s entrypoint %s.", findingID, title, language, entrypoint)
	}
	if strings.TrimSpace(licenseNote) == "" {
		licenseNote = "No license note recorded. Use only within the authorized engagement scope."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# PoC: %s\n\n", title)
	fmt.Fprintf(&b, "%s\n\n", explanation)
	fmt.Fprintf(&b, "Finding: %s\nPoC: %s\n\n", findingID, pocID)
	b.WriteString("## Prerequisites\n\n")
	fmt.Fprintf(&b, "- Interpreter/tool in the pinned sandbox image: `%s`\n", interpreter)
	b.WriteString("- Replacement placeholders `<TARGET>` and `<TOKEN>` are supplied by the operator/approval; no secrets are embedded.\n\n")
	b.WriteString("## Run command\n\n")
	fmt.Fprintf(&b, "```\n%s\n```\n\n", cmd)
	b.WriteString("## Expected result\n\n")
	fmt.Fprintf(&b, "- %s\n\n", expectedCheckDescription(ec))
	b.WriteString("## Safety & Cleanup\n\n")
	b.WriteString("- Replay only through an operator-approved sandbox (`poc_replay` approval); never run untrusted packages directly on the host.\n")
	b.WriteString("- The ephemeral container is force-removed after execution and clean state is verified before verification is recorded.\n")
	b.WriteString("- No persistence or host modifications are performed by the package template.\n\n")
	b.WriteString("## License\n\n")
	fmt.Fprintf(&b, "%s\n", licenseNote)
	return b.String()
}
