package agents

// LabCredential is a deterministic lab-test account hint that the recon role
// skill cites for its authenticated re-enumeration ladder. These are public
// fixture credentials for the OWASP Juice Shop lab target, not secrets.
type LabCredential struct {
	Profile  string
	Email    string
	Password string
	Note     string
}

// LabCredentialHints returns the ordered list of default lab accounts the
// recon skill references, first-wins. Self-registration is not listed here;
// the skill spells the fallback out so the agent can derive the throwaway
// email from the run id at runtime.
func LabCredentialHints() []LabCredential {
	return []LabCredential{
		{Profile: "juice-shop", Email: "admin@juice-sh.op", Password: "admin123", Note: "Juice Shop default admin"},
		{Profile: "juice-shop", Email: "bender@juice-sh.op", Password: "OhG0dPlease1nsertLiquor!", Note: "Juice Shop default user"},
	}
}
