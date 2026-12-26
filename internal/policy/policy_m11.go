package policy

// M11 partner/anonymized egress pack and approval classes (asset movement
// approvals remain V5-owned: impact_confirmation + tool_invocation).
const PackPartnerOps = "partner-ops"

const (
	ApprovalClassPartnerOperation = "partner_operation"
	ApprovalClassPartnerAction    = "partner_action"
	ApprovalClassAnonymity        = "anonymity"
)

func ValidM11Pack(pack string) bool { return pack == PackPartnerOps }
