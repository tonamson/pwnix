package policy

// M10 platform expansion packs, tool classes and approval classes.
const (
	PackIdentity   = "identity"
	PackKubernetes = "kubernetes"
	PackEndpoint   = "endpoint"
	PackCoverage   = "coverage"
)

const (
	ClassMobile     ToolClass = "mobile"
	ClassIdentity   ToolClass = "identity"
	ClassKubernetes ToolClass = "kubernetes"
	ClassEndpoint   ToolClass = "endpoint"
)

const (
	ApprovalClassMobileStatic     = "mobile_static"
	ApprovalClassMobileDynamic    = "mobile_dynamic"
	ApprovalClassIdentityCloud    = "identity_cloud"
	ApprovalClassKubernetesAccess = "kubernetes_access"
	ApprovalClassEndpointAccess   = "endpoint_access"
)

// M10 packs helper.
func ValidM10Pack(pack string) bool {
	switch pack {
	case PackMobile, PackIdentity, PackKubernetes, PackEndpoint, PackCoverage:
		return true
	}
	return false
}
