package labrunner

// QEMURunnerAdapter is the explicit baseline notconfigured adapter for the
// future QEMU VM runtime. It implements Runner with fail-closed errors and
// never pretends a VM runtime exists. The future adapter maps to V2 U1
// runtime.QEMURuntime under the U3 reconciliation contract.
type QEMURunnerAdapter struct{}

// NewQEMURunnerAdapter returns the baseline notconfigured QEMU adapter.
func NewQEMURunnerAdapter() *QEMURunnerAdapter { return &QEMURunnerAdapter{} }
