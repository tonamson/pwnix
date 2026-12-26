package attack

// Mobile M10 step mappings registered from init(). Every technique ID must
// exist in the verified ATT&CK map; skipped/mapped-only/static observations
// register no mapping and emit no attack step.
func init() {
	mappings := []M10StepMapping{
		{Tool: "adb_action", Action: "package_info", TechniqueIDs: []string{"T1623.001", "T1418"}},
		{Tool: "adb_action", Action: "logcat_tail", TechniqueIDs: []string{"T1623.001", "T1424"}},
		{Tool: "adb_action", Action: "install_test_package", TechniqueIDs: []string{"T1623.001", "T1418.001"}},
		{Tool: "adb_action", Action: "uninstall_test_package", TechniqueIDs: []string{"T1623.001", "T1418.001"}},
		{Tool: "adb_action", Action: "uiautomator_dump", TechniqueIDs: []string{"T1623.001", "T1513"}},
		{Tool: "adb_action", Action: "pull_app_file", TechniqueIDs: []string{"T1623.001", "T1533", "T1409"}},
		{Tool: "adb_action", Action: "screenshot", TechniqueIDs: []string{"T1623.001", "T1513"}},
		{Tool: "frida_action", Action: "", ScriptID: "ssl-pinning-bypass", TechniqueIDs: []string{"T1521.003"}},
		{Tool: "frida_action", Action: "", ScriptID: "root-detection-bypass", TechniqueIDs: []string{"T1630.003"}},
		{Tool: "frida_action", Action: "", ScriptID: "java-class-enum", TechniqueIDs: []string{"T1617"}},
		{Tool: "frida_action", Action: "", ScriptID: "objc-class-enum", TechniqueIDs: []string{"T1617"}},
		{Tool: "frida_action", Action: "", ScriptID: "il2cpp-metadata-enum", TechniqueIDs: []string{"T1617"}},
		{Tool: "frida_action", Action: "", ScriptID: "attestation-probe", TechniqueIDs: []string{"T1633.001"}},
		{Tool: "objection_action", Action: "env_info", TechniqueIDs: []string{"T1426"}},
		{Tool: "objection_action", Action: "activity_list", TechniqueIDs: []string{"T1424"}},
		{Tool: "objection_action", Action: "ssl_pinning_bypass", TechniqueIDs: []string{"T1521.003"}},
		{Tool: "objection_action", Action: "root_detection_bypass", TechniqueIDs: []string{"T1630.003"}},
	}
	for _, m := range mappings {
		if err := RegisterM10StepMapping(m); err != nil {
			panic(err)
		}
	}
}
