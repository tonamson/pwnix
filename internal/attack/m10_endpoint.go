package attack

// Linux endpoint M10 mappings. macOS static analysis is mapped-only and emits
// no executable ATT&CK step.
func init() {
	mappings := []M10StepMapping{
		{Tool: "linux_enum", Action: "system_info", TechniqueIDs: []string{"T1082"}},
		{Tool: "linux_enum", Action: "users", TechniqueIDs: []string{"T1083"}},
		{Tool: "linux_enum", Action: "suid", TechniqueIDs: []string{"T1083"}},
		{Tool: "linux_enum", Action: "capabilities", TechniqueIDs: []string{"T1083"}},
		{Tool: "linux_enum", Action: "cron", TechniqueIDs: []string{"T1083"}},
		{Tool: "linux_enum", Action: "services", TechniqueIDs: []string{"T1057"}},
		{Tool: "linux_enum", Action: "network", TechniqueIDs: []string{"T1049"}},
		{Tool: "linux_enum", Action: "linpeas", TechniqueIDs: []string{"T1082", "T1057", "T1083", "T1049"}},
		{Tool: "pspy_capture", Action: "", TechniqueIDs: []string{"T1057"}},
		{Tool: "lsof_enum", Action: "", TechniqueIDs: []string{"T1049"}},
	}
	for _, m := range mappings {
		if err := RegisterM10StepMapping(m); err != nil {
			panic(err)
		}
	}
}
