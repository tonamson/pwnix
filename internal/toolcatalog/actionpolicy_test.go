package toolcatalog

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestActionPolicyForManifestAPTRules(t *testing.T) {
	m := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["secretsdump","GetNPUsers","smbclient_ls"]},"command":{"type":"string"}},"required":["action"]}`)
	m.ActionClasses = map[string]string{
		"secretsdump":  "credential_dump",
		"GetNPUsers":   "kerberos_abuse",
		"smbclient_ls": "auth_check",
	}
	m.ApprovalClass = "credential_access"
	require.NoError(t, Validate(m))

	got, err := ActionPolicyForManifest(m, map[string]any{"action": "secretsdump"})
	require.NoError(t, err)
	require.Equal(t, "credential_dump", got.ActionClass)
	require.Equal(t, "credential_dump", got.ApprovalClass, "step-up action classes bind approval class")
	require.Equal(t, "high", got.Risk)
	require.True(t, got.RequiresApproval)

	got, err = ActionPolicyForManifest(m, map[string]any{"action": "GetNPUsers"})
	require.NoError(t, err)
	require.Equal(t, "kerberos_abuse", got.ActionClass)
	require.Equal(t, "credential_access", got.ApprovalClass, "non-step-up action class defers to manifest approval_class")

	// Fail closed: unknown action, missing mapping, missing action.
	_, err = ActionPolicyForManifest(m, map[string]any{"action": "bogus"})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "action")
	_, err = ActionPolicyForManifest(m, map[string]any{})
	require.Error(t, err)

	missing := m
	missing.ActionClasses = map[string]string{"secretsdump": "credential_dump", "GetNPUsers": "kerberos_abuse"}
	_, err = ActionPolicyForManifest(missing, map[string]any{"action": "smbclient_ls"})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "action_classes")

	// Action-less schema requires _default; other keys are rejected.
	actionless := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"targets":{"type":"array","minItems":1}}}`)
	require.ErrorContains(t, Validate(actionless), "action_classes")
	actionless.ActionClasses = map[string]string{"scan": "recon"}
	require.ErrorContains(t, Validate(actionless), "action_classes")
	actionless.ActionClasses = map[string]string{"_default": "recon"}
	require.NoError(t, Validate(actionless))
	got, err = ActionPolicyForManifest(actionless, map[string]any{})
	require.NoError(t, err)
	require.Equal(t, "_default", got.ActionKey)
	require.Equal(t, "recon", got.ActionClass)
	require.Equal(t, "recon", got.ApprovalClass)

	// Legacy M6 manifests keep their baseline action_classes->approval mapping.
	impacket, ok := Get("impacket_action")
	require.True(t, ok)
	for action, want := range map[string]string{
		"secretsdump": "credential_dump", "GetNPUsers": "kerberos_abuse",
		"GetUserSPNs": "credential_dump", "smbclient_ls": "recon", "wmiexec": "remote_exec",
		"lookupsid": "recon",
	} {
		pol, perr := ActionPolicyForManifest(impacket, map[string]any{
			"action": action, "target": "10.0.0.5", "credential_ref": "cred-1",
		})
		require.NoError(t, perr, action)
		require.Equal(t, want, pol.ApprovalClass, action)
		require.Equal(t, action, pol.ActionKey)
	}
}

func TestActionPolicyForSpecialistLabManifest(t *testing.T) {
	m := validHTTPFetch(t)
	m.AllowedRoles = []string{"lab_replay"}
	m.LabProfile = "lab-isolated"
	m.LabOnly = true
	m.NetworkMode = "lab_isolated"
	m.ApprovalClass = "recon"
	require.NoError(t, Validate(m))

	got, err := ActionPolicyForManifest(m, map[string]any{"url": "http://lab.internal/"})
	require.NoError(t, err)
	require.Equal(t, "lab_isolated", got.NetworkMode)
	require.Equal(t, "lab-isolated", got.LabProfile)
	require.True(t, got.LabOnly)

	m.AllowedRoles = []string{"lab_replay", "rea_analyst"}
	require.ErrorContains(t, Validate(m), "allowed_roles")
}

func TestActionPolicyForManifestCommandOverride(t *testing.T) {
	m := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["wmiexec","smbclient_ls"]},"command":{"type":"string"}},"required":["action"]}`)
	m.ActionClasses = map[string]string{"wmiexec": "remote_exec", "smbclient_ls": "auth_check"}
	m.ApprovalClass = "credential_access"
	m.CommandFields = []string{"command"}
	require.NoError(t, Validate(m))

	got, err := ActionPolicyForManifest(m, map[string]any{
		"action": "wmiexec", "command": `powershell -c "Remove-Item -Recurse C:\Temp"`,
	})
	require.NoError(t, err)
	require.Equal(t, "destructive", got.ActionClass)
	require.Equal(t, "destructive", got.ApprovalClass)
	require.True(t, got.RequiresApproval)

	got, err = ActionPolicyForManifest(m, map[string]any{
		"action": "wmiexec", "command": `schtasks /create /tn evil /tr cmd.exe /sc onlogon`,
	})
	require.NoError(t, err)
	require.Equal(t, "persistence", got.ActionClass)
	require.Equal(t, "persistence", got.ApprovalClass)

	// Destructive wins over persistence when both are present.
	got, err = ActionPolicyForManifest(m, map[string]any{
		"action": "wmiexec", "command": `schtasks /create /tn x /tr y & Remove-Item -Recurse C:\Temp`,
	})
	require.NoError(t, err)
	require.Equal(t, "destructive", got.ActionClass)
	require.Equal(t, "destructive", got.ApprovalClass)

	// Benign command does not override the declared action class.
	got, err = ActionPolicyForManifest(m, map[string]any{"action": "wmiexec", "command": "whoami"})
	require.NoError(t, err)
	require.Equal(t, "remote_exec", got.ActionClass)
	require.Equal(t, "credential_access", got.ApprovalClass)
}

func TestClassifyCommandPatternsCaseWhitespaceUnicodeAndControls(t *testing.T) {
	cases := map[string]string{
		// destructive
		"format C:":                              "destructive",
		"SHUTDOWN /s /t 0":                       "destructive",
		"Reboot-Computer -Force":                 "destructive",
		"stop-computer":                          "destructive",
		"rm -rf /tmp/x":                          "destructive",
		"RM -r -f /tmp/x":                        "destructive",
		"Remove-Item -Recurse C:\\Temp":          "destructive",
		"remove-item c:\\temp -recurse -force":   "destructive",
		"cmd /c del /q C:\\Temp\\x":              "destructive",
		"reg delete HKLM\\Software\\X /f":        "destructive",
		"bcdedit /set testsigning on":            "destructive",
		"vssadmin delete shadows /all":           "destructive",
		"cipher /w:C:\\":                         "destructive",
		"Clear-Disk -Number 1 -RemoveData":       "destructive",
		"Initialize-Disk -Number 1":              "destructive",
		"  \tFORMAT\u00a0C:  ":                   "destructive",
		"rm\u200b -rf /tmp/x":                    "destructive",
		"\x01shutdown\x02 /s":                    "destructive",
		"remove-item\u3000-recurse C:\\Temp":     "destructive",
		"cmd.exe /c \"rm -rf /\"":                "destructive",
		"C:\\Windows\\System32\\shutdown.exe /s": "destructive",
		"/sbin/rm -rf /":                         "destructive",
		"C:/Windows/System32/format.com C:":      "destructive",
		// persistence
		"schtasks /create /tn x /tr y /sc onlogon":                            "persistence",
		"C:\\Windows\\System32\\schtasks.exe /create /tn x /tr y /sc onlogon": "persistence",
		"/usr/bin/crontab -l":            "persistence",
		"sc create evilsvc binPath= cmd": "persistence",
		"reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v x": "persistence",
		"New-ScheduledTask -Action x":                                          "persistence",
		"New-LocalUser -Name x":                                                "persistence",
		"Add-LocalGroupMember -Group Administrators -Member x":                 "persistence",
		"crontab -l":                         "persistence",
		"echo key >> ~/.ssh/authorized_keys": "persistence",
		"SCHTASKS\u00a0/CREATE /tn x":        "persistence",
		"schtasks\x00 /create /tn x":         "persistence",
		// benign remote execution
		"whoami": "remote_exec",
		"powershell -NoProfile -Command Get-Process": "remote_exec",
		"rm /tmp/file": "remote_exec",
		"del file.txt": "remote_exec",
		"":             "remote_exec",
	}
	for command, want := range cases {
		require.Equal(t, want, ClassifyCommand(command), "%q", command)
	}
	// Compatibility wrapper in toolexec mirrors the shared classifier.
	require.Equal(t, "destructive", ClassifyCommand("Remove-Item -Recurse C:\\Temp"))
	// Keep strings import used in assertions requiring no surrounding case
	// sensitivity surprises.
	require.Equal(t, ClassifyCommand("SHUTDOWN /s"), ClassifyCommand("shutdown /s"))
	require.True(t, strings.EqualFold("destructive", ClassifyCommand("shutdown /s")))
}
