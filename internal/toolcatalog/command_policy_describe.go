package toolcatalog

// CommandGuardEntry is one row in the hard-block / dangerous-command policy
// surfaced to operators. The list is derived from the same classifier the
// engine uses (see ClassifyCommand), so the UI can never drift from the gate.
type CommandGuardEntry struct {
	Pattern     string `json:"pattern"`
	Category    string `json:"category"`
	Risk        string `json:"risk"`
	Description string `json:"description"`
	Source      string `json:"source"`
}

// CommandGuardPolicy is the read-only snapshot of every pattern ClassifyCommand
// escalates. `Custom` and `OwnerAuthorized` reflect the live settable lists.
type CommandGuardPolicy struct {
	Destructive     []CommandGuardEntry `json:"destructive"`
	Opaque          []CommandGuardEntry `json:"opaque"`
	Persistence     []CommandGuardEntry `json:"persistence"`
	Custom          []CommandGuardEntry `json:"custom"`
	OwnerAuthorized []CommandGuardEntry `json:"owner_authorized"`
}

// DescribeCommandGuard returns the current command-guard policy. Static entries
// mirror what isDestructiveTokens / isOpaqueDangerousCommand / isPersistenceTokens
// classify; the runtime custom + owner-authorized lists come from the setters.
func DescribeCommandGuard() CommandGuardPolicy {
	p := CommandGuardPolicy{
		Destructive:     staticDestructive(),
		Opaque:          staticOpaque(),
		Persistence:     staticPersistence(),
		Custom:          customEntries(),
		OwnerAuthorized: ownerAuthorizedEntries(),
	}
	return p
}

func staticDestructive() []CommandGuardEntry {
	const cat = "destructive"
	const risk = "hard_block"
	return []CommandGuardEntry{
		{Pattern: "mkfs*", Category: cat, Risk: risk, Description: "Filesystem formatter (mkfs, mkfs.ext4, mkfs.xfs, ...) wipes a block device.", Source: "isDestructiveTokens"},
		{Pattern: "format", Category: cat, Risk: risk, Description: "DOS/Windows disk format.", Source: "isDestructiveTokens"},
		{Pattern: "format.com", Category: cat, Risk: risk, Description: "Legacy Windows disk format binary.", Source: "isDestructiveTokens"},
		{Pattern: "shutdown", Category: cat, Risk: risk, Description: "Host shutdown.", Source: "isDestructiveTokens"},
		{Pattern: "reboot", Category: cat, Risk: risk, Description: "Host reboot.", Source: "isDestructiveTokens"},
		{Pattern: "reboot-computer", Category: cat, Risk: risk, Description: "PowerShell host reboot.", Source: "isDestructiveTokens"},
		{Pattern: "restart-computer", Category: cat, Risk: risk, Description: "PowerShell host restart.", Source: "isDestructiveTokens"},
		{Pattern: "stop-computer", Category: cat, Risk: risk, Description: "PowerShell host stop.", Source: "isDestructiveTokens"},
		{Pattern: "bcdedit", Category: cat, Risk: risk, Description: "Windows boot configuration editor — can brick boot.", Source: "isDestructiveTokens"},
		{Pattern: "clear-disk", Category: cat, Risk: risk, Description: "PowerShell clears a physical disk.", Source: "isDestructiveTokens"},
		{Pattern: "initialize-disk", Category: cat, Risk: risk, Description: "PowerShell reinitialises a disk.", Source: "isDestructiveTokens"},
		{Pattern: "dd", Category: cat, Risk: risk, Description: "Raw block copy — writes arbitrary bytes to devices.", Source: "isDestructiveTokens"},
		{Pattern: "shred", Category: cat, Risk: risk, Description: "Overwrites files to make them unrecoverable.", Source: "isDestructiveTokens"},
		{Pattern: "wipefs", Category: cat, Risk: risk, Description: "Erases filesystem signatures.", Source: "isDestructiveTokens"},
		{Pattern: "sgdisk", Category: cat, Risk: risk, Description: "Partition table editor — destroys partitions.", Source: "isDestructiveTokens"},
		{Pattern: "sfdisk", Category: cat, Risk: risk, Description: "Partition table editor.", Source: "isDestructiveTokens"},
		{Pattern: "fdisk", Category: cat, Risk: risk, Description: "Partition table editor.", Source: "isDestructiveTokens"},
		{Pattern: "parted", Category: cat, Risk: risk, Description: "Partition table editor.", Source: "isDestructiveTokens"},
		{Pattern: "truncate", Category: cat, Risk: risk, Description: "Truncates file length — can zero data.", Source: "isDestructiveTokens"},
		{Pattern: "rm -rf", Category: cat, Risk: risk, Description: "Recursive + force file delete.", Source: "isDestructiveTokens"},
		{Pattern: "remove-item -recurse", Category: cat, Risk: risk, Description: "PowerShell recursive delete.", Source: "isDestructiveTokens"},
		{Pattern: "del /*", Category: cat, Risk: risk, Description: "Windows del with any switch.", Source: "isDestructiveTokens"},
		{Pattern: "erase /*", Category: cat, Risk: risk, Description: "Windows erase with any switch.", Source: "isDestructiveTokens"},
		{Pattern: "reg delete", Category: cat, Risk: risk, Description: "Deletes Windows registry keys.", Source: "isDestructiveTokens"},
		{Pattern: "vssadmin delete", Category: cat, Risk: risk, Description: "Deletes Volume Shadow Copies (ransomware precursor).", Source: "isDestructiveTokens"},
		{Pattern: "cipher /w", Category: cat, Risk: risk, Description: "Windows free-space wipe.", Source: "isDestructiveTokens"},
	}
}

func staticOpaque() []CommandGuardEntry {
	const cat = "opaque_dangerous"
	const risk = "hard_block"
	return []CommandGuardEntry{
		{Pattern: "eval", Category: cat, Risk: risk, Description: "Interpreter eval of a runtime-constructed string — payload is unknowable at classify time.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "drop table", Category: cat, Risk: risk, Description: "SQL data destruction.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "drop database", Category: cat, Risk: risk, Description: "SQL database destruction.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "truncate table", Category: cat, Risk: risk, Description: "SQL table wipe.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "os.system", Category: cat, Risk: risk, Description: "Python shell-exec primitive.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "subprocess", Category: cat, Risk: risk, Description: "Python subprocess shell-exec.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "pty.spawn", Category: cat, Risk: risk, Description: "Python pty shell-exec.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "popen(", Category: cat, Risk: risk, Description: "C/Python popen shell-exec.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "runtime.getruntime", Category: cat, Risk: risk, Description: "Java Runtime.exec shell-exec.", Source: "isOpaqueDangerousCommand"},
		{Pattern: "curl|sh / wget|bash / base64 -d|bash ...", Category: cat, Risk: risk, Description: "Fetched/decoded payload piped into a bare shell interpreter (curl, wget, fetch, base64, xxd, openssl, uudecode, certutil → sh/bash/zsh/dash/ksh without a script arg).", Source: "isOpaqueDangerousCommand"},
	}
}

func staticPersistence() []CommandGuardEntry {
	const cat = "persistence"
	const risk = "escalate_approval"
	return []CommandGuardEntry{
		{Pattern: "authorized_keys", Category: cat, Risk: risk, Description: "Touching SSH authorized_keys installs persistent access.", Source: "isPersistenceTokens"},
		{Pattern: "schtasks /create", Category: cat, Risk: risk, Description: "Windows scheduled task creation.", Source: "isPersistenceTokens"},
		{Pattern: "sc create", Category: cat, Risk: risk, Description: "Windows service creation.", Source: "isPersistenceTokens"},
		{Pattern: "reg add ...\\run", Category: cat, Risk: risk, Description: "Windows registry Run key — autostart persistence.", Source: "isPersistenceTokens"},
		{Pattern: "crontab", Category: cat, Risk: risk, Description: "Unix cron persistence.", Source: "isPersistenceTokens"},
		{Pattern: "new-scheduledtask*", Category: cat, Risk: risk, Description: "PowerShell scheduled task persistence.", Source: "isPersistenceTokens"},
		{Pattern: "new-localuser", Category: cat, Risk: risk, Description: "Creates a new local account.", Source: "isPersistenceTokens"},
		{Pattern: "add-localgroupmember", Category: cat, Risk: risk, Description: "Adds a user to a privileged local group.", Source: "isPersistenceTokens"},
	}
}

func customEntries() []CommandGuardEntry {
	customDestructiveMu.RLock()
	defer customDestructiveMu.RUnlock()
	out := make([]CommandGuardEntry, 0, len(customDestructivePatterns))
	for _, p := range customDestructivePatterns {
		out = append(out, CommandGuardEntry{
			Pattern:     p,
			Category:    "custom_destructive",
			Risk:        "hard_block",
			Description: "Operator-supplied destructive pattern (SetCustomDestructivePatterns).",
			Source:      "customDestructivePatterns",
		})
	}
	return out
}

func ownerAuthorizedEntries() []CommandGuardEntry {
	ownerAuthorizedMu.RLock()
	defer ownerAuthorizedMu.RUnlock()
	out := make([]CommandGuardEntry, 0, len(ownerAuthorizedPatterns))
	for _, p := range ownerAuthorizedPatterns {
		out = append(out, CommandGuardEntry{
			Pattern:     p,
			Category:    "owner_authorized",
			Risk:        "allow_autonomous",
			Description: "Owner standing pre-authorization — lets an otherwise-blocked destructive command run autonomously.",
			Source:      "ownerAuthorizedPatterns",
		})
	}
	return out
}
