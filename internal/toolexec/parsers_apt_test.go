package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

func TestNmapXMLParserFixtureAndBounds(t *testing.T) {
	out, ok := ParseToolOutput("nmap-xml", readTestFixture(t, "nmap.xml"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "NmapFixtureSecret")
	require.Contains(t, out, "[REDACTED]")

	var parsed nmapParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "nmap-xml", parsed.Parser)
	require.False(t, parsed.Truncated)
	require.Len(t, parsed.Hosts, 1)
	host := parsed.Hosts[0]
	require.Equal(t, "10.0.0.5", host.Address)
	require.Equal(t, []string{"dc01.corp.example"}, host.Hostnames)
	require.Equal(t, "up", host.Status)
	require.Len(t, host.OSMatches, 1)
	require.Equal(t, "Linux 5.15 - 6.1", host.OSMatches[0].Name)
	require.Len(t, host.Ports, 2)
	require.Equal(t, 22, host.Ports[0].Port)
	require.Equal(t, "tcp", host.Ports[0].Protocol)
	require.Equal(t, "open", host.Ports[0].State)
	require.Equal(t, "ssh", host.Ports[0].Service)
	require.Equal(t, "OpenSSH", host.Ports[0].Product)
	require.Equal(t, "9.6p1", host.Ports[0].Version)
	require.Equal(t, "Ubuntu Linux; protocol 2.0", host.Ports[0].Extrainfo)
	require.Equal(t, "probed", host.Ports[0].Method)
	require.Len(t, host.Ports[0].Scripts, 1)
	require.Equal(t, "http-title", host.Ports[0].Scripts[0].ID)
	require.Equal(t, 445, host.Ports[1].Port)
	require.Equal(t, "microsoft-ds", host.Ports[1].Service)
	require.Equal(t, "Samba", host.Ports[1].Product)
	require.Equal(t, "4.19.5", host.Ports[1].Version)

	// Malformed, external-entity, HTML, control/NUL, and truncated XML fail closed.
	for _, bad := range [][]byte{
		[]byte(``),
		[]byte(`   `),
		[]byte(`<html><body>not nmap</body></html>`),
		[]byte(`<nmaprun><host><address addr="10.0.0.5"/></host>`),
		[]byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun/>`),
		[]byte(`<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://evil/dtd"><nmaprun/>`),
		[]byte("<?xml version=\"1.0\"?><nmaprun><host><address addr=\"10.0.0.5\x00\"/></host></nmaprun>"),
		[]byte(`<nmaprun><host><port protocol="tcp" portid="notaport"/></host></nmaprun>`),
		append([]byte(`<nmaprun>`), bytes.Repeat([]byte("A"), maxAptParserInputBytes+1)...),
		[]byte{0xff, 0xfe, 0x00},
	} {
		got, ok := ParseToolOutput("nmap-xml", bad, parsedOutputDefaultMaxBytes)
		require.False(t, ok, "input %q", string(bad[:min(len(bad), 80)]))
		require.Empty(t, got)
	}

	// More than maxNmapHosts is truncated and bounded.
	var many bytes.Buffer
	many.WriteString(`<nmaprun>`)
	for i := 0; i < maxNmapHosts+5; i++ {
		many.WriteString(`<host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host>`)
	}
	many.WriteString(`</nmaprun>`)
	out, ok = ParseToolOutput("nmap-xml", many.Bytes(), 2<<20)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	parsed = nmapParsed{}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.Hosts, maxNmapHosts)

	// More than maxNmapPorts is truncated and bounded.
	var manyPorts bytes.Buffer
	manyPorts.WriteString(`<nmaprun><host><address addr="10.0.0.5"/><ports>`)
	for i := 0; i < maxNmapPorts+5; i++ {
		manyPorts.WriteString(`<port protocol="tcp" portid="80"><state state="open"/></port>`)
	}
	manyPorts.WriteString(`</ports></host></nmaprun>`)
	out, ok = ParseToolOutput("nmap-xml", manyPorts.Bytes(), 2<<20)
	require.True(t, ok)
	parsed = nmapParsed{}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.Hosts[0].Ports, maxNmapPorts)
}

func TestNetExecJSONParserStrictAndRedacted(t *testing.T) {
	out, ok := ParseToolOutput("netexec-json", readTestFixture(t, "netexec.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "NetExecFixtureSecret")
	require.NotContains(t, out, "31d6cfe0d16ae931b73c59d7e0c089c0")
	var parsed netexecParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "netexec-json", parsed.Parser)
	require.Equal(t, "smb", parsed.Protocol)
	require.Equal(t, []string{"10.0.0.5"}, parsed.Targets)
	require.Len(t, parsed.Results, 1)
	require.Equal(t, "10.0.0.5", parsed.Results[0].Target)
	require.Equal(t, "DC01", parsed.Results[0].Hostname)
	require.Equal(t, "corp.local", parsed.Results[0].Domain)
	require.True(t, parsed.Results[0].Signing)
	require.False(t, parsed.Results[0].SMBv1)
	require.Equal(t, []string{"alice"}, parsed.Results[0].Users)
	require.Equal(t, []string{"Domain Users", "Domain Admins"}, parsed.Results[0].Groups)
	require.Equal(t, []string{"WS01$", "SQL01$"}, parsed.Results[0].Computers)
	require.NotNil(t, parsed.Results[0].PasswordPolicy)
	require.Equal(t, "7", parsed.Results[0].PasswordPolicy.MinimumPasswordLength)
	require.Len(t, parsed.Results[0].Shares, 2)
	require.Equal(t, "IPC$", parsed.Results[0].Shares[0].Name)
	require.Equal(t, "READ", parsed.Results[0].Shares[0].Permissions)
	require.NotNil(t, parsed.Results[0].Auth)
	require.True(t, parsed.Results[0].Auth.Success)
	require.True(t, parsed.Results[0].Auth.Pwned)

	for _, bad := range [][]byte{
		[]byte(`{`),
		[]byte(`{"protocol":"smb"} trailing`),
		[]byte(`<html>not json</html>`),
		[]byte(`null`),
		[]byte(`{"entries":`),
	} {
		out, ok := ParseToolOutput("netexec-json", bad, parsedOutputDefaultMaxBytes)
		require.False(t, ok, string(bad))
		require.Empty(t, out)
	}

	// Oversize JSON arrays are truncated to bounded entries.
	var many []map[string]any
	for i := 0; i < 600; i++ {
		many = append(many, map[string]any{"host": "10.0.0.5", "password": "secret"})
	}
	raw, err := json.Marshal(many)
	require.NoError(t, err)
	out, ok = ParseToolOutput("netexec-json", raw, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.LessOrEqual(t, len(parsed.Results), maxNetExecResults)
	require.NotContains(t, out, "secret")
}

func TestParseNetExecFixtures(t *testing.T) {
	authOut, ok := ParseToolOutput("netexec-json", readTestFixture(t, "apt/netexec_auth.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(authOut)))
	require.NotContains(t, authOut, "NetExecFixtureSecret")
	var parsed netexecParsed
	require.NoError(t, json.Unmarshal([]byte(authOut), &parsed))
	require.Equal(t, "netexec-json", parsed.Parser)
	require.Equal(t, "smb", parsed.Protocol)
	require.Len(t, parsed.Results, 1)
	result := parsed.Results[0]
	require.Equal(t, "10.0.0.5", result.Target)
	require.Equal(t, "DC01", result.Hostname)
	require.Equal(t, "corp.local", result.Domain)
	require.True(t, result.Signing)
	require.False(t, result.SMBv1)
	require.NotNil(t, result.Auth)
	require.True(t, result.Auth.Success)
	require.Equal(t, "alice", result.Auth.Username)
	require.True(t, result.Auth.Admin)
	require.True(t, result.Auth.Pwned)
	require.Len(t, result.Shares, 2)
	require.Equal(t, "IPC$", result.Shares[0].Name)
	require.Equal(t, "Remote IPC", result.Shares[0].Remark)

	execOut, ok := ParseToolOutput("netexec-text", readTestFixture(t, "apt/netexec_winrm_exec.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(execOut)))
	require.NotContains(t, execOut, "NetExecFixtureSecret")
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(execOut), &parsed))
	require.Equal(t, "netexec-text", parsed.Parser)
	require.Equal(t, "winrm", parsed.Protocol)
	require.Len(t, parsed.Results, 1)
	result = parsed.Results[0]
	require.Equal(t, "10.0.0.6", result.Target)
	require.Equal(t, "DC02", result.Hostname)
	require.Equal(t, "corp.local", result.Domain)
	require.NotNil(t, result.Auth)
	require.True(t, result.Auth.Pwned)
	require.Contains(t, result.CommandOutput, "nt authority\\system")
	require.Contains(t, result.CommandOutput, "hostname: DC02")

	// Non-NetExec and empty inputs fail closed so the executor can fall back
	// to a sanitized bounded snippet.
	for _, bad := range [][]byte{
		[]byte(``),
		[]byte("not nxc output\n"),
		[]byte{0xff, 0xfe, 0x00},
	} {
		out, ok := ParseToolOutput("netexec-json", bad, parsedOutputDefaultMaxBytes)
		require.False(t, ok, string(bad))
		require.Empty(t, out)
	}

	// More than 500 users is truncated and bounded.
	var many strings.Builder
	many.WriteString("SMB  10.0.0.5  445  DC01  [*] Enumerated 600 local users: CORP\n")
	for i := 0; i < 600; i++ {
		many.WriteString("SMB  10.0.0.5  445  DC01  ")
		many.WriteString(fmt.Sprintf("%-30s%-20s%-8s%s\n", fmt.Sprintf("user%03d", i), "never", "0", "fixture"))
	}
	out, ok := ParseToolOutput("netexec-json", []byte(many.String()), 2<<20)
	require.True(t, ok)
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.Results[0].Users, maxNetExecUsers)

	// LDAP groups: the pinned 1.5.1 output is a -Group- header followed by
	// untagged fixed-column rows.
	groupsOut, ok := ParseToolOutput("netexec-json", readTestFixture(t, "apt/netexec_ldap_groups.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(groupsOut), &parsed))
	require.Len(t, parsed.Results, 1)
	require.Equal(t, []string{"Domain Users", "Domain Admins", "Helpdesk Operators"}, parsed.Results[0].Groups)
	require.Empty(t, parsed.Results[0].Users)

	// LDAP computers: "Total records returned" followed by untagged rows.
	computersOut, ok := ParseToolOutput("netexec-json", readTestFixture(t, "apt/netexec_ldap_computers.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(computersOut), &parsed))
	require.Equal(t, []string{"DC01$", "WS01$", "SQL01$"}, parsed.Results[0].Computers)

	// LDAP password policy is normalized rather than discarded.
	policyOut, ok := ParseToolOutput("netexec-json", readTestFixture(t, "apt/netexec_ldap_passpol.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(policyOut), &parsed))
	policy := parsed.Results[0].PasswordPolicy
	require.NotNil(t, policy)
	require.Equal(t, "7", policy.MinimumPasswordLength)
	require.Equal(t, "24", policy.PasswordHistoryLength)
	require.Equal(t, "000001", policy.PasswordComplexityFlags)
	require.Equal(t, "5", policy.AccountLockoutThreshold)
	require.Equal(t, "Not Set", policy.ForcedLogoffTime)

	// MSSQL auth and SSH pwned detection (including a password that merely
	// contains the Pwn3d substring and must not set admin/pwned).
	mssqlOut, ok := ParseToolOutput("netexec-json", readTestFixture(t, "apt/netexec_mssql.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(mssqlOut), &parsed))
	require.NotNil(t, parsed.Results[0].Auth)
	require.True(t, parsed.Results[0].Auth.Success)
	require.True(t, parsed.Results[0].Auth.Pwned)

	sshOut, ok := ParseToolOutput("netexec-json", readTestFixture(t, "apt/netexec_ssh.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NotContains(t, sshOut, "NetExecFixtureSecret")
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(sshOut), &parsed))
	require.Len(t, parsed.Results, 2)
	require.True(t, parsed.Results[0].Auth.Pwned)
	require.True(t, parsed.Results[0].Auth.Admin)
	require.False(t, parsed.Results[1].Auth.Pwned)
	require.False(t, parsed.Results[1].Auth.Admin)
	require.Equal(t, "bob", parsed.Results[1].Auth.Username)

	// More than 500 shares is truncated and bounded.
	var shares strings.Builder
	shares.WriteString("SMB  10.0.0.5  445  DC01  [*] Enumerated shares\n")
	for i := 0; i < 600; i++ {
		shares.WriteString("SMB  10.0.0.5  445  DC01  ")
		shares.WriteString(fmt.Sprintf("%-15s %-15s %s\n", fmt.Sprintf("share%03d", i), "READ", "fixture"))
	}
	out, ok = ParseToolOutput("netexec-json", []byte(shares.String()), 2<<20)
	require.True(t, ok)
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.Results[0].Shares, maxNetExecShares)

	// Oversize command output sets truncated and is bounded.
	var command strings.Builder
	command.WriteString("WINRM  10.0.0.6  5985  DC02  [*] Windows Server 2019\n")
	command.WriteString("WINRM  10.0.0.6  5985  DC02  [+] Executed command via cmd\n")
	command.WriteString("WINRM  10.0.0.6  5985  DC02  ")
	command.WriteString(strings.Repeat("A", maxNetExecCommandOutput+1024))
	command.WriteString("\n")
	out, ok = ParseToolOutput("netexec-json", []byte(command.String()), 2<<20)
	require.True(t, ok)
	parsed = netexecParsed{}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.LessOrEqual(t, len(parsed.Results[0].CommandOutput), maxNetExecCommandOutput)
}

func TestImpacketParsersFixturesRedactSecrets(t *testing.T) {
	t.Run("secretsdump", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-secretsdump", readTestFixture(t, "impacket_secretsdump.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		require.True(t, json.Valid([]byte(out)))
		for _, leaked := range []string{
			"31d6cfe0d16ae931b73c59d7e0c089c0",
			"aad3b435b51404eeaad3b435b51404ee",
			"1234567890abcdef1234567890abcdef",
			"1234567890abcdef",
			"PlainFixturePassword123",
			"ServiceClearText!",
			"UnknownClearText:With:Colons",
			"AspNetClearText",
			"SqsaAnswer",
			"FixtureCleartextSecret",
			"1234:abcd:efgh",
		} {
			require.NotContains(t, strings.ToLower(out), strings.ToLower(leaked))
		}
		var parsed impacketSecretsdumpParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-secretsdump", parsed.Parser)
		require.GreaterOrEqual(t, parsed.HashCount, 2)
		require.GreaterOrEqual(t, parsed.SecretCount, 1)
		require.GreaterOrEqual(t, parsed.KerberosKeyCount, 1)
		require.Contains(t, parsed.Principals, "Administrator")
		require.Contains(t, parsed.Principals, "alice")
		require.Contains(t, parsed.Principals, "CORP\\svc_backup")
		for _, section := range parsed.Sections {
			require.NotContains(t, strings.ToLower(section), "0x1234567890abcdef")
		}
	})

	t.Run("GetNPUsers", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-GetNPUsers", readTestFixture(t, "impacket_GetNPUsers.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		require.NotContains(t, strings.ToLower(out), "deadbeefdeadbeef")
		require.NotContains(t, strings.ToLower(out), "1234567890abcdef")
		var parsed impacketKerberosParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-GetNPUsers", parsed.Parser)
		require.Equal(t, 1, parsed.HashCount)
		require.Contains(t, parsed.Principals, "jdoe")
	})

	t.Run("GetUserSPNs", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-GetUserSPNs", readTestFixture(t, "impacket_GetUserSPNs.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		require.NotContains(t, strings.ToLower(out), "aabbccddeeff")
		require.NotContains(t, strings.ToLower(out), "deadbeefdeadbeef")
		var parsed impacketKerberosParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-GetUserSPNs", parsed.Parser)
		require.Equal(t, 1, parsed.HashCount)
		require.Contains(t, parsed.Principals, "svc_sql")
	})

	t.Run("smbclient", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-smbclient", readTestFixture(t, "impacket_smbclient.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		require.True(t, json.Valid([]byte(out)))
		require.NotContains(t, out, "SmbFixtureSecret")
		require.Contains(t, out, "IPC$")
		var parsed impacketTextParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-smbclient", parsed.Parser)
		require.NotEmpty(t, parsed.Lines)

		// HTML/control/oversize text stays bounded and HTML-escaped/sanitized.
		out, ok = ParseToolOutput("impacket-smbclient", []byte("<script>alert(1)</script>\x00\x1b[31mred"), 128)
		require.True(t, ok)
		require.LessOrEqual(t, len(out), 128)
		require.NotContains(t, out, "<script>")
		require.NotContains(t, out, "\x00")
		require.NotContains(t, out, "\x1b")
		require.True(t, json.Valid([]byte(out)))
	})

	t.Run("wmiexec", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-wmiexec", readTestFixture(t, "impacket_wmiexec.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		require.NotContains(t, out, "WmiFixtureSecret")
		require.Contains(t, out, "corp\\\\administrator")
		var parsed impacketTextParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-wmiexec", parsed.Parser)
		require.NotEmpty(t, parsed.Lines)

		many := strings.Repeat("whoami output line\n", 5000)
		out, ok = ParseToolOutput("impacket-wmiexec", []byte(many), 1024)
		require.True(t, ok)
		require.LessOrEqual(t, len(out), 1024)
		require.True(t, json.Valid([]byte(out)))
	})

	for _, name := range []string{"impacket-secretsdump", "impacket-GetNPUsers", "impacket-GetUserSPNs"} {
		for _, bad := range [][]byte{
			[]byte(`<html><body>login failed</body></html>`),
			[]byte("\x00\x01\x02"),
		} {
			out, ok := ParseToolOutput(name, bad, parsedOutputDefaultMaxBytes)
			require.False(t, ok, "%s %q", name, string(bad))
			require.Empty(t, out)
		}
	}
}

func TestImpacketLineParserFixturesAndActionParsers(t *testing.T) {
	t.Run("unified secretsdump", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-secrets", readTestFixture(t, "impacket_secretsdump.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed impacketSecretsdumpParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-secrets", parsed.Parser)
		require.Contains(t, parsed.Principals, "alice")
		for _, leaked := range []string{"8846f7eaee8fb117ad06bdd830b7586c", "FixtureCleartextSecret", "PlainFixturePassword123"} {
			require.NotContains(t, out, leaked)
		}
	})

	t.Run("asrep json", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-secrets", readTestFixture(t, "impacket_asrep.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed impacketKerberosParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-secrets", parsed.Parser)
		require.Equal(t, 2, parsed.HashCount)
		require.Contains(t, parsed.Principals, "jdoe")
		require.Contains(t, parsed.Principals, "svc_asrep")
		require.NotContains(t, out, "deadbeefdeadbeef")
	})

	t.Run("kerberoast", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-secrets", readTestFixture(t, "impacket_kerberoast.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed impacketKerberosParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-secrets", parsed.Parser)
		require.Equal(t, 1, parsed.HashCount)
		require.Contains(t, parsed.Principals, "svc_sql")
		require.NotContains(t, out, "aabbccddeeff")
	})

	t.Run("smbclient list json", func(t *testing.T) {
		out, ok := ParseToolOutput("impacket-smbclient-ls", readTestFixture(t, "apt/impacket_smbclient_ls.json"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed impacketSMBListParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-smbclient-ls", parsed.Parser)
		require.Len(t, parsed.Entries, 3)
		require.Equal(t, "IPC$", parsed.Entries[0].Name)
		require.False(t, parsed.Entries[2].IsDir)
	})

	t.Run("lookupsid bounded sanitized", func(t *testing.T) {
		input := "Impacket v0.13.1\n[*] Domain SID is: S-1-5-21-1\n498: CORP\\Enterprise Read-only Domain Controllers (SidTypeGroup)\n\x00\x1b[31m<script>alert(1)</script>"
		out, ok := ParseToolOutput("impacket-lookupsid", []byte(input), 512)
		require.True(t, ok)
		require.LessOrEqual(t, len(out), 512)
		require.NotContains(t, out, "\x00")
		require.NotContains(t, out, "<script>")
		var parsed impacketTextParsed
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "impacket-lookupsid", parsed.Parser)
	})

	t.Run("spns collected file", func(t *testing.T) {
		files := []CollectedFile{{Path: "/work/out/spns.txt", Data: readTestFixture(t, "apt/impacket_spns.txt")}}
		parsedAny, err := ParseToolOutputFiles("impacket-spns", files)
		require.NoError(t, err)
		encoded, err := json.Marshal(parsedAny)
		require.NoError(t, err)
		out := string(encoded)
		require.NotContains(t, out, "aabbccddeeff")
		require.NotContains(t, out, "feedface")
		var parsed impacketSPNsFileParsed
		require.NoError(t, json.Unmarshal(encoded, &parsed))
		require.Equal(t, "impacket-spns", parsed.Parser)
		require.Equal(t, 2, parsed.HashCount)
		require.Len(t, parsed.Entries, 2)
		require.Equal(t, "svc_sql", parsed.Entries[0].Principal)
	})

	for _, name := range []string{"impacket-secrets", "impacket-smbclient-ls", "impacket-lookupsid"} {
		for _, bad := range [][]byte{
			nil,
			[]byte(`{"entries":`),
			[]byte("<html>login failed</html>"),
			[]byte("\x00\x01\x02"),
			bytes.Repeat([]byte("A"), 1<<20),
		} {
			out, ok := ParseToolOutput(name, bad, 256)
			if ok {
				require.LessOrEqual(t, len(out), 256, "%s oversized output", name)
				require.True(t, json.Valid([]byte(out)), "%s invalid json", name)
			}
		}
	}
}

func TestBloodHoundSummaryAndFileParsers(t *testing.T) {
	out, ok := ParseToolOutput("bloodhound-summary", readTestFixture(t, "bloodhound.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var summary bloodhoundSummaryParsed
	require.NoError(t, json.Unmarshal([]byte(out), &summary))
	require.Equal(t, "bloodhound-summary", summary.Parser)
	require.Equal(t, 42, summary.Users)
	require.Equal(t, 7, summary.Groups)
	require.Equal(t, 3, summary.Computers)
	require.Equal(t, 1, summary.Domains)
	require.Equal(t, 2, summary.Gpos)
	require.Equal(t, 4, summary.Ous)
	require.Equal(t, 2, summary.Containers)
	require.False(t, summary.Truncated)

	out, ok = ParseToolOutput("bloodhound-summary", []byte("<html>not bloodhound</html>"), parsedOutputDefaultMaxBytes)
	require.False(t, ok)
	require.Empty(t, out)

	// BloodHound.py logs its summary to stderr; the executor feeds combined
	// stdout/stderr to bloodhound-summary so live output parses as structured.
	h := newHarness(t)
	formatted, extra, err := h.ex.formatOutput(h.ctx, testRunID, "bloodhound_collect", map[string]any{
		"domain": "corp.example", "credential_ref": "cred-1",
	}, sandbox.ToolRunResult{ExitCode: 0, Stderr: readTestFixture(t, "bloodhound.txt")}, &domain.ToolInvocation{})
	require.NoError(t, err)
	require.Empty(t, extra)
	var viaStderr bloodhoundSummaryParsed
	require.NoError(t, json.Unmarshal([]byte(formatted), &viaStderr))
	require.Equal(t, "bloodhound-summary", viaStderr.Parser)
	require.Equal(t, 42, viaStderr.Users)
	require.Equal(t, 1, viaStderr.Domains)

	files := []CollectedFile{
		{Path: "/work/out/bh/users.json", Data: readTestFixture(t, "bloodhound/users.json")},
		{Path: "/work/out/bh/groups.json", Data: readTestFixture(t, "bloodhound/groups.json")},
		{Path: "/work/out/bh/computers.json", Data: readTestFixture(t, "bloodhound/computers.json")},
		{Path: "/work/out/bh/domains.json", Data: readTestFixture(t, "bloodhound/domains.json")},
		{Path: "/work/out/bh/gpos.json", Data: readTestFixture(t, "bloodhound/gpos.json")},
		{Path: "/work/out/bh/ous.json", Data: readTestFixture(t, "bloodhound/ous.json")},
		{Path: "/work/out/bh/containers.json", Data: readTestFixture(t, "bloodhound/containers.json")},
	}
	res, err := ParseToolOutputFiles("bloodhound_collect", files)
	require.NoError(t, err)
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	require.True(t, json.Valid(encoded))
	for _, leaked := range []string{"bhFixtureSecret", "jdoe@CORP.EXAMPLE", "Domain Admins"} {
		require.NotContains(t, string(encoded), leaked)
	}
	var parsed bloodhoundFilesParsed
	require.NoError(t, json.Unmarshal(encoded, &parsed))
	require.False(t, parsed.Truncated)
	require.Len(t, parsed.Files, 7)
	byName := map[string]bloodhoundFileSummary{}
	for _, f := range parsed.Files {
		byName[f.Name] = f
	}
	require.Equal(t, 2, byName["users.json"].Users)
	require.Equal(t, 1, byName["groups.json"].Groups)
	require.Equal(t, 3, byName["computers.json"].Computers)
	require.Equal(t, 1, byName["domains.json"].Domains)
	require.Equal(t, 2, byName["gpos.json"].Gpos)
	require.Equal(t, 4, byName["ous.json"].Ous)
	require.Equal(t, 2, byName["containers.json"].Containers)

	// Alias used by parser-name callers is registered too.
	res, err = ParseToolOutputFiles("bloodhound-files", files[:1])
	require.NoError(t, err)
	require.NotNil(t, res)

	// Oversize/malformed/bad paths fail closed.
	badCases := []struct {
		name  string
		files []CollectedFile
	}{
		{"no files", nil},
		{"too many files", append(append(append([]CollectedFile(nil), files...), files[0]), files[0])},
		{"non-json", []CollectedFile{{Path: "/work/out/bh/users.txt", Data: []byte(`{}`)}}},
		{"traversal path", []CollectedFile{{Path: "/work/out/bh/../users.json", Data: readTestFixture(t, "bloodhound/users.json")}}},
		{"invalid json", []CollectedFile{{Path: "/work/out/bh/users.json", Data: []byte(`{`)}}},
		{"trailing json", []CollectedFile{{Path: "/work/out/bh/users.json", Data: []byte(`{"data":[]} trailing`)}}},
		{"missing data", []CollectedFile{{Path: "/work/out/bh/users.json", Data: []byte(`{"meta":{"type":"users"}}`)}}},
		{"data not array", []CollectedFile{{Path: "/work/out/bh/users.json", Data: []byte(`{"data":{}}`)}}},
		{"entry not object", []CollectedFile{{Path: "/work/out/bh/users.json", Data: []byte(`{"data":[1]}`)}}},
		{"oversize entry", []CollectedFile{{Path: "/work/out/bh/users.json", Data: bytes.Repeat([]byte(" "), maxAptParserInputBytes+1)}}},
		{"oversize data", []CollectedFile{{Path: "/work/out/bh/users.json", Data: []byte(`{"data":[` + strings.Repeat(`{"x":1},`, maxBloodHoundEntries+5) + `{"x":1}]}`)}}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseToolOutputFiles("bloodhound_collect", tc.files)
			if tc.name == "oversize data" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}

func TestCertipyJSONParserAndFileParser(t *testing.T) {
	fixture := readTestFixture(t, "certipy.json")
	out, ok := ParseToolOutput("certipy-json", fixture, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "CertipyFixtureSecret")
	require.Contains(t, out, "[REDACTED]")
	var parsed certipyParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "certipy-json", parsed.Parser)
	require.False(t, parsed.Truncated)
	require.NotEmpty(t, parsed.Findings)
	var foundESC1, foundESC7, foundESC13 bool
	for _, f := range parsed.Findings {
		switch f.Vulnerability {
		case "ESC1":
			foundESC1 = true
			require.Equal(t, "certificate_template", f.Category)
			require.Equal(t, "VulnTemplate", f.Name)
		case "ESC7":
			foundESC7 = true
			require.Equal(t, "certificate_authority", f.Category)
			require.NotContains(t, f.Detail, "CertipyFixtureSecret")
		case "ESC13":
			foundESC13 = true
			require.Equal(t, "issuance_policy", f.Category)
		}
	}
	require.True(t, foundESC1 && foundESC7 && foundESC13)

	for _, tc := range []CollectedFile{
		{Path: "/work/out/certipy.json", Data: fixture},
		{Path: "/work/out/certipy_Certipy.json", Data: fixture},
	} {
		res, err := ParseToolOutputFiles("certipy_action", []CollectedFile{tc})
		require.NoError(t, err, tc.Path)
		encoded, err := json.Marshal(res)
		require.NoError(t, err)
		require.Contains(t, string(encoded), "ESC1")
		require.NotContains(t, string(encoded), "CertipyFixtureSecret")
		res, err = ParseToolOutputFiles("certipy-json", []CollectedFile{tc})
		require.NoError(t, err)
		require.NotNil(t, res)
	}

	badFiles := []struct {
		name  string
		files []CollectedFile
	}{
		{"no files", nil},
		{"multiple files", []CollectedFile{{Path: "/work/out/certipy.json", Data: fixture}, {Path: "/work/out/other.json", Data: fixture}}},
		{"pfx rejected", []CollectedFile{{Path: "/work/out/certipy.pfx", Data: fixture}}},
		{"key rejected", []CollectedFile{{Path: "/work/out/certipy.key", Data: fixture}}},
		{"ccache rejected", []CollectedFile{{Path: "/work/out/certipy.ccache", Data: fixture}}},
		{"pem rejected", []CollectedFile{{Path: "/work/out/certipy.pem", Data: fixture}}},
		{"non json ext", []CollectedFile{{Path: "/work/out/certipy.txt", Data: fixture}}},
		{"traversal", []CollectedFile{{Path: "/work/out/../certipy.json", Data: fixture}}},
		{"malformed json", []CollectedFile{{Path: "/work/out/certipy.json", Data: []byte(`{`)}}},
		{"trailing", []CollectedFile{{Path: "/work/out/certipy.json", Data: []byte(`{"Certificate Templates":{}} trailing`)}}},
		{"wrong section type", []CollectedFile{{Path: "/work/out/certipy.json", Data: []byte(`{"Certificate Templates":"oops"}`)}}},
		{"entry not object", []CollectedFile{{Path: "/work/out/certipy.json", Data: []byte(`{"Certificate Templates":{"0":"oops"}}`)}}},
		{"unrecognized json", []CollectedFile{{Path: "/work/out/certipy.json", Data: []byte(`{"hello":"world"}`)}}},
		{"oversize", []CollectedFile{{Path: "/work/out/certipy.json", Data: bytes.Repeat([]byte(" "), maxAptParserInputBytes+1)}}},
	}
	for _, tc := range badFiles {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseToolOutputFiles("certipy_action", tc.files)
			require.Error(t, err)
		})
	}
	for _, bad := range [][]byte{
		[]byte(`{`),
		[]byte(`{"Certificate Templates":{}} trailing`),
		[]byte(`{"hello":"world"}`),
		[]byte(`<html>not json</html>`),
	} {
		out, ok := ParseToolOutput("certipy-json", bad, parsedOutputDefaultMaxBytes)
		require.False(t, ok, string(bad))
		require.Empty(t, out)
	}
}

func TestKerbruteParserAndEvilWinRMText(t *testing.T) {
	out, ok := ParseToolOutput("kerbrute-text", readTestFixture(t, "kerbrute.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	var parsed kerbruteParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "kerbrute-text", parsed.Parser)
	require.Equal(t, []string{"jdoe", "svc_sql"}, parsed.ValidUsers)
	require.Equal(t, []string{"nobody"}, parsed.InvalidUsers)
	require.Equal(t, 100, parsed.Tested)
	require.Equal(t, 2, parsed.Valid)
	require.False(t, parsed.Truncated)

	for _, bad := range [][]byte{
		[]byte("\x00\x01"),
		[]byte(""),
	} {
		out, ok := ParseToolOutput("kerbrute-text", bad, parsedOutputDefaultMaxBytes)
		require.False(t, ok, string(bad))
		require.Empty(t, out)
	}

	// Unrecognized printable output degrades to a bounded sanitized snippet
	// instead of failing open with raw bytes.
	out, ok = ParseToolOutput("kerbrute-text", []byte(`<html>not kerbrute</html>`), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.Contains(t, out, `"parser":"kerbrute-text"`)
	require.Contains(t, out, "lines")

	// Valid output with malicious control/HTML/secret content is bounded and
	// sanitized/redacted.
	raw := []byte("Version: 1.0.3\n2026/12/18 > [+] VALID USERNAME: user@CORP.EXAMPLE\x1b[31m\npassword=KerbruteSecret\n")
	out, ok = ParseToolOutput("kerbrute-text", raw, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NotContains(t, out, "KerbruteSecret")
	require.NotContains(t, out, "\x1b")

	out, ok = ParseToolOutput("evil-winrm-text", readTestFixture(t, "evil_winrm.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, "EvilFixtureSecret")
	require.Contains(t, out, "corp\\\\administrator")
	var textParsed impacketTextParsed
	require.NoError(t, json.Unmarshal([]byte(out), &textParsed))
	require.Equal(t, "evil-winrm-text", textParsed.Parser)
	require.NotEmpty(t, textParsed.Lines)
}

func TestAPTCollectFilesResolvers(t *testing.T) {
	bh, ok := toolcatalog.Get("bloodhound_collect")
	require.True(t, ok)
	fn, ok := lookupCollectFiles("bloodhound_collect")
	require.True(t, ok)
	paths, err := fn(bh, map[string]any{"zip": true})
	require.NoError(t, err)
	require.Equal(t, []string{"/work/out/bh.zip"}, paths)
	paths, err = fn(bh, map[string]any{"zip": false})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/work/out/bh/users.json",
		"/work/out/bh/groups.json",
		"/work/out/bh/computers.json",
		"/work/out/bh/domains.json",
	}, paths)
	paths, err = fn(bh, map[string]any{"zip": false, "collection": "All"})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/work/out/bh/users.json",
		"/work/out/bh/groups.json",
		"/work/out/bh/computers.json",
		"/work/out/bh/domains.json",
		"/work/out/bh/gpos.json",
		"/work/out/bh/ous.json",
		"/work/out/bh/containers.json",
	}, paths)
	for _, p := range paths {
		require.True(t, strings.HasPrefix(p, "/work/out/bh/"), p)
		require.True(t, strings.HasSuffix(p, ".json"), p)
		require.NotContains(t, p, "..")
	}

	certipy, ok := toolcatalog.Get("certipy_action")
	require.True(t, ok)
	fn, ok = lookupCollectFiles("certipy_action")
	require.True(t, ok)
	for _, action := range []string{"find", "enum_ca"} {
		paths, err = fn(certipy, map[string]any{"action": action})
		require.NoError(t, err, action)
		require.Equal(t, []string{"/work/out/certipy_Certipy.json"}, paths, action)
	}
	paths, err = fn(certipy, map[string]any{"action": "auth"})
	require.NoError(t, err)
	require.Empty(t, paths)
	for _, action := range []string{"ca", "req", "account", "bogus"} {
		_, err = fn(certipy, map[string]any{"action": action})
		require.Error(t, err, action)
	}

	impacket, ok := toolcatalog.Get("impacket_action")
	require.True(t, ok)
	fn, ok = lookupCollectFiles("impacket_action")
	require.True(t, ok)
	paths, err = fn(impacket, map[string]any{"action": "GetUserSPNs"})
	require.NoError(t, err)
	require.Equal(t, []string{"/work/out/spns.txt"}, paths)
	paths, err = fn(impacket, map[string]any{"action": "secretsdump"})
	require.NoError(t, err)
	require.Empty(t, paths)
}

func TestAPTParserRegistryDuplicateFailClosed(t *testing.T) {
	// Registered parsers must not be silently overwritten; re-registering a
	// built-in APT parser fails closed.
	for _, name := range []string{
		"nmap-xml", "netexec-json", "impacket-secretsdump", "impacket-GetNPUsers",
		"impacket-GetUserSPNs", "impacket-smbclient", "impacket-wmiexec",
		"impacket-secrets", "impacket-smbclient-ls", "impacket-lookupsid", "impacket-spns",
		"bloodhound-summary", "certipy-json", "kerbrute-text", "evil-winrm-text", "winrm-ps",
	} {
		require.Error(t, RegisterParser(name, func([]byte, int) (string, bool) { return "", false }), name)
	}
	for _, tool := range []string{"bloodhound_collect", "bloodhound-files", "certipy_action", "certipy-json", "impacket-spns"} {
		require.Error(t, RegisterFileParser(tool, func([]CollectedFile) (any, error) { return nil, nil }), tool)
	}
}

func TestAPTManifestImageRegistryChecksum(t *testing.T) {
	spec, ok := sandbox.LookupToolImage("pwnix-tools-apt:local")
	require.True(t, ok, "pwnix-tools-apt:local must be registered in the lazy tool image registry")
	for _, name := range []string{"nmap_scan", "netexec_action", "impacket_action", "bloodhound_collect", "certipy_action", "kerbrute_enum", "winrm_powershell"} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, name)
		require.Equal(t, spec.ImageRef, m.Image, name)
		require.Equal(t, spec.Checksum, m.Checksum, name)
	}
}

func TestAPTParserSelectionAndManifestParsers(t *testing.T) {
	for action, want := range map[string]string{
		"secretsdump":  "impacket-secrets",
		"GetNPUsers":   "impacket-secrets",
		"GetUserSPNs":  "impacket-spns",
		"smbclient_ls": "impacket-smbclient-ls",
		"wmiexec":      "impacket-wmiexec",
		"lookupsid":    "impacket-lookupsid",
	} {
		require.Equal(t, want, outputParserForToolWithArgs("impacket_action", map[string]any{"action": action}), action)
	}
	require.Equal(t, "nmap-xml", outputParserForTool("nmap_scan"))
	require.Equal(t, "netexec-json", outputParserForTool("netexec_action"))

	for name, fixture := range map[string]string{
		"nmap_scan":          "nmap.xml",
		"netexec_action":     "netexec.json",
		"impacket_action":    "impacket_secretsdump.txt",
		"bloodhound_collect": "bloodhound.txt",
		"certipy_action":     "certipy.json",
		"kerbrute_enum":      "kerbrute.txt",
		"winrm_powershell":   "apt/winrm_ps.txt",
	} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, name)
		out, ok := ParseToolOutput(m.OutputParser, readTestFixture(t, fixture), parsedOutputDefaultMaxBytes)
		require.True(t, ok, "%s parser %q", name, m.OutputParser)
		require.True(t, json.Valid([]byte(out)), name)
	}
}

func TestAPTGatewayManifestScopePortsAndL3(t *testing.T) {
	nmap, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	withGatewayManifest(t, nmap)
	requestFor := func(h *harness, args, approvalID string) ExecuteRequest {
		req := gatewayRequest(h, approvalID, args)
		req.ToolName = nmap.Name
		return req
	}

	t.Run("l3 gateway disabled denies before container", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		req := requestFor(h, `{"targets":["10.20.30.40"],"ports":"8080"}`, "")
		req.Policy.L3GatewayEnabled = false
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("manifest ports subset of explicit scope ports allowed", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		args := `{"targets":["10.20.30.40"],"ports":"8080"}`
		are := h.requireApproval(requestFor(h, args, ""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-nmap", ExitCode: 0, Stdout: []byte("<nmaprun/>")})
		_, err := h.ex.Execute(h.ctx, requestFor(h, args, are.ApprovalID))
		require.NoError(t, err)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.True(t, specs[0].Gateway)
		snaps := guard.getSnapshots()
		require.Len(t, snaps, 1)
		eng := snaps[0].Engagements[testEngagementID]
		require.Empty(t, eng.DNSAllow)
		require.Equal(t, 1, len(eng.Allow))
		require.Equal(t, "10.20.30.40", eng.Allow[0].IP)
		require.Equal(t, "8080", eng.Allow[0].Port)
		require.Equal(t, "tcp", eng.Allow[0].Protocol)
	})

	t.Run("manifest ports outside scope ports denied", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["10.20.30.40"],"ports":"8080,9090"}`, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("scope rule without explicit ports denied", func(t *testing.T) {
		h, guard, _, _ := setupGatewayHarness(t)
		h.scopeRules = []domain.ScopeRule{{
			ID: "rule-no-ports", EngagementID: testEngagementID,
			Type: domain.ScopeIP, Value: "10.20.30.40",
		}}
		_, err := h.ex.Execute(h.ctx, requestFor(h, `{"targets":["10.20.30.40"],"ports":"8080"}`, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("certipy metadata ports derive exact gateway rules", func(t *testing.T) {
		certipy, ok := toolcatalog.Get("certipy_action")
		require.True(t, ok)
		withGatewayManifest(t, certipy)
		h, guard, _, _ := setupGatewayHarness(t)
		h.scopeRules = []domain.ScopeRule{{
			ID: "rule-cert-ports", EngagementID: testEngagementID,
			Type: domain.ScopeIP, Value: "10.20.30.51", Ports: "88,389,636",
		}}
		h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
		}}
		req := func(approvalID string) ExecuteRequest {
			r := gatewayRequest(h, approvalID, `{"action":"find","target":"10.20.30.51","credential_ref":"cred-1"}`)
			r.ToolName = certipy.Name
			return r
		}
		are := h.requireApproval(req(""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-certipy", ExitCode: 0})
		_, err := h.ex.Execute(h.ctx, req(are.ApprovalID))
		require.NoError(t, err)
		snaps := guard.getSnapshots()
		require.Len(t, snaps, 1)
		eng := snaps[0].Engagements[testEngagementID]
		require.Len(t, eng.Allow, 2)
		for _, rule := range eng.Allow {
			require.Equal(t, "10.20.30.51", rule.IP)
			require.Equal(t, "tcp", rule.Protocol)
			require.Contains(t, []string{"389", "636"}, rule.Port)
		}
		require.NotEmpty(t, h.sb.getRunSpecs())
	})
}

func TestAPTKerbruteDataStagingManifest(t *testing.T) {
	h := newHarness(t)
	m, ok := toolcatalog.Get("kerbrute_enum")
	require.True(t, ok)
	require.Equal(t, []string{"users-small", "passwords-small"}, m.DataInputs)
	stager := &fakeDataStager{data: map[string][]byte{
		"users-small":     []byte("jdoe\n"),
		"passwords-small": []byte("Summer2026!\n"),
	}}
	h.ex.DataStager = stager
	for name, args := range map[string]map[string]any{
		"default userenum": {"action": "userenum", "domain": "corp.example", "dc": "10.0.0.5"},
		"users wordlist field": {
			"action": "userenum", "domain": "corp.example", "dc": "10.0.0.5", "users_wordlist_id": "users-small",
		},
		"passwordspray both lists": {
			"action": "passwordspray", "domain": "corp.example", "dc": "10.0.0.5",
			"users_wordlist_id": "users-small", "passwords_wordlist_id": "passwords-small",
		},
		"legacy wordlist field": {
			"action": "userenum", "domain": "corp.example", "dc": "10.0.0.5", "wordlist_id": "users-small",
		},
	} {
		t.Run(name, func(t *testing.T) {
			readOnly, ids, err := h.ex.stageDataInputs(h.ctx, m, args)
			require.NoError(t, err)
			require.Equal(t, []string{"users-small", "passwords-small"}, ids)
			require.Equal(t, "jdoe\n", string(readOnly["/work/data/users-small"]))
			require.Equal(t, "Summer2026!\n", string(readOnly["/work/data/passwords-small"]))
		})
	}
	require.NotEmpty(t, stager.callsSnapshot())
}

func TestAPTImpacketSmbclientReadOnlyInputStaging(t *testing.T) {
	h := newHarness(t)
	m, ok := toolcatalog.Get("impacket_action")
	require.True(t, ok)
	h.ex.DataStager = &fakeDataStager{data: map[string][]byte{"users-small": []byte("jdoe\n")}}
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
	}}
	raw := json.RawMessage(`{"action":"smbclient_ls","target":"10.20.30.40","credential_ref":"cred-1","share":"C$","path":"finance"}`)
	argv, err := m.BuildArgs(raw)
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt/bin/pwnix-impacket-smbclient-ls.py", "--target", "10.20.30.40",
		"--share", "C$", "--path", "finance", "--user", "{{PWNIX_CRED_USER}}",
		"--domain", "{{PWNIX_CRED_DOMAIN}}", "--cred-file", "/work/.rt/cred.json",
	}, argv)
	var argsObj map[string]any
	require.NoError(t, json.Unmarshal(raw, &argsObj))
	prep, err := h.ex.prepareRun(h.ctx, m, argsObj, argv, "cred-1", testEngagementID, domain.ToolInvocation{}, "")
	require.NoError(t, err)
	require.Equal(t, map[string][]byte{"/work/data/users-small": []byte("jdoe\n")}, prep.readOnlyFiles)
	require.Equal(t, []string{"users-small"}, prep.stagedDatasetIDs)
}
