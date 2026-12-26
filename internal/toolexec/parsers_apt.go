package toolexec

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"pwnix/internal/intel"
	"pwnix/internal/toolcatalog"
)

const (
	maxAptParserInputBytes    = 4 << 20
	maxAptTextInputBytes      = 2 << 20
	maxAptTextLines           = 200
	maxAptTextLineRunes       = 512
	maxAptPrincipals          = 500
	maxNmapHosts              = 256
	maxNmapPorts              = 2048
	maxNmapScriptsPerPort     = 8
	maxNmapScriptOutputBytes  = 4096
	maxNmapEntityDecodePasses = 8
	maxNmapHostnames          = 16
	maxNmapOSMatches          = 16
	maxBloodHoundFiles        = 8
	maxBloodHoundEntries      = 10000
	maxCertipyFindings        = 500
	maxBloodHoundZipBytes     = 4 << 20
	maxBloodHoundZipFile      = 2 << 20
	maxBloodHoundZipTotal     = 8 << 20
	maxCertipyObjects         = 500
	maxCertipyResultDepth     = 16
	maxCertipyResultKeys      = 200
	maxCertipyStringRunes     = 512
)

// ErrOutputTooLarge marks collected output that exceeds a bounded cap. The
// stable reason code is "output_too_large".
var ErrOutputTooLarge = errors.New("output_too_large")

var (
	aptANSIRe            = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	nmapBenignDoctypeRe  = regexp.MustCompile(`(?i)^<!DOCTYPE\s+nmaprun\s*>$`)
	secretsdumpHashRe    = regexp.MustCompile(`^([^:\s]+):([0-9]+):([^:]*):([^:]*):`)
	secretsdumpDCC2Re    = regexp.MustCompile(`^\$DCC2\$\d+#([^#]+)#`)
	secretsdumpKerberoRe = regexp.MustCompile(`^([^:\s]+):((?:des|aes|rc4)[A-Za-z0-9-]*):`)
	secretsdumpLSAUserRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+\\[A-Za-z0-9_.$-]+):`)
	secretsdumpSectionRe = regexp.MustCompile(`^\[\*\]\s+(.+)$`)
	aptHexValueRe        = regexp.MustCompile(`(?i)0x[0-9a-f]{8,}`)
	krb5ASREPRe          = regexp.MustCompile(`\$krb5asrep\$(?:[0-9]+\$)?([^:$]+):`)
	krb5TGSRe            = regexp.MustCompile(`\$krb5tgs\$`)
	bloodhoundFoundRe    = regexp.MustCompile(`(?i)\bFound\s+([0-9]+)\s+(users|groups|computers|domains|gpos|ous|containers)\b`)
	kerbruteValidRe      = regexp.MustCompile(`\bVALID USERNAME:\s*([^\s]+)`)
	kerbruteInvalidRe    = regexp.MustCompile(`\bINVALID USERNAME:\s*([^\s]+)`)
	kerbruteLoginRe      = regexp.MustCompile(`\bVALID LOGIN:\s*([^\s:]+)`)
	kerbruteBadLoginRe   = regexp.MustCompile(`\bINVALID LOGIN:\s*([^\s:]+)`)
	kerbruteDoneRe       = regexp.MustCompile(`Done!\s+Tested\s+([0-9]+)\s+[A-Za-z]+\s+\(([0-9]+)\s+valid\)`)
	clixmlSTagRe         = regexp.MustCompile(`(?s)<S(?:\s[^>]*)?>(.*?)</S>`)
	clixmlEscapeRe       = regexp.MustCompile(`_x([0-9A-Fa-f]{4})_`)
	clixmlTagRe          = regexp.MustCompile(`<[^>]*>`)
)

func init() {
	mustRegisterAPTParser("nmap-xml", parseNmapXMLOutput)
	// NetExec 1.5.1 has no --json flag, so netexec-json also consumes its
	// stable text status lines (see parseNetExecJSONOutput). netexec-text is
	// the explicit fallback registration for callers that request it.
	mustRegisterAPTParser("netexec-json", parseNetExecJSONOutput)
	mustRegisterAPTParser("netexec-text", parseNetExecTextOutput)
	mustRegisterAPTParser("impacket-secretsdump", parseImpacketSecretsdumpOutput)
	mustRegisterAPTParser("impacket-GetNPUsers", parseImpacketGetNPUsersOutput)
	mustRegisterAPTParser("impacket-GetUserSPNs", parseImpacketGetUserSPNsOutput)
	mustRegisterAPTParser("impacket-smbclient", parseImpacketSmbclientOutput)
	mustRegisterAPTParser("impacket-wmiexec", parseImpacketWmiexecOutput)
	mustRegisterAPTParser("impacket-secrets", parseImpacketSecretsOutput)
	mustRegisterAPTParser("impacket-smbclient-ls", parseImpacketSMBListOutput)
	mustRegisterAPTParser("impacket-lookupsid", parseImpacketLookupsidOutput)
	mustRegisterAPTParser("impacket-rpcdump", parseImpacketRPCDumpOutput)
	mustRegisterAPTParser("impacket-spns", parseImpacketSPNsText)
	mustRegisterAPTParser("bloodhound-summary", parseBloodHoundSummaryOutput)
	mustRegisterAPTParser("certipy-json", parseCertipyJSONOutput)
	mustRegisterAPTParser("kerbrute-text", parseKerbruteTextOutput)
	mustRegisterAPTParser("evil-winrm-text", parseEvilWinRMTextOutput)
	mustRegisterAPTParser("winrm-ps", parseWinRMPowerShellOutput)

	mustRegisterAPTFileParser("bloodhound_collect", parseBloodHoundFiles)
	mustRegisterAPTFileParser("bloodhound-files", parseBloodHoundFiles)
	mustRegisterAPTFileParser("certipy_action", parseCertipyFiles)
	mustRegisterAPTFileParser("certipy-json", parseCertipyFiles)
	mustRegisterAPTFileParser("impacket-spns", parseImpacketSPNsFiles)

	mustRegisterAPTCollectFiles("bloodhound_collect", bloodhoundCollectFiles)
	mustRegisterAPTCollectFiles("certipy_action", certipyCollectFiles)
	mustRegisterAPTCollectFiles("impacket_action", impacketCollectFiles)
}

// outputParserForToolWithArgs chooses the registered parser for pack tools
// whose manifest exposes multiple actions with distinct output formats.
func outputParserForToolWithArgs(toolName string, argsObj map[string]any) string {
	if toolName == "impacket_action" {
		action, _ := argsObj["action"].(string)
		switch action {
		case "secretsdump", "GetNPUsers":
			return "impacket-secrets"
		case "GetUserSPNs":
			return "impacket-spns"
		case "smbclient_ls":
			return "impacket-smbclient-ls"
		case "wmiexec":
			return "impacket-wmiexec"
		case "lookupsid":
			return "impacket-lookupsid"
		case "rpcdump":
			return "impacket-rpcdump"
		}
	}
	return outputParserForTool(toolName)
}

func mustRegisterAPTParser(name string, fn ParserFunc) {
	if err := RegisterParser(name, fn); err != nil {
		panic(fmt.Sprintf("toolexec: register APT parser %s: %v", name, err))
	}
}

func mustRegisterAPTFileParser(tool string, fn FileParserFunc) {
	if err := RegisterFileParser(tool, fn); err != nil {
		panic(fmt.Sprintf("toolexec: register APT file parser %s: %v", tool, err))
	}
}

func mustRegisterAPTCollectFiles(tool string, fn CollectFilesFunc) {
	if err := RegisterCollectFiles(tool, fn); err != nil {
		panic(fmt.Sprintf("toolexec: register APT collect files resolver %s: %v", tool, err))
	}
}

func bloodhoundCollectFiles(_ toolcatalog.Manifest, args map[string]any) ([]string, error) {
	zipOutput, _ := args["zip"].(bool)
	if zipOutput {
		return []string{"/work/out/bh.zip"}, nil
	}
	// Pinned BloodHound.py Default collection writes users/groups/computers/
	// domains; All adds gpos/ous/containers. The wrapper normalizes these
	// timestamped outputs to /work/out/bh/<kind>.json.
	paths := []string{
		"/work/out/bh/users.json",
		"/work/out/bh/groups.json",
		"/work/out/bh/computers.json",
		"/work/out/bh/domains.json",
	}
	if collection, _ := args["collection"].(string); collection == "All" {
		paths = append(paths,
			"/work/out/bh/gpos.json",
			"/work/out/bh/ous.json",
			"/work/out/bh/containers.json",
		)
	}
	return paths, nil
}

func certipyCollectFiles(_ toolcatalog.Manifest, args map[string]any) ([]string, error) {
	action, _ := args["action"].(string)
	switch action {
	case "find", "enum_ca":
		// The Task 3 wrapper rewrites -output /work/out/certipy to the
		// relative prefix "certipy" with cwd /work/out, producing this exact
		// JSON path. Only sanitized parsed JSON is persisted.
		return []string{"/work/out/certipy_Certipy.json"}, nil
	case "auth":
		// The auth helper emits sanitized JSON on stdout only; no PFX,
		// ccache or private-key file is ever collected.
		return nil, nil
	default:
		return nil, fmt.Errorf("certipy_action action %q is not allowlisted", action)
	}
}

func impacketCollectFiles(_ toolcatalog.Manifest, args map[string]any) ([]string, error) {
	action, _ := args["action"].(string)
	if action == "GetUserSPNs" {
		return []string{"/work/out/spns.txt"}, nil
	}
	return nil, nil
}

func aptParseJSONString(v any) (string, bool) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func aptStripANSI(s string) string {
	return aptANSIRe.ReplaceAllString(s, "")
}

func aptCleanLine(raw string, maxRunes int) string {
	line := aptStripANSI(raw)
	line = strings.TrimRight(line, "\r")
	line = strings.ReplaceAll(line, "\x00", " ")
	return cleanParsedText(line, maxRunes)
}

func aptInputRawLines(input []byte) ([]string, bool) {
	if len(input) == 0 || !utf8.Valid(input) {
		return nil, len(input) == 0
	}
	truncated := false
	data := input
	if len(data) > maxAptTextInputBytes {
		data = data[:maxAptTextInputBytes]
		truncated = true
	}
	rawLines := strings.Split(string(data), "\n")
	if len(rawLines) > maxAptTextLines*10 {
		rawLines = rawLines[:maxAptTextLines*10]
		truncated = true
	}
	lines := make([]string, 0, len(rawLines))
	for _, raw := range rawLines {
		line := aptStripANSI(raw)
		line = strings.TrimRight(line, "\r")
		line = strings.ReplaceAll(line, "\x00", " ")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines, truncated
}

func aptInputLines(input []byte) ([]string, bool) {
	rawLines, truncated := aptInputRawLines(input)
	lines := make([]string, 0, len(rawLines))
	for _, raw := range rawLines {
		line := aptCleanLine(raw, maxAptTextLineRunes)
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines, truncated
}

func aptMarshalNormalized(name string, v any) (string, bool) {
	_ = name
	return aptParseJSONString(v)
}

// ---------------------------------------------------------------------------
// nmap XML
// ---------------------------------------------------------------------------

type nmapScript struct {
	ID     string `json:"id"`
	Output string `json:"output"`
}

type nmapPort struct {
	Port      int          `json:"port"`
	Protocol  string       `json:"protocol"`
	State     string       `json:"state"`
	Service   string       `json:"service"`
	Product   string       `json:"product"`
	Version   string       `json:"version"`
	Extrainfo string       `json:"extrainfo"`
	Method    string       `json:"method"`
	Scripts   []nmapScript `json:"scripts"`
}

type nmapOSMatch struct {
	Name     string `json:"name"`
	Accuracy string `json:"accuracy,omitempty"`
}

type nmapHost struct {
	Address   string        `json:"address"`
	Hostnames []string      `json:"hostnames"`
	Status    string        `json:"status"`
	Ports     []nmapPort    `json:"ports"`
	OSMatches []nmapOSMatch `json:"os_matches"`
}

type nmapParsed struct {
	Parser    string     `json:"parser"`
	Hosts     []nmapHost `json:"hosts"`
	Truncated bool       `json:"truncated"`
}

func nmapAttr(attrs []xml.Attr, local string) string {
	for _, attr := range attrs {
		if strings.EqualFold(attr.Name.Local, local) {
			return attr.Value
		}
	}
	return ""
}

// nmapStripControls removes ANSI escapes and control characters before secret
// redaction. Removing (not replacing with a space) matters: an obfuscated
// "pass&#x09;word=secret" must become "password=secret" so the generic key
// pattern still redacts it.
func nmapStripControls(raw string) string {
	s := strings.ToValidUTF8(aptStripANSI(raw), "")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xFFFE || r == 0xFFFF {
			return -1
		}
		return r
	}, s)
}

// nmapClean sanitizes and redacts one nmap field, capped by runes.
func nmapClean(raw string, maxRunes int) string {
	return cleanParsedText(nmapStripControls(raw), maxRunes)
}

// nmapScriptOutput enforces the 4 KiB byte bound (not a rune bound) after
// control stripping and redaction, truncating on a UTF-8 boundary.
func nmapScriptOutput(raw string, maxBytes int) (string, bool) {
	cleaned := cleanParsedText(nmapStripControls(raw), 0)
	if len(cleaned) <= maxBytes {
		return cleaned, false
	}
	const ellipsis = "…"
	cut := maxBytes - len(ellipsis)
	if cut < 0 {
		cut = 0
	}
	bounded := truncateUTF8Bytes(cleaned, cut) + ellipsis
	if len(bounded) > maxBytes {
		bounded = truncateUTF8Bytes(bounded, maxBytes)
	}
	return bounded, true
}

// nmapDropIncompleteEntity removes a trailing unterminated entity reference
// that malformed/truncated XML fallback text can contain.
func nmapDropIncompleteEntity(s string) string {
	idx := strings.LastIndex(s, "&")
	if idx < 0 || strings.Contains(s[idx:], ";") {
		return s
	}
	for _, r := range s[idx+1:] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '#' || r == 'x' || r == 'X') {
			return s
		}
	}
	return s[:idx]
}

// nmapDecodeText repeatedly decodes named/numeric XML references to a stable
// point (nmap XML-escapes NSE output, so a second entity layer is common),
// stripping controls on every pass. Exact redaction runs before the first
// strip so secrets containing tabs/newlines still match, then again after
// generic redaction.
func nmapDecodeText(s string, redactor intel.Redactor) string {
	// Decode entities before any redaction: generic/byte redaction on a
	// half-decoded value stops at the entity semicolon and leaves the tail.
	// Exact redaction runs before controls are stripped so secrets containing
	// tabs/newlines still match; generic redaction then sees joined keys.
	for i := 0; i < maxNmapEntityDecodePasses; i++ {
		next := html.UnescapeString(s)
		if next == s {
			break
		}
		s = next
	}
	if redactor != nil {
		s = redactor.RedactString(s)
	}
	s = nmapStripControls(s)
	s = intel.RedactSecrets(s, nil)
	if redactor != nil {
		s = redactor.RedactString(s)
	}
	return s
}

// nmapSanitizeValue applies bounded entity decoding, control/ANSI stripping
// and generic plus exact redaction to one decoded XML value.
func nmapSanitizeValue(s string, redactor intel.Redactor) string {
	return nmapDecodeText(s, redactor)
}

// nmapSanitizeRawText is the fallback for malformed XML: decode named/numeric
// references first so encoded credentials become visible to redaction, and
// drop trailing incomplete entity references.
func nmapSanitizeRawText(input []byte, redactor intel.Redactor) []byte {
	// Do not drop the trailing reference before decoding: html.UnescapeString
	// accepts some semicolonless trailing references and decoding first lets
	// an unterminated quoted value close and redact.
	s := strings.ToValidUTF8(string(input), "")
	s = nmapDecodeText(s, redactor)
	s = nmapDropIncompleteEntity(s)
	return []byte(s)
}

// nmapSanitizeRawXML tokenizes raw XML, sanitizes every attribute and text
// value with the parser's control rules plus generic/exact redaction, and
// re-encodes valid XML. This handles &quot;/&apos;/&amp;/&lt;/&gt; and numeric
// references that byte-level redaction cannot see, while preserving element
// names, namespaces, attributes and script structure. Malformed XML falls back
// to a fully unescaped text sanitizer so fallback snippets do not leak either.
func nmapSanitizeRawXML(input []byte, redactor intel.Redactor) []byte {
	if len(input) == 0 {
		return input
	}
	dec := xml.NewDecoder(bytes.NewReader(input))
	dec.Strict = true
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nmapSanitizeRawText(input, redactor)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			for i := range t.Attr {
				t.Attr[i].Value = nmapSanitizeValue(t.Attr[i].Value, redactor)
			}
			if err := enc.EncodeToken(t); err != nil {
				return nmapSanitizeRawText(input, redactor)
			}
		case xml.CharData:
			text := string(t)
			if strings.TrimSpace(text) == "" {
				// Preserve a single formatter separator but never raw
				// newlines/tabs in the stored artifact.
				if err := enc.EncodeToken(xml.CharData(" ")); err != nil {
					return nmapSanitizeRawText(input, redactor)
				}
				continue
			}
			if err := enc.EncodeToken(xml.CharData(nmapSanitizeValue(text, redactor))); err != nil {
				return nmapSanitizeRawText(input, redactor)
			}
		case xml.Comment:
			// The nmap parser ignores comments; dropping avoids --/trailing -
			// re-encoding hazards and comment-held secret text.
			continue
		case xml.Directive:
			// nmap's parser ignores directives and the artifact does not need
			// the DOCTYPE; dropping avoids re-encoding ambiguity and injection.
			continue
		case xml.ProcInst:
			// Keep only the XML declaration; arbitrary PIs are ignored by the
			// nmap parser and can carry entity-obfuscated text.
			if !strings.EqualFold(t.Target, "xml") {
				continue
			}
			t.Inst = []byte(nmapSanitizeValue(string(t.Inst), redactor))
			if err := enc.EncodeToken(t); err != nil {
				return nmapSanitizeRawText(input, redactor)
			}
		default:
			if err := enc.EncodeToken(tok); err != nil {
				return nmapSanitizeRawText(input, redactor)
			}
		}
	}
	if err := enc.Flush(); err != nil {
		return nmapSanitizeRawText(input, redactor)
	}
	return buf.Bytes()
}

func parseNmapXMLOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 || len(input) > maxAptParserInputBytes || !utf8.Valid(input) || bytes.ContainsRune(input, 0) {
		return "", false
	}
	if bytes.Contains(bytes.ToLower(input), []byte("<!entity")) {
		return "", false
	}
	dec := xml.NewDecoder(bytes.NewReader(input))
	dec.Strict = true
	dec.CharsetReader = nil
	out := nmapParsed{Parser: "nmap-xml", Hosts: []nmapHost{}}
	var (
		rootSeen    bool
		currentHost *nmapHost
		currentPort *nmapPort
		totalPorts  int
		stop        bool
	)
	for !stop {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", false
		}
		switch t := tok.(type) {
		case xml.Directive:
			raw := strings.TrimSpace(string(t))
			upper := strings.ToUpper(raw)
			if strings.Contains(upper, "ENTITY") || strings.Contains(upper, "SYSTEM") || strings.Contains(upper, "PUBLIC") || strings.ContainsAny(raw, "[]()") {
				return "", false
			}
			if strings.HasPrefix(upper, "<!DOCTYPE") && !nmapBenignDoctypeRe.MatchString(raw) {
				return "", false
			}
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if !rootSeen {
				if name != "nmaprun" {
					return "", false
				}
				rootSeen = true
			}
			switch name {
			case "host":
				if len(out.Hosts) >= maxNmapHosts {
					out.Truncated = true
					stop = true
					continue
				}
				out.Hosts = append(out.Hosts, nmapHost{
					Hostnames: []string{},
					Ports:     []nmapPort{},
					OSMatches: []nmapOSMatch{},
				})
				currentHost = &out.Hosts[len(out.Hosts)-1]
				currentPort = nil
			case "address":
				if currentHost == nil {
					continue
				}
				addr := nmapClean(nmapAttr(t.Attr, "addr"), 64)
				if addr == "" {
					continue
				}
				addrType := strings.ToLower(nmapAttr(t.Attr, "addrtype"))
				if currentHost.Address == "" || addrType == "ipv4" || addrType == "ipv6" {
					currentHost.Address = addr
				}
			case "status":
				if currentHost != nil {
					currentHost.Status = nmapClean(nmapAttr(t.Attr, "state"), 32)
				}
			case "hostname":
				if currentHost == nil {
					continue
				}
				if len(currentHost.Hostnames) >= maxNmapHostnames {
					out.Truncated = true
					continue
				}
				nameVal := nmapClean(nmapAttr(t.Attr, "name"), 253)
				if nameVal != "" {
					currentHost.Hostnames = append(currentHost.Hostnames, nameVal)
				}
			case "port":
				if currentHost == nil {
					continue
				}
				totalPorts++
				if totalPorts > maxNmapPorts {
					out.Truncated = true
					stop = true
					continue
				}
				portNum, err := strconv.Atoi(nmapAttr(t.Attr, "portid"))
				if err != nil || portNum < 1 || portNum > 65535 {
					return "", false
				}
				port := nmapPort{
					Port:     portNum,
					Protocol: nmapClean(nmapAttr(t.Attr, "protocol"), 16),
					Scripts:  []nmapScript{},
				}
				currentHost.Ports = append(currentHost.Ports, port)
				currentPort = &currentHost.Ports[len(currentHost.Ports)-1]
			case "state":
				if currentPort != nil {
					currentPort.State = nmapClean(nmapAttr(t.Attr, "state"), 32)
				}
			case "service":
				if currentPort != nil {
					currentPort.Service = nmapClean(nmapAttr(t.Attr, "name"), 64)
					currentPort.Product = nmapClean(nmapAttr(t.Attr, "product"), 128)
					currentPort.Version = nmapClean(nmapAttr(t.Attr, "version"), 64)
					currentPort.Extrainfo = nmapClean(nmapAttr(t.Attr, "extrainfo"), 256)
					currentPort.Method = nmapClean(nmapAttr(t.Attr, "method"), 32)
				}
			case "script":
				if currentPort == nil {
					continue
				}
				if len(currentPort.Scripts) >= maxNmapScriptsPerPort {
					out.Truncated = true
					continue
				}
				id := nmapClean(nmapAttr(t.Attr, "id"), 64)
				scriptOut, scriptTruncated := nmapScriptOutput(nmapAttr(t.Attr, "output"), maxNmapScriptOutputBytes)
				if scriptTruncated {
					out.Truncated = true
				}
				if id == "" && scriptOut == "" {
					continue
				}
				currentPort.Scripts = append(currentPort.Scripts, nmapScript{ID: id, Output: scriptOut})
			case "osmatch":
				if currentHost == nil {
					continue
				}
				if len(currentHost.OSMatches) >= maxNmapOSMatches {
					out.Truncated = true
					continue
				}
				nameVal := nmapClean(nmapAttr(t.Attr, "name"), 128)
				accuracy := nmapClean(nmapAttr(t.Attr, "accuracy"), 8)
				if nameVal == "" && accuracy == "" {
					continue
				}
				currentHost.OSMatches = append(currentHost.OSMatches, nmapOSMatch{Name: nameVal, Accuracy: accuracy})
			}
		case xml.EndElement:
			name := strings.ToLower(t.Name.Local)
			switch name {
			case "port":
				currentPort = nil
			case "host":
				currentHost = nil
				currentPort = nil
			}
		}
	}
	if !rootSeen {
		return "", false
	}
	return aptMarshalNormalized("nmap-xml", out)
}

// ---------------------------------------------------------------------------
// NetExec (nxc)
//
// Pinned NetExec 1.5.1 has no --json output option (nxc/cli.py output options
// are only --no-progress/--log/--verbose/--debug). The manifest therefore
// consumes nxc's stable text status lines; netexec-json remains the manifest
// parser name and also accepts a pre-normalized JSON document for fixtures and
// future wrappers. Both paths emit the same whitelisted, bounded, secret-free
// normalized schema.
// ---------------------------------------------------------------------------

const (
	maxNetExecResults       = 200
	maxNetExecUsers         = 500
	maxNetExecGroups        = 500
	maxNetExecComputers     = 500
	maxNetExecShares        = 500
	maxNetExecCommandOutput = 64 << 10
)

type netexecAuth struct {
	Success  bool   `json:"success"`
	Username string `json:"username,omitempty"`
	Admin    bool   `json:"admin"`
	Pwned    bool   `json:"pwned"`
}

type netexecShare struct {
	Name        string `json:"name"`
	Permissions string `json:"permissions,omitempty"`
	Remark      string `json:"remark,omitempty"`
}

type netexecPasswordPolicy struct {
	MinimumPasswordLength      string `json:"minimum_password_length,omitempty"`
	PasswordHistoryLength      string `json:"password_history_length,omitempty"`
	MaximumPasswordAge         string `json:"maximum_password_age,omitempty"`
	MinimumPasswordAge         string `json:"minimum_password_age,omitempty"`
	PasswordComplexityFlags    string `json:"password_complexity_flags,omitempty"`
	ResetAccountLockoutCounter string `json:"reset_account_lockout_counter,omitempty"`
	LockedAccountDuration      string `json:"locked_account_duration,omitempty"`
	AccountLockoutThreshold    string `json:"account_lockout_threshold,omitempty"`
	ForcedLogoffTime           string `json:"forced_logoff_time,omitempty"`
}

type netexecResult struct {
	Target         string                 `json:"target"`
	Hostname       string                 `json:"hostname,omitempty"`
	Domain         string                 `json:"domain,omitempty"`
	Signing        bool                   `json:"signing"`
	SMBv1          bool                   `json:"smbv1"`
	Users          []string               `json:"users,omitempty"`
	Groups         []string               `json:"groups,omitempty"`
	Computers      []string               `json:"computers,omitempty"`
	Shares         []netexecShare         `json:"shares,omitempty"`
	PasswordPolicy *netexecPasswordPolicy `json:"password_policy,omitempty"`
	Auth           *netexecAuth           `json:"auth,omitempty"`
	CommandOutput  string                 `json:"command_output,omitempty"`
}

type netexecParsed struct {
	Parser    string          `json:"parser"`
	Protocol  string          `json:"protocol,omitempty"`
	Targets   []string        `json:"targets,omitempty"`
	Results   []netexecResult `json:"results"`
	Truncated bool            `json:"truncated"`
}

var (
	netexecPrefixRe   = regexp.MustCompile(`^(SMB|LDAP|WINRM|MSSQL|SSH)\s+(\S+)\s+(\d+)\s+(\S+)\s+(?:\[([*+\-])\]\s?)?(.*)$`)
	netexecHostInfoRe = regexp.MustCompile(`(?i)\(name:([^)\s]+)\).*\(domain:([^)\s]+)\).*\(signing:(True|False)\).*\((?:SMBv1):(True|False)\)`)
	netexecDomainRe   = regexp.MustCompile(`(?i)\(domain:([^)\s]+)\)`)
	netexecAuthDomRe  = regexp.MustCompile(`^([A-Za-z0-9._-]+)\\([^:[:space:]]+):(\S+)(.*)$`)
	netexecAuthSSHRe  = regexp.MustCompile(`^([A-Za-z0-9._-]+):(\S+)(.*)$`)
)

func aptSanitizeJSONValue(v any, depth int, truncated *bool) any {
	if depth > 16 {
		*truncated = true
		return nil
	}
	switch typed := v.(type) {
	case map[string]any:
		if len(typed) > 200 {
			*truncated = true
		}
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(typed))
		for i, k := range keys {
			if i >= 200 {
				break
			}
			cleanKey := cleanParsedText(k, 128)
			lower := strings.ToLower(k)
			if strings.Contains(lower, "password") || strings.Contains(lower, "hash") ||
				strings.Contains(lower, "secret") || strings.Contains(lower, "token") ||
				strings.Contains(lower, "credential") {
				out[cleanKey] = "[REDACTED]"
				continue
			}
			out[cleanKey] = aptSanitizeJSONValue(typed[k], depth+1, truncated)
		}
		return out
	case []any:
		if len(typed) > 200 {
			*truncated = true
		}
		out := make([]any, 0, len(typed))
		for i, item := range typed {
			if i >= 200 {
				break
			}
			out = append(out, aptSanitizeJSONValue(item, depth+1, truncated))
		}
		return out
	case string:
		return cleanParsedText(typed, 512)
	case json.Number:
		return typed
	case bool, nil:
		return typed
	case float64:
		return typed
	default:
		return cleanParsedText(fmt.Sprint(typed), 256)
	}
}

func parseNetExecJSONOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	if len(input) == 0 || len(input) > maxAptParserInputBytes || !utf8.Valid(input) {
		return "", false
	}
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return parseNetExecText(input, maxBytes, "netexec-json")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return "", false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", false
	}
	out := netexecParsed{Parser: "netexec-json", Results: []netexecResult{}}
	var doc map[string]any
	switch typed := raw.(type) {
	case map[string]any:
		doc = typed
	case []any:
		doc = map[string]any{"results": typed}
	default:
		return "", false
	}
	if proto, ok := doc["protocol"].(string); ok {
		out.Protocol = cleanParsedText(proto, 32)
	}
	if targets, ok := doc["targets"].([]any); ok {
		for i, rawTarget := range targets {
			if i >= 16 {
				out.Truncated = true
				break
			}
			if s, ok := rawTarget.(string); ok {
				out.Targets = append(out.Targets, cleanParsedText(s, 253))
			}
		}
	}
	rawResults, _ := doc["results"].([]any)
	if len(rawResults) == 0 {
		// Accept the M6/pre-normalized {"entries":[...]} shape.
		rawResults, _ = doc["entries"].([]any)
	}
	if len(rawResults) == 0 {
		if _, ok := doc["results"]; !ok {
			return "", false
		}
	}
	for i, item := range rawResults {
		if i >= maxNetExecResults {
			out.Truncated = true
			break
		}
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		result, ok := netexecResultFromJSON(entry, &out.Truncated)
		if !ok {
			continue
		}
		out.Results = append(out.Results, result)
	}
	if len(out.Results) == 0 {
		return "", false
	}
	if len(out.Targets) == 0 {
		for _, result := range out.Results {
			if result.Target != "" {
				out.Targets = append(out.Targets, result.Target)
			}
		}
	}
	return aptMarshalNormalized("netexec-json", out)
}

func netexecResultFromJSON(entry map[string]any, truncated *bool) (netexecResult, bool) {
	var out netexecResult
	if s, ok := entry["target"].(string); ok {
		out.Target = cleanParsedText(s, 253)
	}
	if s, ok := entry["host"].(string); ok && out.Target == "" {
		out.Target = cleanParsedText(s, 253)
	}
	if out.Target == "" {
		return netexecResult{}, false
	}
	if s, ok := entry["hostname"].(string); ok {
		out.Hostname = cleanParsedText(s, 253)
	}
	if s, ok := entry["domain"].(string); ok {
		out.Domain = cleanParsedText(s, 253)
	}
	out.Signing, _ = entry["signing"].(bool)
	out.SMBv1, _ = entry["smbv1"].(bool)
	if users, ok := entry["users"].([]any); ok {
		seen := map[string]bool{}
		for _, raw := range users {
			s, ok := raw.(string)
			if !ok {
				continue
			}
			user := cleanParsedText(s, 256)
			if user == "" || seen[user] {
				continue
			}
			seen[user] = true
			if len(out.Users) >= maxNetExecUsers {
				*truncated = true
				break
			}
			out.Users = append(out.Users, user)
		}
	}
	if shares, ok := entry["shares"].([]any); ok {
		for _, raw := range shares {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := m["name"].(string)
			name = cleanParsedText(name, 256)
			if name == "" {
				continue
			}
			perms, _ := m["permissions"].(string)
			remark, _ := m["remark"].(string)
			if len(out.Shares) >= maxNetExecShares {
				*truncated = true
				break
			}
			out.Shares = append(out.Shares, netexecShare{
				Name: name, Permissions: cleanParsedText(perms, 128), Remark: cleanParsedText(remark, 256),
			})
		}
	}
	if groups, ok := entry["groups"].([]any); ok {
		out.Groups = netexecJSONStringList(groups, maxNetExecGroups, truncated)
	}
	if computers, ok := entry["computers"].([]any); ok {
		out.Computers = netexecJSONStringList(computers, maxNetExecComputers, truncated)
	}
	if policy, ok := entry["password_policy"].(map[string]any); ok {
		p := &netexecPasswordPolicy{}
		p.MinimumPasswordLength = netexecJSONScalar(policy["minimum_password_length"])
		p.PasswordHistoryLength = netexecJSONScalar(policy["password_history_length"])
		p.MaximumPasswordAge = netexecJSONScalar(policy["maximum_password_age"])
		p.MinimumPasswordAge = netexecJSONScalar(policy["minimum_password_age"])
		p.PasswordComplexityFlags = netexecJSONScalar(policy["password_complexity_flags"])
		p.ResetAccountLockoutCounter = netexecJSONScalar(policy["reset_account_lockout_counter"])
		p.LockedAccountDuration = netexecJSONScalar(policy["locked_account_duration"])
		p.AccountLockoutThreshold = netexecJSONScalar(policy["account_lockout_threshold"])
		p.ForcedLogoffTime = netexecJSONScalar(policy["forced_logoff_time"])
		out.PasswordPolicy = p
	}
	if auth, ok := entry["auth"].(map[string]any); ok {
		a := &netexecAuth{}
		a.Success, _ = auth["success"].(bool)
		a.Admin, _ = auth["admin"].(bool)
		a.Pwned, _ = auth["pwned"].(bool)
		if s, ok := auth["username"].(string); ok {
			a.Username = cleanParsedText(s, 128)
		}
		out.Auth = a
	}
	if s, ok := entry["command_output"].(string); ok {
		out.CommandOutput, *truncated = netexecCleanCommandOutput(s)
	}
	return out, true
}

func netexecJSONStringList(raw []any, limit int, truncated *bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		s, ok := item.(string)
		if !ok {
			continue
		}
		value := cleanParsedText(s, 256)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		if len(out) >= limit {
			*truncated = true
			break
		}
		out = append(out, value)
	}
	return out
}

func netexecJSONScalar(raw any) string {
	switch value := raw.(type) {
	case string:
		return cleanParsedText(value, 128)
	case json.Number:
		return cleanParsedText(value.String(), 128)
	case float64:
		return cleanParsedText(fmt.Sprintf("%g", value), 128)
	case bool:
		return fmt.Sprintf("%t", value)
	default:
		return ""
	}
}

type netexecTextState struct {
	section string
	command bool
}

func netexecStripLine(raw string) string {
	line := aptStripANSI(raw)
	line = strings.TrimRight(line, "\r")
	return strings.Map(func(r rune) rune {
		if r == 0 || (r < 0x20 && r != '\t') || r == 0x7f {
			return ' '
		}
		return r
	}, line)
}

func netexecCleanCommandOutput(raw string) (string, bool) {
	raw = strings.ToValidUTF8(raw, "")
	raw = aptStripANSI(raw)
	raw = strings.ReplaceAll(raw, "\x00", "")
	raw = intel.RedactSecrets(raw, nil)
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		line = strings.Map(func(r rune) rune {
			if r == '\t' {
				return ' '
			}
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, line)
		out = append(out, line)
	}
	joined := strings.TrimSpace(strings.Join(out, "\n"))
	truncated := len(joined) > maxNetExecCommandOutput
	if truncated {
		joined = truncateUTF8Bytes(joined, maxNetExecCommandOutput)
	}
	return joined, truncated
}

func netexecFixedField(line string, start, end int) string {
	if start >= len(line) {
		return ""
	}
	if end > len(line) {
		end = len(line)
	}
	return strings.TrimSpace(line[start:end])
}

func parseNetExecTextOutput(input []byte, maxBytes int) (string, bool) {
	return parseNetExecText(input, maxBytes, "netexec-text")
}

func parseNetExecText(input []byte, maxBytes int, parserName string) (string, bool) {
	_ = maxBytes
	if len(input) == 0 || len(input) > maxAptParserInputBytes || !utf8.Valid(input) {
		return "", false
	}
	data := input
	truncated := false
	if len(data) > maxAptTextInputBytes {
		data = data[:maxAptTextInputBytes]
		truncated = true
	}
	rawLines := strings.Split(string(data), "\n")
	if len(rawLines) > maxAptTextLines*10 {
		rawLines = rawLines[:maxAptTextLines*10]
		truncated = true
	}
	out := netexecParsed{Parser: parserName, Results: []netexecResult{}}
	index := map[string]int{}
	states := map[string]*netexecTextState{}
	recognized := false
	seenTargets := 0
	for _, raw := range rawLines {
		line := netexecStripLine(raw)
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := netexecPrefixRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		proto := strings.ToLower(m[1])
		target := cleanParsedText(m[2], 253)
		hostname := cleanParsedText(m[4], 253)
		tag := m[5]
		msg := m[6]
		state, exists := states[target]
		if !exists {
			if seenTargets >= 16 {
				truncated = true
				continue
			}
			seenTargets++
			state = &netexecTextState{}
			states[target] = state
			index[target] = len(out.Results)
			out.Results = append(out.Results, netexecResult{Target: target})
			out.Targets = append(out.Targets, target)
			if out.Protocol == "" {
				out.Protocol = proto
			}
		}
		result := &out.Results[index[target]]
		if result.Hostname == "" && hostname != "NONE" {
			result.Hostname = hostname
		}
		if domain := netexecDomainRe.FindStringSubmatch(msg); domain != nil {
			result.Domain = cleanParsedText(domain[1], 253)
		}
		if info := netexecHostInfoRe.FindStringSubmatch(msg); info != nil {
			if result.Hostname == "" && !strings.EqualFold(info[1], "NONE") {
				result.Hostname = cleanParsedText(info[1], 253)
			}
			if result.Domain == "" {
				result.Domain = cleanParsedText(info[2], 253)
			}
			result.Signing = strings.EqualFold(info[3], "True")
			result.SMBv1 = strings.EqualFold(info[4], "True")
			recognized = true
		}
		switch tag {
		case "*":
			state.command = false
			switch {
			case strings.Contains(msg, "Enumerated shares"):
				state.section = "shares"
			case strings.Contains(msg, "Total records returned"):
				if strings.Contains(strings.ToLower(msg), "user") {
					state.section = "users"
				} else {
					state.section = "computers"
				}
			case strings.Contains(msg, "Enumerating with SAMRPC protocol"),
				strings.Contains(msg, "Enumerated") && strings.Contains(msg, "user"):
				state.section = "users"
			}
		case "+":
			state.command = false
			if strings.Contains(msg, "Dumping password info for domain") {
				state.section = "passpol"
				result.PasswordPolicy = &netexecPasswordPolicy{}
				recognized = true
				continue
			}
			if strings.Contains(msg, "Executed command") {
				state.command = true
				state.section = ""
				recognized = true
				continue
			}
			if strings.HasPrefix(msg, "Enumerated ") {
				switch {
				case strings.Contains(msg, "user"):
					state.section = "users"
				case strings.Contains(msg, "group"):
					state.section = "groups"
				case strings.Contains(msg, "computer"):
					state.section = "computers"
				}
			}
			if netexecParseAuthLine(result, proto, msg, true) {
				recognized = true
			}
		case "-":
			state.command = false
			if netexecParseAuthLine(result, proto, msg, false) {
				recognized = true
			}
		default:
			if state.command {
				consumer := strings.TrimSpace(msg)
				if consumer != "" {
					existing := strings.TrimSpace(result.CommandOutput)
					if existing == "" {
						result.CommandOutput = consumer
					} else if len(existing) < maxNetExecCommandOutput {
						result.CommandOutput = existing + "\n" + consumer
					}
					if len(result.CommandOutput) > maxNetExecCommandOutput {
						result.CommandOutput = truncateUTF8Bytes(result.CommandOutput, maxNetExecCommandOutput)
						truncated = true
					}
					recognized = true
				}
				continue
			}
			trimmed := strings.TrimSpace(msg)
			if strings.Contains(trimmed, "-Username-") || strings.Contains(trimmed, "-BadPW-") {
				state.section = "users"
				continue
			}
			if strings.Contains(trimmed, "-Group-") {
				state.section = "groups"
				continue
			}
			switch state.section {
			case "shares":
				if strings.Contains(msg, "Permissions") || strings.HasPrefix(strings.TrimSpace(msg), "-----") {
					continue
				}
				name := netexecFixedField(msg, 0, 15)
				if name == "" || name == "Share" {
					continue
				}
				if len(result.Shares) >= maxNetExecShares {
					truncated = true
					continue
				}
				result.Shares = append(result.Shares, netexecShare{
					Name:        cleanParsedText(name, 256),
					Permissions: cleanParsedText(netexecFixedField(msg, 15, 30), 128),
					Remark:      cleanParsedText(netexecFixedField(msg, 30, len(msg)), 256),
				})
				recognized = true
			case "users":
				if trimmed == "" {
					continue
				}
				var name string
				if len(trimmed) >= 30 {
					name = netexecFixedField(msg, 0, 30)
				} else {
					fields := strings.Fields(trimmed)
					if len(fields) == 0 {
						continue
					}
					name = fields[0]
				}
				if name == "" || strings.HasPrefix(name, "-") {
					continue
				}
				if len(result.Users) >= maxNetExecUsers {
					truncated = true
					continue
				}
				result.Users = append(result.Users, cleanParsedText(name, 256))
				recognized = true
			case "groups":
				name := netexecFixedField(msg, 0, 40)
				if name == "" || strings.HasPrefix(name, "-") {
					continue
				}
				if len(result.Groups) >= maxNetExecGroups {
					truncated = true
					continue
				}
				result.Groups = append(result.Groups, cleanParsedText(name, 256))
				recognized = true
			case "computers":
				if trimmed == "" {
					continue
				}
				name := strings.Fields(trimmed)[0]
				if len(result.Computers) >= maxNetExecComputers {
					truncated = true
					continue
				}
				result.Computers = append(result.Computers, cleanParsedText(name, 253))
				recognized = true
			case "passpol":
				if result.PasswordPolicy == nil {
					result.PasswordPolicy = &netexecPasswordPolicy{}
				}
				if netexecSetPasswordPolicy(result.PasswordPolicy, trimmed) {
					recognized = true
				}
			}
		}
	}
	if !recognized || len(out.Results) == 0 {
		return "", false
	}
	out.Truncated = truncated
	return aptMarshalNormalized("netexec-json", out)
}

func netexecSetPasswordPolicy(policy *netexecPasswordPolicy, line string) bool {
	label, value, ok := strings.Cut(line, ":")
	if !ok {
		return false
	}
	value = cleanParsedText(strings.TrimSpace(value), 128)
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "minimum password length":
		policy.MinimumPasswordLength = value
	case "password history length":
		policy.PasswordHistoryLength = value
	case "maximum password age":
		policy.MaximumPasswordAge = value
	case "minimum password age":
		policy.MinimumPasswordAge = value
	case "password complexity flags":
		policy.PasswordComplexityFlags = value
	case "reset account lockout counter":
		policy.ResetAccountLockoutCounter = value
	case "locked account duration":
		policy.LockedAccountDuration = value
	case "account lockout threshold":
		policy.AccountLockoutThreshold = value
	case "forced log off time", "forced logoff time":
		policy.ForcedLogoffTime = value
	default:
		return false
	}
	return value != ""
}

func netexecParseAuthLine(result *netexecResult, protocol, msg string, success bool) bool {
	m := netexecAuthDomRe.FindStringSubmatch(msg)
	domain := ""
	user := ""
	if m != nil {
		domain = m[1]
		user = m[2]
	} else if protocol == "ssh" {
		if m = netexecAuthSSHRe.FindStringSubmatch(msg); m == nil {
			return false
		}
		user = m[1]
	}
	if user == "" {
		return false
	}
	auth := &netexecAuth{Success: success, Username: cleanParsedText(user, 128)}
	rest := ""
	if len(m) > 0 {
		rest = m[len(m)-1]
	}
	if strings.Contains(rest, "Pwn3d!") {
		auth.Admin = true
		auth.Pwned = true
	}
	if result.Domain == "" && domain != "" {
		result.Domain = cleanParsedText(domain, 253)
	}
	result.Auth = auth
	return true
}

// ---------------------------------------------------------------------------
// Impacket parsers
// ---------------------------------------------------------------------------
// Impacket parsers
// ---------------------------------------------------------------------------

type impacketSecretsdumpParsed struct {
	Parser           string   `json:"parser"`
	Principals       []string `json:"principals"`
	HashCount        int      `json:"hash_count"`
	SecretCount      int      `json:"secret_count"`
	KerberosKeyCount int      `json:"kerberos_key_count,omitempty"`
	Sections         []string `json:"sections,omitempty"`
	Redacted         string   `json:"redacted,omitempty"`
	Truncated        bool     `json:"truncated"`
}

func appendUniqueAptString(list []string, seen map[string]bool, s string) []string {
	s = strings.TrimSpace(s)
	if s == "" || seen[s] || len(list) >= maxAptPrincipals {
		return list
	}
	seen[s] = true
	return append(list, s)
}

func aptPrincipalName(raw string) string {
	raw = strings.TrimSpace(raw)
	if idx := strings.Index(raw, "@"); idx > 0 {
		raw = raw[:idx]
	}
	return cleanParsedText(raw, 256)
}

func parseImpacketSecretsdumpOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	lines, inputTruncated := aptInputRawLines(input)
	if len(lines) == 0 {
		return "", false
	}
	out := impacketSecretsdumpParsed{
		Parser:     "impacket-secretsdump",
		Principals: []string{},
		Truncated:  inputTruncated,
	}
	seenPrincipals := map[string]bool{}
	seenSections := map[string]bool{}
	recognized := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if len(out.Sections) < 50 {
			if m := secretsdumpSectionRe.FindStringSubmatch(line); m != nil {
				section := aptHexValueRe.ReplaceAllString(m[1], "[REDACTED]")
				section = cleanParsedText(section, 256)
				if section != "" && !seenSections[section] {
					seenSections[section] = true
					out.Sections = append(out.Sections, section)
				}
				recognized = true
			}
		}
		if m := secretsdumpHashRe.FindStringSubmatch(line); m != nil {
			out.Principals = appendUniqueAptString(out.Principals, seenPrincipals, aptPrincipalName(m[1]))
			out.HashCount++
			recognized = true
			continue
		}
		if m := secretsdumpDCC2Re.FindStringSubmatch(line); m != nil {
			out.Principals = appendUniqueAptString(out.Principals, seenPrincipals, aptPrincipalName(m[1]))
			out.HashCount++
			recognized = true
			continue
		}
		if m := secretsdumpKerberoRe.FindStringSubmatch(line); m != nil {
			out.Principals = appendUniqueAptString(out.Principals, seenPrincipals, aptPrincipalName(m[1]))
			out.KerberosKeyCount++
			recognized = true
			continue
		}
		if m := secretsdumpLSAUserRe.FindStringSubmatch(line); m != nil {
			out.Principals = appendUniqueAptString(out.Principals, seenPrincipals, aptPrincipalName(m[1]))
			out.SecretCount++
			recognized = true
			continue
		}
		if strings.HasPrefix(line, "Impacket v") || strings.Contains(line, "Dumping ") {
			recognized = true
		}
	}
	if !recognized {
		return "", false
	}
	if out.HashCount > 0 || out.SecretCount > 0 || out.KerberosKeyCount > 0 || len(out.Sections) > 0 {
		out.Redacted = "[REDACTED]"
	}
	return aptMarshalNormalized("impacket-secretsdump", out)
}

type impacketKerberosParsed struct {
	Parser     string   `json:"parser"`
	Principals []string `json:"principals"`
	HashCount  int      `json:"hash_count"`
	Redacted   string   `json:"redacted,omitempty"`
	Truncated  bool     `json:"truncated"`
}

func parseImpacketGetNPUsersOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	lines, inputTruncated := aptInputRawLines(input)
	if len(lines) == 0 {
		return "", false
	}
	out := impacketKerberosParsed{
		Parser:     "impacket-GetNPUsers",
		Principals: []string{},
		Truncated:  inputTruncated,
	}
	seen := map[string]bool{}
	recognized := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if strings.Contains(line, "$krb5asrep$") {
			out.HashCount++
			recognized = true
			if m := krb5ASREPRe.FindStringSubmatch(line); m != nil {
				out.Principals = appendUniqueAptString(out.Principals, seen, aptPrincipalName(m[1]))
			}
			continue
		}
		if strings.Contains(line, "Impacket v") || strings.Contains(line, "No entries found!") || strings.Contains(line, "PasswordLastSet") {
			recognized = true
		}
	}
	if !recognized {
		return "", false
	}
	if out.HashCount > 0 {
		out.Redacted = "[REDACTED]"
	}
	return aptMarshalNormalized("impacket-GetNPUsers", out)
}

func parseImpacketGetUserSPNsOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	lines, inputTruncated := aptInputRawLines(input)
	if len(lines) == 0 {
		return "", false
	}
	out := impacketKerberosParsed{
		Parser:     "impacket-GetUserSPNs",
		Principals: []string{},
		Truncated:  inputTruncated,
	}
	seen := map[string]bool{}
	recognized := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if krb5TGSRe.MatchString(line) {
			out.HashCount++
			recognized = true
			parts := strings.Split(line, "$")
			if len(parts) >= 5 {
				user := strings.TrimPrefix(parts[3], "*")
				realm := strings.TrimSuffix(strings.TrimPrefix(parts[4], "*"), "*")
				_ = realm
				out.Principals = appendUniqueAptString(out.Principals, seen, aptPrincipalName(user))
			}
			continue
		}
		if strings.Contains(line, "Impacket v") || strings.Contains(line, "No entries found!") || strings.Contains(line, "ServicePrincipalName") {
			recognized = true
		}
	}
	if !recognized {
		return "", false
	}
	if out.HashCount > 0 {
		out.Redacted = "[REDACTED]"
	}
	return aptMarshalNormalized("impacket-GetUserSPNs", out)
}

type impacketTextParsed struct {
	Parser    string   `json:"parser"`
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated"`
}

func parseImpacketText(name string, input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	lines, truncated := aptInputLines(input)
	if len(lines) == 0 {
		return "", false
	}
	if len(lines) > maxAptTextLines {
		lines = lines[:maxAptTextLines]
		truncated = true
	}
	out := impacketTextParsed{Parser: name, Lines: lines, Truncated: truncated}
	return aptMarshalNormalized(name, out)
}

func parseImpacketSmbclientOutput(input []byte, maxBytes int) (string, bool) {
	return parseImpacketText("impacket-smbclient", input, maxBytes)
}

func parseImpacketWmiexecOutput(input []byte, maxBytes int) (string, bool) {
	return parseImpacketText("impacket-wmiexec", input, maxBytes)
}

func parseImpacketLookupsidOutput(input []byte, maxBytes int) (string, bool) {
	return parseImpacketText("impacket-lookupsid", input, maxBytes)
}

func parseImpacketRPCDumpOutput(input []byte, maxBytes int) (string, bool) {
	return parseImpacketText("impacket-rpcdump", input, maxBytes)
}

// parseImpacketSecretsOutput is the single manifest parser for secretsdump,
// GetNPUsers, and GetUserSPNs. It selects the matching normalized shape from
// the stdout content and re-labels the parser name so the catalog's
// output_parser contract is stable across actions.
func parseImpacketSecretsOutput(input []byte, maxBytes int) (string, bool) {
	lower := strings.ToLower(string(input))
	switch {
	case strings.Contains(lower, "$krb5asrep$"):
		out, ok := parseImpacketGetNPUsersOutput(input, maxBytes)
		if !ok {
			return "", false
		}
		return relabelImpacketParser(out, "impacket-GetNPUsers")
	case strings.Contains(lower, "$krb5tgs$"):
		out, ok := parseImpacketGetUserSPNsOutput(input, maxBytes)
		if !ok {
			return "", false
		}
		return relabelImpacketParser(out, "impacket-GetUserSPNs")
	default:
		out, ok := parseImpacketSecretsdumpOutput(input, maxBytes)
		if !ok {
			return "", false
		}
		return relabelImpacketParser(out, "impacket-secretsdump")
	}
}

func relabelImpacketParser(out, from string) (string, bool) {
	if out == "" {
		return "", false
	}
	return strings.Replace(out, `"parser":"`+from+`"`, `"parser":"impacket-secrets"`, 1), true
}

type impacketSMBListEntry struct {
	Name  string `json:"name"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size"`
}

type impacketSMBListParsed struct {
	Parser    string                 `json:"parser"`
	Entries   []impacketSMBListEntry `json:"entries"`
	Error     string                 `json:"error,omitempty"`
	Truncated bool                   `json:"truncated"`
}

// parseImpacketSMBListOutput parses the list-only SMB helper JSON. Entries are
// bounded and names are sanitized; the helper never returns file contents.
func parseImpacketSMBListOutput(input []byte, maxBytes int) (string, bool) {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return "", false
	}
	var raw struct {
		Entries []struct {
			Name  string `json:"name"`
			IsDir bool   `json:"is_dir"`
			Size  int64  `json:"size"`
		} `json:"entries"`
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return "", false
	}
	out := impacketSMBListParsed{Parser: "impacket-smbclient-ls", Entries: []impacketSMBListEntry{}}
	if raw.Error != nil {
		out.Error = cleanParsedText(*raw.Error, 256)
	}
	for _, entry := range raw.Entries {
		if len(out.Entries) >= 200 {
			out.Truncated = true
			break
		}
		name := cleanParsedText(entry.Name, 256)
		if name == "" {
			continue
		}
		out.Entries = append(out.Entries, impacketSMBListEntry{Name: name, IsDir: entry.IsDir, Size: entry.Size})
	}
	encoded, ok := aptMarshalNormalized("impacket-smbclient-ls", out)
	if !ok {
		return "", false
	}
	if maxBytes > 0 && len(encoded) > maxBytes {
		out.Truncated = true
		for len(out.Entries) > 0 {
			out.Entries = out.Entries[:len(out.Entries)/2]
			encoded, ok = aptMarshalNormalized("impacket-smbclient-ls", out)
			if !ok {
				return "", false
			}
			if len(encoded) <= maxBytes {
				break
			}
		}
	}
	return encoded, true
}

type impacketSPNEntry struct {
	Principal string `json:"principal"`
	Realm     string `json:"realm"`
	SPN       string `json:"spn"`
}

func impacketTGSPrincipal(line string) (impacketSPNEntry, bool) {
	if !strings.HasPrefix(line, "$krb5tgs$") {
		return impacketSPNEntry{}, false
	}
	parts := strings.Split(line, "$")
	if len(parts) < 6 {
		return impacketSPNEntry{}, false
	}
	principal := strings.TrimPrefix(parts[3], "*")
	realm := strings.TrimPrefix(parts[4], "*")
	spn := strings.TrimSuffix(strings.TrimPrefix(parts[5], "*"), "*")
	principal = cleanParsedText(principal, 256)
	realm = cleanParsedText(realm, 253)
	spn = cleanParsedText(spn, 512)
	if principal == "" || realm == "" {
		return impacketSPNEntry{}, false
	}
	return impacketSPNEntry{Principal: principal, Realm: realm, SPN: spn}, true
}

type impacketSPNsFileParsed struct {
	Parser    string             `json:"parser"`
	Entries   []impacketSPNEntry `json:"entries"`
	HashCount int                `json:"hash_count"`
	Truncated bool               `json:"truncated"`
}

// parseImpacketSPNsFiles normalizes the GetUserSPNs collected spns.txt output
// without returning hash material.
func parseImpacketSPNsFiles(files []CollectedFile) (any, error) {
	out := impacketSPNsFileParsed{Parser: "impacket-spns", Entries: []impacketSPNEntry{}}
	for _, file := range files {
		if file.Path != "/work/out/spns.txt" {
			continue
		}
		parsed := parseImpacketSPNsData(file.Data)
		out.HashCount += parsed.HashCount
		out.Truncated = out.Truncated || parsed.Truncated
		out.Entries = append(out.Entries, parsed.Entries...)
	}
	return out, nil
}

func parseImpacketSPNsText(input []byte, maxBytes int) (string, bool) {
	out := parseImpacketSPNsData(input)
	encoded, ok := aptMarshalNormalized("impacket-spns", out)
	if !ok {
		return "", false
	}
	if maxBytes > 0 && len(encoded) > maxBytes {
		out.Truncated = true
		for len(out.Entries) > 0 {
			out.Entries = out.Entries[:len(out.Entries)/2]
			encoded, ok = aptMarshalNormalized("impacket-spns", out)
			if !ok {
				return "", false
			}
			if len(encoded) <= maxBytes {
				break
			}
		}
	}
	return encoded, true
}

func parseImpacketSPNsData(input []byte) impacketSPNsFileParsed {
	out := impacketSPNsFileParsed{Parser: "impacket-spns", Entries: []impacketSPNEntry{}}
	lines, truncated := aptInputRawLines(input)
	out.Truncated = truncated
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !krb5TGSRe.MatchString(line) {
			continue
		}
		out.HashCount++
		entry, ok := impacketTGSPrincipal(line)
		if ok && len(out.Entries) < maxAptPrincipals {
			out.Entries = append(out.Entries, entry)
		} else if ok {
			out.Truncated = true
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// BloodHound summary and collected JSON files
// ---------------------------------------------------------------------------

type bloodhoundSummaryParsed struct {
	Parser     string   `json:"parser"`
	Users      int      `json:"users"`
	Groups     int      `json:"groups"`
	Computers  int      `json:"computers"`
	Domains    int      `json:"domains"`
	Gpos       int      `json:"gpos"`
	Ous        int      `json:"ous"`
	Containers int      `json:"containers"`
	Messages   []string `json:"messages,omitempty"`
	Truncated  bool     `json:"truncated"`
}

func parseBloodHoundSummaryOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	lines, truncated := aptInputRawLines(input)
	if len(lines) == 0 {
		return "", false
	}
	out := bloodhoundSummaryParsed{Parser: "bloodhound-summary", Truncated: truncated}
	recognized := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		if strings.Contains(lower, "bloodhound.py") || strings.Contains(lower, "done in") || strings.Contains(lower, "done!") {
			recognized = true
		}
		if m := bloodhoundFoundRe.FindStringSubmatch(line); m != nil {
			recognized = true
			n, err := strconv.Atoi(m[1])
			if err == nil {
				switch strings.ToLower(m[2]) {
				case "users":
					out.Users += n
				case "groups":
					out.Groups += n
				case "computers":
					out.Computers += n
				case "domains":
					out.Domains += n
				case "gpos":
					out.Gpos += n
				case "ous":
					out.Ous += n
				case "containers":
					out.Containers += n
				}
			}
		}
		if len(out.Messages) < 50 {
			out.Messages = append(out.Messages, cleanParsedText(line, 256))
		}
	}
	if !recognized {
		return "", false
	}
	return aptMarshalNormalized("bloodhound-summary", out)
}

type bloodhoundFileSummary struct {
	Name       string `json:"name"`
	Users      int    `json:"users"`
	Groups     int    `json:"groups"`
	Computers  int    `json:"computers"`
	Domains    int    `json:"domains"`
	Gpos       int    `json:"gpos"`
	Ous        int    `json:"ous"`
	Containers int    `json:"containers"`
}

type bloodhoundFilesParsed struct {
	Files     []bloodhoundFileSummary `json:"files"`
	Truncated bool                    `json:"truncated"`
}

func bloodhoundFileKind(name string) string {
	lower := strings.ToLower(name)
	for _, kind := range []string{"users", "groups", "computers", "domains", "gpos", "ous", "containers"} {
		if strings.HasSuffix(strings.TrimSuffix(lower, ".json"), kind) || strings.Contains(lower, "_"+kind+".") || strings.Contains(lower, "-"+kind+".") {
			return kind
		}
	}
	return ""
}

// extractBloodHoundZip safely inspects the wrapped BloodHound.py zip in
// memory. The raw archive is bounded, every entry must be a regular file with a
// clean relative path, directories/symlinks/devices and duplicate names are
// rejected, decompressed sizes are capped before and while reading, and only
// JSON collector members are retained.
func extractBloodHoundZip(file CollectedFile) ([]CollectedFile, error) {
	if !strings.HasPrefix(file.Path, "/work/out/") ||
		strings.Contains(file.Path, "..") || strings.ContainsAny(file.Path, "\\\x00") {
		return nil, fmt.Errorf("toolexec: invalid bloodhound zip path %q", file.Path)
	}
	if len(file.Data) == 0 || len(file.Data) > maxBloodHoundZipBytes {
		return nil, fmt.Errorf("%w: bloodhound zip %q exceeds %d bytes", ErrOutputTooLarge, file.Path, maxBloodHoundZipBytes)
	}
	if !isZipArchive(file.Data) {
		return nil, fmt.Errorf("toolexec: bloodhound output %q is not a zip archive", file.Path)
	}
	zr, err := zip.NewReader(bytes.NewReader(file.Data), int64(len(file.Data)))
	if err != nil {
		return nil, fmt.Errorf("toolexec: bloodhound zip %q is invalid", file.Path)
	}
	if len(zr.File) > maxBloodHoundFiles {
		return nil, fmt.Errorf("toolexec: bloodhound zip %q exceeds %d entries", file.Path, maxBloodHoundFiles)
	}
	out := make([]CollectedFile, 0, len(zr.File))
	seen := map[string]bool{}
	var total int64
	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() || strings.HasSuffix(entry.Name, "/") || entry.Mode().IsDir() {
			continue
		}
		if entry.Mode()&os.ModeType != 0 {
			return nil, fmt.Errorf("toolexec: bloodhound zip %q contains unsupported entry type %q", file.Path, entry.Name)
		}
		name, err := validateSourceArchivePath(entry.Name)
		if err != nil {
			return nil, fmt.Errorf("toolexec: bloodhound zip %q: %w", file.Path, err)
		}
		if !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		if seen[name] {
			return nil, fmt.Errorf("toolexec: bloodhound zip %q contains duplicate entry %q", file.Path, name)
		}
		seen[name] = true
		if entry.UncompressedSize64 > maxBloodHoundZipFile {
			return nil, fmt.Errorf("%w: bloodhound zip entry %q exceeds %d bytes", ErrOutputTooLarge, name, maxBloodHoundZipFile)
		}
		rc, err := entry.Open()
		if err != nil {
			return nil, fmt.Errorf("toolexec: open bloodhound zip entry %q: %w", name, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, maxBloodHoundZipFile+1))
		closeErr := rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("toolexec: read bloodhound zip entry %q: %w", name, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("toolexec: close bloodhound zip entry %q: %w", name, closeErr)
		}
		if int64(len(data)) > maxBloodHoundZipFile {
			return nil, fmt.Errorf("%w: bloodhound zip entry %q exceeds %d bytes", ErrOutputTooLarge, name, maxBloodHoundZipFile)
		}
		total += int64(len(data))
		if total > maxBloodHoundZipTotal {
			return nil, fmt.Errorf("%w: bloodhound zip %q expands beyond %d bytes", ErrOutputTooLarge, file.Path, maxBloodHoundZipTotal)
		}
		out = append(out, CollectedFile{Path: "/work/out/bh/" + name, Data: data})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("toolexec: bloodhound zip %q contains no JSON collector files", file.Path)
	}
	return out, nil
}

func parseBloodHoundFiles(files []CollectedFile) (any, error) {
	if len(files) == 1 && strings.HasSuffix(strings.ToLower(files[0].Path), ".zip") {
		expanded, err := extractBloodHoundZip(files[0])
		if err != nil {
			return nil, err
		}
		files = expanded
	}
	if len(files) == 0 || len(files) > maxBloodHoundFiles {
		return nil, fmt.Errorf("toolexec: bloodhound files must contain 1..%d JSON files", maxBloodHoundFiles)
	}
	out := bloodhoundFilesParsed{Files: make([]bloodhoundFileSummary, 0, len(files))}
	for _, file := range files {
		if !strings.HasPrefix(file.Path, "/work/out/") || strings.Contains(file.Path, "..") || strings.ContainsAny(file.Path, "\\\x00") {
			return nil, fmt.Errorf("toolexec: invalid bloodhound output path %q", file.Path)
		}
		base := path.Base(file.Path)
		if !strings.HasSuffix(strings.ToLower(base), ".json") {
			return nil, fmt.Errorf("toolexec: bloodhound output %q must be JSON", file.Path)
		}
		if len(file.Data) == 0 || len(file.Data) > maxAptParserInputBytes || !utf8.Valid(file.Data) {
			return nil, fmt.Errorf("toolexec: bloodhound output %q is empty, invalid or oversize", file.Path)
		}
		dec := json.NewDecoder(bytes.NewReader(file.Data))
		dec.UseNumber()
		var top map[string]json.RawMessage
		if err := dec.Decode(&top); err != nil {
			return nil, fmt.Errorf("toolexec: bloodhound output %q is not a JSON object", file.Path)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("toolexec: bloodhound output %q has trailing content", file.Path)
		}
		dataRaw, ok := top["data"]
		if !ok {
			return nil, fmt.Errorf("toolexec: bloodhound output %q is missing data array", file.Path)
		}
		trimmed := bytes.TrimSpace(dataRaw)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			return nil, fmt.Errorf("toolexec: bloodhound output %q data must be an array", file.Path)
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(dataRaw, &entries); err != nil {
			return nil, fmt.Errorf("toolexec: bloodhound output %q data invalid: %w", file.Path, err)
		}
		count := len(entries)
		if count > maxBloodHoundEntries {
			count = maxBloodHoundEntries
			out.Truncated = true
		}
		for i, entry := range entries {
			if i >= maxBloodHoundEntries {
				break
			}
			trimmedEntry := bytes.TrimSpace(entry)
			if len(trimmedEntry) == 0 || trimmedEntry[0] != '{' {
				return nil, fmt.Errorf("toolexec: bloodhound output %q contains non-object entry", file.Path)
			}
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(entry, &obj); err != nil {
				return nil, fmt.Errorf("toolexec: bloodhound output %q contains invalid object: %w", file.Path, err)
			}
		}
		kind := ""
		if metaRaw, ok := top["meta"]; ok {
			var meta struct {
				Type  string `json:"type"`
				Count *int   `json:"count"`
			}
			if err := json.Unmarshal(metaRaw, &meta); err == nil {
				kind = strings.ToLower(cleanParsedText(meta.Type, 64))
			}
		}
		if kind == "" || bloodhoundFileKind("x_"+kind+".json") == "" {
			kind = bloodhoundFileKind(base)
		}
		summary := bloodhoundFileSummary{Name: cleanParsedText(base, 128)}
		switch kind {
		case "users":
			summary.Users = count
		case "groups":
			summary.Groups = count
		case "computers":
			summary.Computers = count
		case "domains":
			summary.Domains = count
		case "gpos":
			summary.Gpos = count
		case "ous":
			summary.Ous = count
		case "containers":
			summary.Containers = count
		}
		out.Files = append(out.Files, summary)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Certipy JSON
// ---------------------------------------------------------------------------

type certipyFinding struct {
	Category      string `json:"category"`
	Name          string `json:"name"`
	Vulnerability string `json:"vulnerability"`
	Detail        string `json:"detail,omitempty"`
}

type certipyObject struct {
	Category     string `json:"category"`
	Name         string `json:"name"`
	DNSName      string `json:"dns_name,omitempty"`
	CAName       string `json:"ca_name,omitempty"`
	TemplateName string `json:"template_name,omitempty"`
	Subject      string `json:"subject,omitempty"`
}

type certipyParsed struct {
	Parser    string           `json:"parser"`
	Findings  []certipyFinding `json:"findings"`
	Objects   []certipyObject  `json:"objects,omitempty"`
	Status    string           `json:"status,omitempty"`
	Account   string           `json:"account,omitempty"`
	Error     string           `json:"error,omitempty"`
	Result    map[string]any   `json:"result,omitempty"`
	Truncated bool             `json:"truncated"`
}

var (
	certipySensitivePathRe = regexp.MustCompile(`(?i)[A-Za-z0-9_./\\-]+\.(?:pfx|p12|ccache|kirbi|key|pem)\b`)
	certipyNTHashRe        = regexp.MustCompile(`(?i)\b[0-9a-f]{32}\b`)
	certipyBase64BlobRe    = regexp.MustCompile(`^[A-Za-z0-9+/=\r\n]+$`)
)

func certipyStringField(obj map[string]json.RawMessage, names ...string) string {
	for _, name := range names {
		raw, ok := obj[name]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func certipySensitiveKey(raw string) bool {
	key := strings.ToLower(strings.TrimSpace(raw))
	key = strings.NewReplacer(" ", "_", "-", "_").Replace(key)
	switch key {
	case "pfx", "p12", "certificate", "certificate_pem", "private_key", "privatekey",
		"key", "password", "passwd", "ccache", "kirbi", "nt_hash", "nthash", "hash",
		"credential", "credentials", "secret", "token":
		return true
	}
	return strings.Contains(key, "private_key") ||
		strings.Contains(key, "ccache") ||
		strings.Contains(key, "password")
}

func certipySanitizeString(raw string) string {
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "-----BEGIN ") || strings.Contains(raw, "PRIVATE KEY") {
		return "[REDACTED]"
	}
	if certipySensitivePathRe.MatchString(raw) {
		return "[REDACTED]"
	}
	if certipyNTHashRe.MatchString(raw) {
		raw = certipyNTHashRe.ReplaceAllString(raw, "[REDACTED]")
	}
	if len(raw) > 4096 {
		if certipyBase64BlobRe.MatchString(raw) {
			return "[REDACTED]"
		}
	}
	return cleanParsedText(raw, maxCertipyStringRunes)
}

func certipySanitizeValue(v any, depth int, truncated *bool) any {
	if depth > maxCertipyResultDepth {
		*truncated = true
		return nil
	}
	switch typed := v.(type) {
	case map[string]any:
		if len(typed) > maxCertipyResultKeys {
			*truncated = true
		}
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(typed))
		for i, k := range keys {
			if i >= maxCertipyResultKeys {
				break
			}
			if certipySensitiveKey(k) {
				continue
			}
			out[cleanParsedText(k, 128)] = certipySanitizeValue(typed[k], depth+1, truncated)
		}
		return out
	case []any:
		if len(typed) > maxCertipyResultKeys {
			*truncated = true
		}
		out := make([]any, 0, len(typed))
		for i, item := range typed {
			if i >= maxCertipyResultKeys {
				break
			}
			out = append(out, certipySanitizeValue(item, depth+1, truncated))
		}
		return out
	case string:
		return certipySanitizeString(typed)
	case json.Number:
		return typed
	case float64, bool, nil:
		return typed
	default:
		return certipySanitizeString(fmt.Sprint(typed))
	}
}

func certipyDecodeValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing content")
	}
	return v, nil
}

func certipyObjectFromEntry(category, key string, entry map[string]json.RawMessage) certipyObject {
	name := certipyStringField(entry, "Template Name", "CA Name", "Issuance Policy Name", "name", "displayName", "Name", "CN", "cn")
	if name == "" {
		name = key
	}
	return certipyObject{
		Category:     category,
		Name:         certipySanitizeString(name),
		DNSName:      certipySanitizeString(certipyStringField(entry, "DNS Name", "dNSName", "dns_name")),
		CAName:       certipySanitizeString(certipyStringField(entry, "CA Name", "ca_name")),
		TemplateName: certipySanitizeString(certipyStringField(entry, "Template Name", "template_name")),
		Subject:      certipySanitizeString(certipyStringField(entry, "Certificate Subject", "subject")),
	}
}

func parseCertipyJSONBytes(input []byte) (certipyParsed, error) {
	if len(input) == 0 || len(input) > maxAptParserInputBytes || !utf8.Valid(input) {
		return certipyParsed{}, fmt.Errorf("certipy output is empty, invalid or oversize")
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return certipyParsed{}, fmt.Errorf("certipy output is not a JSON object: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return certipyParsed{}, fmt.Errorf("certipy output has trailing content")
	}
	out := certipyParsed{
		Parser:   "certipy-json",
		Findings: []certipyFinding{},
		Objects:  []certipyObject{},
	}
	recognized := false
	sections := []struct {
		key      string
		category string
	}{
		{"Certificate Templates", "certificate_template"},
		{"Certificate Authorities", "certificate_authority"},
		{"Issuance Policies", "issuance_policy"},
		{"Certificate Enrollment Services", "enrollment_service"},
		{"Enrollment Services", "enrollment_service"},
	}
	for _, section := range sections {
		raw, ok := top[section.key]
		if !ok {
			continue
		}
		recognized = true
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return certipyParsed{}, fmt.Errorf("certipy %s is empty", section.key)
		}
		if trimmed[0] == '"' {
			var note string
			if err := json.Unmarshal(raw, &note); err != nil || !strings.HasPrefix(strings.TrimSpace(note), "[!]") {
				return certipyParsed{}, fmt.Errorf("certipy %s must be an object", section.key)
			}
			// Certipy emits a "[!] Could not find ..." informational string
			// when no objects were found.
			continue
		}
		if trimmed[0] != '{' {
			return certipyParsed{}, fmt.Errorf("certipy %s must be an object", section.key)
		}
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			return certipyParsed{}, fmt.Errorf("certipy %s is invalid: %w", section.key, err)
		}
		keys := make([]string, 0, len(entries))
		for k := range entries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, key := range keys {
			entryRaw := bytes.TrimSpace(entries[key])
			if len(entryRaw) == 0 || entryRaw[0] != '{' {
				return certipyParsed{}, fmt.Errorf("certipy %s entry %q must be an object", section.key, key)
			}
			var entry map[string]json.RawMessage
			if err := json.Unmarshal(entries[key], &entry); err != nil {
				return certipyParsed{}, fmt.Errorf("certipy %s entry %q is invalid: %w", section.key, key, err)
			}
			if len(out.Objects) >= maxCertipyObjects {
				out.Truncated = true
			} else {
				out.Objects = append(out.Objects, certipyObjectFromEntry(section.category, key, entry))
			}
			var vulnRaw json.RawMessage
			for _, vk := range []string{"[!] Vulnerabilities", "vulnerabilities", "Vulnerabilities"} {
				if r, ok := entry[vk]; ok {
					vulnRaw = r
					break
				}
			}
			if len(vulnRaw) == 0 {
				continue
			}
			object := certipyObjectFromEntry(section.category, key, entry)
			name := object.Name
			var vulnMap map[string]json.RawMessage
			if err := json.Unmarshal(vulnRaw, &vulnMap); err != nil {
				var vulnList []string
				if err2 := json.Unmarshal(vulnRaw, &vulnList); err2 != nil {
					return certipyParsed{}, fmt.Errorf("certipy vulnerabilities for %q must be an object or string array", key)
				}
				for _, vuln := range vulnList {
					if len(out.Findings) >= maxCertipyFindings {
						out.Truncated = true
						break
					}
					out.Findings = append(out.Findings, certipyFinding{
						Category:      section.category,
						Name:          name,
						Vulnerability: certipySanitizeString(vuln),
					})
				}
				continue
			}
			vulnKeys := make([]string, 0, len(vulnMap))
			for vk := range vulnMap {
				vulnKeys = append(vulnKeys, vk)
			}
			sort.Strings(vulnKeys)
			for _, vk := range vulnKeys {
				if len(out.Findings) >= maxCertipyFindings {
					out.Truncated = true
					break
				}
				var detail string
				if err := json.Unmarshal(vulnMap[vk], &detail); err != nil {
					var detailAny any
					if err2 := json.Unmarshal(vulnMap[vk], &detailAny); err2 == nil {
						detail = fmt.Sprint(detailAny)
					}
				}
				out.Findings = append(out.Findings, certipyFinding{
					Category:      section.category,
					Name:          name,
					Vulnerability: certipySanitizeString(vk),
					Detail:        certipySanitizeString(detail),
				})
			}
		}
	}

	// The fixed auth helper and other Certipy actions emit JSON without the
	// find sections. Keep only an allowlisted, sanitized shape.
	if statusRaw, ok := top["status"]; ok {
		recognized = true
		var status string
		if err := json.Unmarshal(statusRaw, &status); err == nil {
			out.Status = certipySanitizeString(status)
		}
	}
	if accountRaw, ok := top["account"]; ok {
		recognized = true
		var account string
		if err := json.Unmarshal(accountRaw, &account); err == nil {
			out.Account = certipySanitizeString(account)
		}
	}
	if errorRaw, ok := top["error"]; ok {
		recognized = true
		var message string
		if err := json.Unmarshal(errorRaw, &message); err == nil {
			out.Error = certipySanitizeString(message)
		}
	}
	if !recognized {
		for _, key := range []string{"CA Name", "Template Name", "Request ID", "Certificate Authority", "Template", "Target", "Action"} {
			if _, ok := top[key]; ok {
				recognized = true
				break
			}
		}
	}
	if recognized && len(out.Findings) == 0 && len(out.Objects) == 0 && out.Status == "" && out.Account == "" && out.Error == "" {
		converted := make(map[string]any, len(top))
		for k, raw := range top {
			v, err := certipyDecodeValue(raw)
			if err != nil {
				return certipyParsed{}, fmt.Errorf("certipy result field %q is invalid", k)
			}
			converted[k] = v
		}
		sanitized, _ := certipySanitizeValue(converted, 0, &out.Truncated).(map[string]any)
		out.Result = sanitized
	}
	if !recognized {
		return certipyParsed{}, fmt.Errorf("certipy output does not contain certificate findings, CA, account, request or auth records")
	}
	return out, nil
}

func parseCertipyJSONOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	parsed, err := parseCertipyJSONBytes(input)
	if err != nil {
		return "", false
	}
	return aptMarshalNormalized("certipy-json", parsed)
}

func parseCertipyFiles(files []CollectedFile) (any, error) {
	if len(files) != 1 {
		return nil, fmt.Errorf("toolexec: certipy_action requires exactly one JSON output file")
	}
	file := files[0]
	if !strings.HasPrefix(file.Path, "/work/out/") || strings.Contains(file.Path, "..") || strings.ContainsAny(file.Path, "\\\x00") {
		return nil, fmt.Errorf("toolexec: invalid certipy output path %q", file.Path)
	}
	base := strings.ToLower(path.Base(file.Path))
	for _, bad := range []string{".pfx", ".p12", ".key", ".pem", ".ccache", ".kirbi"} {
		if strings.HasSuffix(base, bad) {
			return nil, fmt.Errorf("toolexec: certipy non-JSON key/credential output %q is not collected", file.Path)
		}
	}
	if !strings.HasSuffix(base, ".json") {
		return nil, fmt.Errorf("toolexec: certipy output %q must be JSON", file.Path)
	}
	parsed, err := parseCertipyJSONBytes(file.Data)
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

// ---------------------------------------------------------------------------
// Kerbrute and evil-winrm sanitized text
// ---------------------------------------------------------------------------

type kerbruteParsed struct {
	Parser        string   `json:"parser"`
	ValidUsers    []string `json:"valid_users"`
	InvalidUsers  []string `json:"invalid_users,omitempty"`
	ValidLogins   []string `json:"valid_logins,omitempty"`
	InvalidLogins int      `json:"invalid_logins,omitempty"`
	Tested        int      `json:"tested"`
	Valid         int      `json:"valid"`
	Errors        []string `json:"errors,omitempty"`
	Lines         []string `json:"lines,omitempty"`
	Truncated     bool     `json:"truncated"`
}

func parseKerbruteTextOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	lines, truncated := aptInputRawLines(input)
	if len(lines) == 0 {
		return "", false
	}
	out := kerbruteParsed{
		Parser:     "kerbrute-text",
		ValidUsers: []string{},
		Truncated:  truncated,
	}
	seenValid := map[string]bool{}
	seenInvalid := map[string]bool{}
	seenLogins := map[string]bool{}
	seenErrors := map[string]bool{}
	recognized := false
	for _, rawLine := range lines {
		raw := strings.TrimSpace(rawLine)
		if raw == "" {
			continue
		}
		if m := kerbruteValidRe.FindStringSubmatch(raw); m != nil {
			user := aptPrincipalName(m[1])
			if user != "" && !seenValid[user] && len(out.ValidUsers) < 1000 {
				seenValid[user] = true
				out.ValidUsers = append(out.ValidUsers, user)
			}
			recognized = true
		}
		if m := kerbruteInvalidRe.FindStringSubmatch(raw); m != nil {
			user := aptPrincipalName(m[1])
			if user != "" && !seenInvalid[user] && len(out.InvalidUsers) < 1000 {
				seenInvalid[user] = true
				out.InvalidUsers = append(out.InvalidUsers, user)
			}
			recognized = true
		}
		if m := kerbruteLoginRe.FindStringSubmatch(raw); m != nil {
			// Never retain the password portion of a VALID LOGIN line.
			user := aptPrincipalName(m[1])
			if user != "" && !seenLogins[user] && len(out.ValidLogins) < 1000 {
				seenLogins[user] = true
				out.ValidLogins = append(out.ValidLogins, user)
			}
			recognized = true
		}
		if kerbruteBadLoginRe.MatchString(raw) {
			out.InvalidLogins++
			recognized = true
		}
		if m := kerbruteDoneRe.FindStringSubmatch(raw); m != nil {
			tested, _ := strconv.Atoi(m[1])
			valid, _ := strconv.Atoi(m[2])
			out.Tested = tested
			out.Valid = valid
			recognized = true
		}
		lower := strings.ToLower(raw)
		if strings.Contains(lower, "version:") && strings.Contains(lower, "ropnop") {
			recognized = true
		}
		if strings.Contains(lower, "error") || strings.Contains(lower, "exception") ||
			strings.Contains(lower, "failed") || strings.Contains(lower, "denied") {
			line := aptCleanLine(rawLine, maxAptTextLineRunes)
			if line != "" && !seenErrors[line] && len(out.Errors) < 100 {
				seenErrors[line] = true
				out.Errors = append(out.Errors, line)
			}
		}
	}
	if !recognized {
		// Malformed/unrecognized output degrades to a bounded, sanitized
		// snippet instead of failing open with raw bytes.
		for _, rawLine := range lines {
			line := aptCleanLine(rawLine, maxAptTextLineRunes)
			if line == "" {
				continue
			}
			out.Lines = append(out.Lines, line)
			if len(out.Lines) >= 50 {
				out.Truncated = true
				break
			}
		}
		if len(out.Lines) == 0 {
			return "", false
		}
	}
	return aptMarshalNormalized("kerbrute-text", out)
}

// parseEvilWinRMTextOutput is an extension-only parser contract; no Task 9
// manifest references it because pinned evil-winrm 4.1 has no non-interactive
// command flag (see toolcatalog.APTSkippedManifests). It is retained for a
// future pinned version and for fixture/contract coverage.
func parseEvilWinRMTextOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	lines, truncated := aptInputRawLines(input)
	if len(lines) == 0 {
		return "", false
	}
	out := impacketTextParsed{Parser: "evil-winrm-text", Lines: []string{}, Truncated: truncated}
	for _, rawLine := range lines {
		line := aptCleanLine(rawLine, maxAptTextLineRunes)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "evil-winrm shell v") ||
			strings.HasPrefix(lower, "info: establishing connection") ||
			strings.HasPrefix(lower, "info: loading ps1 scripts") ||
			strings.HasPrefix(lower, "info: connection") {
			continue
		}
		if strings.HasPrefix(line, "*Evil-WinRM*") {
			if idx := strings.Index(line, "> "); idx >= 0 {
				line = strings.TrimSpace(line[idx+2:])
			} else {
				continue
			}
			if line == "" {
				continue
			}
		}
		out.Lines = append(out.Lines, line)
		if len(out.Lines) >= maxAptTextLines {
			out.Truncated = true
			break
		}
	}
	if len(out.Lines) == 0 {
		return "", false
	}
	return aptMarshalNormalized("evil-winrm-text", out)
}

type winrmPSParsed struct {
	Parser     string  `json:"parser"`
	StatusCode *int    `json:"status_code"`
	Stdout     string  `json:"stdout"`
	Stderr     string  `json:"stderr"`
	Error      *string `json:"error"`
	Truncated  bool    `json:"truncated"`
}

func parseWinRMPowerShellOutput(input []byte, maxBytes int) (string, bool) {
	_ = maxBytes
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return "", false
	}
	inputTruncated := false
	if len(trimmed) > maxAptParserInputBytes {
		trimmed = trimmed[:maxAptParserInputBytes]
		inputTruncated = true
	}
	var raw struct {
		StatusCode *int    `json:"status_code"`
		Stdout     *string `json:"stdout"`
		Stderr     *string `json:"stderr"`
		Error      *string `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return "", false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return "", false
	}
	if raw.StatusCode == nil && raw.Stdout == nil && raw.Stderr == nil && raw.Error == nil {
		return "", false
	}
	stdout, stdoutTruncated := aptSanitizeWinRMText(raw.Stdout)
	stderr, stderrTruncated := aptSanitizeWinRMText(raw.Stderr)
	errText, errorTruncated := aptSanitizeWinRMText(raw.Error)
	out := winrmPSParsed{
		Parser:     "winrm-ps",
		StatusCode: raw.StatusCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  inputTruncated || stdoutTruncated || stderrTruncated || errorTruncated,
	}
	if errText != "" {
		out.Error = &errText
	}
	return aptMarshalNormalized("winrm-ps", out)
}

func aptSanitizeWinRMText(value *string) (string, bool) {
	if value == nil {
		return "", false
	}
	text := *value
	truncated := false
	if len(text) > maxAptTextInputBytes {
		text = text[:maxAptTextInputBytes]
		truncated = true
	}
	text = aptStripANSI(text)
	text = aptStripCLIXML(text)
	if utf8.RuneCountInString(text) > 32*1024 {
		truncated = true
	}
	return cleanParsedText(text, 32*1024), truncated
}

func aptStripCLIXML(s string) string {
	if !strings.Contains(s, "<Objs") && !strings.Contains(strings.ToUpper(s), "#< CLIXML") {
		return s
	}
	var parts []string
	for _, match := range clixmlSTagRe.FindAllStringSubmatch(s, 64) {
		text := html.UnescapeString(match[1])
		text = clixmlEscapeRe.ReplaceAllStringFunc(text, decodeCLIXMLEscape)
		parts = append(parts, text)
	}
	if len(parts) > 0 {
		return strings.Join(parts, "\n")
	}
	cleaned := strings.ReplaceAll(s, "#< CLIXML", "")
	cleaned = clixmlTagRe.ReplaceAllString(cleaned, " ")
	return html.UnescapeString(cleaned)
}

func decodeCLIXMLEscape(match string) string {
	if len(match) != 7 {
		return ""
	}
	value, err := strconv.ParseUint(match[2:6], 16, 16)
	if err != nil || value == 0 {
		return ""
	}
	return string(rune(value))
}
