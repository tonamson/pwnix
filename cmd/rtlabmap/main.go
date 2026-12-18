// Command rtlabmap queries the embedded OWASP Top 10 validation-lab map.
// It lets operators and AI agents answer questions such as "which lab
// challenges cover A03 and which tools are existing vs planned?" from a
// shell/tool call without reading the full guide. It contains no secrets and
// performs no network requests.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"rtresearch/internal/owasplab"
)

const usageText = `Usage: rtlabmap <command|flag> [args] [--json]

Query the OWASP Top 10 validation-lab map (composition profile lab-owasp10).

Commands:
  list                       List apps, categories (A01-A10) and chains
  category <A01..A10>        Show one OWASP category: labs, tools, workflow, evidence, training capture
  app <name>                 Show one lab app (juice-shop|lab, webgoat|lab-webgoat, wrongsecrets|lab-wrongsecrets)
  chain <id>                 Show one validation chain and steps
  help                       Show this help

Flags (equivalent to commands):
  --list                     List the full map (JSON with --json)
  --category <A01..A10>      Show one OWASP category
  --app <name>               Show one lab app
  --chain <id>               Show one validation chain
  --json                     Print machine-readable JSON instead of text

Examples:
  rtlabmap list
  rtlabmap --list --json
  rtlabmap category A03
  rtlabmap --category A10 --json
  rtlabmap app webgoat
  rtlabmap --app lab-wrongsecrets --json
  rtlabmap chain end_to_end_web_validation
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type query struct {
	mode  string // list|category|app|chain
	value string
	json  bool
	help  bool
}

func run(args []string, stdout, stderr io.Writer) int {
	q, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "rtlabmap: %v\n\n%s", err, usageText)
		return 2
	}
	if q.help {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	switch q.mode {
	case "list":
		if q.json {
			return writeJSON(stdout, stderr, owasplab.Get())
		}
		printList(stdout)
	case "category":
		c, ok := owasplab.FindCategory(q.value)
		if !ok {
			fmt.Fprintf(stderr, "rtlabmap: unknown category %q (valid: A01..A10)\n", q.value)
			return 2
		}
		if q.json {
			return writeJSON(stdout, stderr, c)
		}
		printCategory(stdout, c)
	case "app":
		a, ok := owasplab.FindApp(q.value)
		if !ok {
			fmt.Fprintf(stderr, "rtlabmap: unknown app %q (valid: juice-shop, webgoat, wrongsecrets or their lab-* service names)\n", q.value)
			return 2
		}
		if q.json {
			return writeJSON(stdout, stderr, a)
		}
		printApp(stdout, a)
	case "chain":
		ch, ok := owasplab.FindChain(q.value)
		if !ok {
			fmt.Fprintf(stderr, "rtlabmap: unknown chain %q (use 'rtlabmap list' to see ids)\n", q.value)
			return 2
		}
		if q.json {
			return writeJSON(stdout, stderr, ch)
		}
		printChain(stdout, ch)
	default:
		fmt.Fprintf(stderr, "rtlabmap: internal error: unhandled query mode %q\n", q.mode)
		return 2
	}
	return 0
}

func parseArgs(args []string) (query, error) {
	var q query
	var positional []string
	flagMode := ""
	flagValue := ""
	setFlagMode := func(mode, value string) error {
		if flagMode != "" {
			return fmt.Errorf("conflicting query flags --%s and --%s (use one query at a time)", flagMode, mode)
		}
		flagMode = mode
		flagValue = value
		return nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			q.help = true
		case arg == "--json":
			q.json = true
		case arg == "--list":
			if err := setFlagMode("list", ""); err != nil {
				return query{}, err
			}
		case arg == "--category" || arg == "--app" || arg == "--chain":
			if i+1 >= len(args) {
				return query{}, fmt.Errorf("flag %s requires a value", arg)
			}
			i++
			if strings.HasPrefix(args[i], "-") {
				return query{}, fmt.Errorf("flag %s requires a value, got %q", arg, args[i])
			}
			if err := setFlagMode(strings.TrimPrefix(arg, "--"), args[i]); err != nil {
				return query{}, err
			}
		case strings.HasPrefix(arg, "--category="):
			if err := setFlagMode("category", strings.TrimPrefix(arg, "--category=")); err != nil {
				return query{}, err
			}
		case strings.HasPrefix(arg, "--app="):
			if err := setFlagMode("app", strings.TrimPrefix(arg, "--app=")); err != nil {
				return query{}, err
			}
		case strings.HasPrefix(arg, "--chain="):
			if err := setFlagMode("chain", strings.TrimPrefix(arg, "--chain=")); err != nil {
				return query{}, err
			}
		case strings.HasPrefix(arg, "-"):
			return query{}, fmt.Errorf("unknown flag %q", arg)
		default:
			positional = append(positional, arg)
		}
	}
	if q.help {
		if len(positional) > 0 || flagMode != "" {
			return query{}, fmt.Errorf("--help cannot be combined with a query")
		}
		return query{help: true}, nil
	}
	if len(positional) > 0 {
		if flagMode != "" {
			return query{}, fmt.Errorf("cannot combine subcommand %q with query flag --%s", positional[0], flagMode)
		}
		switch positional[0] {
		case "list":
			if len(positional) != 1 {
				return query{}, fmt.Errorf("list takes no arguments")
			}
			q.mode = "list"
		case "category", "app", "chain":
			if len(positional) != 2 {
				return query{}, fmt.Errorf("%s requires exactly one argument", positional[0])
			}
			if strings.TrimSpace(positional[1]) == "" {
				return query{}, fmt.Errorf("%s requires a non-empty argument", positional[0])
			}
			q.mode = positional[0]
			q.value = positional[1]
		case "help":
			if len(positional) != 1 {
				return query{}, fmt.Errorf("help takes no arguments")
			}
			q.help = true
			return query{help: true}, nil
		default:
			return query{}, fmt.Errorf("unknown command %q", positional[0])
		}
	} else {
		if flagMode == "" {
			if q.json {
				return query{}, fmt.Errorf("--json requires a query command or flag (see --help)")
			}
			return query{}, fmt.Errorf("a command or query flag is required (see --help)")
		}
		q.mode = flagMode
		q.value = flagValue
		if q.mode != "list" && strings.TrimSpace(q.value) == "" {
			return query{}, fmt.Errorf("--%s requires a non-empty value", q.mode)
		}
	}
	return q, nil
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "rtlabmap: encode JSON: %v\n", err)
		return 1
	}
	return 0
}

func printList(w io.Writer) {
	m := owasplab.Get()
	fmt.Fprintf(w, "OWASP Top 10 validation lab map (version %s, generated %s)\n", m.Version, m.Generated)
	fmt.Fprintf(w, "Scope: %s\n\n", m.Scope)
	fmt.Fprintf(w, "Apps (%d):\n", len(m.Apps))
	for _, a := range m.Apps {
		fmt.Fprintf(w, "  %-12s %-20s service=%s localhost=%s internal=%s\n", a.Name, a.Title, a.Service, a.LocalhostURL, a.InternalURL)
	}
	fmt.Fprintf(w, "\nCategories (%d):\n", len(m.Top10))
	for _, c := range m.Top10 {
		fmt.Fprintf(w, "  %s  %-45s labs=%d existing_tools=%d planned_tools=%d\n", c.ID, c.Name, len(c.Labs), len(c.ExistingTools), len(c.PlannedTools))
	}
	fmt.Fprintf(w, "\nChains (%d):\n", len(m.Chains))
	for _, ch := range m.Chains {
		fmt.Fprintf(w, "  %-32s %s (%d steps)\n", ch.ID, ch.Name, len(ch.Steps))
	}
	fmt.Fprintf(w, "\nHint: use --json for machine-readable output (e.g. rtlabmap --list --json).\n")
}

func printCategory(w io.Writer, c owasplab.Category) {
	fmt.Fprintf(w, "%s\n", c.Name)
	fmt.Fprintf(w, "Summary: %s\n\n", c.Summary)
	fmt.Fprintf(w, "Labs (%d):\n", len(c.Labs))
	for _, l := range c.Labs {
		fmt.Fprintf(w, "  - [%s] %s\n    challenge: %s\n    hint: %s\n", l.App, l.Endpoint, l.Challenge, l.Hint)
	}
	fmt.Fprintf(w, "\nExisting tools (%d):\n", len(c.ExistingTools))
	for _, tr := range c.ExistingTools {
		fmt.Fprintf(w, "  - %s (%s) [%s]: %s\n", tr.Name, tr.Status, tr.Source, tr.Note)
	}
	fmt.Fprintf(w, "\nPlanned tools (%d):\n", len(c.PlannedTools))
	for _, tr := range c.PlannedTools {
		fmt.Fprintf(w, "  - %s (%s) [%s]: %s\n", tr.Name, tr.Status, tr.Source, tr.Note)
	}
	fmt.Fprintf(w, "\nWorkflow steps:\n")
	for i, s := range c.WorkflowSteps {
		fmt.Fprintf(w, "  %d. %s\n", i+1, s)
	}
	fmt.Fprintf(w, "\nExpected evidence:\n")
	for _, s := range c.ExpectedEvidence {
		fmt.Fprintf(w, "  - %s\n", s)
	}
	fmt.Fprintf(w, "\nReport section: %s\n", c.ReportSection)
	fmt.Fprintf(w, "ATT&CK techniques (generic mapping only; verify against harness mapping/M9): %s\n", strings.Join(c.AttckTechniques, ", "))
	fmt.Fprintf(w, "Training capture: mode=%s\n", c.TrainingCapture.Mode)
	fmt.Fprintf(w, "  signals:\n")
	for _, s := range c.TrainingCapture.Signals {
		fmt.Fprintf(w, "    - %s\n", s)
	}
	fmt.Fprintf(w, "  redaction: %s\n", c.TrainingCapture.Redaction)
}

func printApp(w io.Writer, a owasplab.App) {
	fmt.Fprintf(w, "%s (%s)\n", a.Title, a.Name)
	fmt.Fprintf(w, "Service: %s (compose profile %s)\n", a.Service, a.Profile)
	fmt.Fprintf(w, "Image: %s\n", a.Image)
	fmt.Fprintf(w, "Project: %s\n", a.Project)
	fmt.Fprintf(w, "License: %s\n", a.LicenseNote)
	fmt.Fprintf(w, "Localhost URL: %s\n", a.LocalhostURL)
	fmt.Fprintf(w, "In-sandbox URL: %s\n", a.InternalURL)
	fmt.Fprintf(w, "Health: %s (expect: %s)\n", a.HealthPath, a.HealthExpect)
	fmt.Fprintf(w, "Version notes: %s\n", a.VersionNote)
	fmt.Fprintf(w, "Default accounts / access:\n")
	for _, acct := range a.DefaultAccounts {
		fmt.Fprintf(w, "  - %s\n", acct)
	}
	if a.Notes != "" {
		fmt.Fprintf(w, "Notes: %s\n", a.Notes)
	}
}

func printChain(w io.Writer, ch owasplab.Chain) {
	fmt.Fprintf(w, "%s — %s\n", ch.ID, ch.Name)
	fmt.Fprintf(w, "%s\n", ch.Description)
	for _, s := range ch.Steps {
		role := ""
		if s.Role != "" {
			role = " role=" + s.Role
		}
		fmt.Fprintf(w, "\n%d. [%s] (%s%s)\n   action: %s\n   tools: %s\n   evidence: %s\n   training_capture: %s\n",
			s.Order, s.Stage, s.Status, role, s.Action, strings.Join(s.Tools, ", "), s.Evidence, s.TrainingCapture)
	}
}
