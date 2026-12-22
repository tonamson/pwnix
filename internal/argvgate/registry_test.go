package argvgate

import (
	"sort"
	"strings"
	"testing"
)

func validTestRule(name string) Rule {
	return Rule{
		Name:        name,
		Paths:       []string{"/usr/bin/" + name},
		NetworkMode: NetworkNone,
		MaxArgs:     8,
		Validate: func(argv []string, env []EnvAssignment) (ValidatedCommand, error) {
			if err := ValidateEnv(env); err != nil {
				return ValidatedCommand{}, err
			}
			return ValidatedCommand{Name: name, Argv: append([]string(nil), argv...)}, nil
		},
		ExtractTargets: func(argv []string) ([]string, error) { return nil, nil },
		Risk:           string(RiskLow),
		ApprovalClass:  "recon",
		OutputParser:   "text",
		RedirectAllowed: func(r Redirect) (SafeRedirect, error) {
			return SafeRedirectFor(r)
		},
	}
}

func TestNewRegistryRejectsInvalidRules(t *testing.T) {
	cases := []struct {
		name  string
		rules []Rule
	}{
		{"empty", nil},
		{"empty name", []Rule{validTestRule("")}},
		{"path name", []Rule{validTestRule("a/b")}},
		{"uppercase name", []Rule{validTestRule("Curl")}},
		{"shell denied", []Rule{validTestRule("bash")}},
		{"interpreter denied", []Rule{validTestRule("python3")}},
		{"dangerous command denied", []Rule{validTestRule("rm")}},
		{"denied env command", []Rule{validTestRule("env")}},
		{"duplicate names", []Rule{validTestRule("probe"), validTestRule("probe")}},
		{"missing paths", []Rule{func() Rule { r := validTestRule("probe"); r.Paths = nil; return r }()}},
		{"relative path", []Rule{func() Rule { r := validTestRule("probe"); r.Paths = []string{"usr/bin/probe"}; return r }()}},
		{"traversal path", []Rule{func() Rule { r := validTestRule("probe"); r.Paths = []string{"/usr/bin/../bin/probe"}; return r }()}},
		{"basename mismatch", []Rule{func() Rule { r := validTestRule("probe"); r.Paths = []string{"/usr/bin/other"}; return r }()}},
		{"outside path root", []Rule{func() Rule { r := validTestRule("probe"); r.Paths = []string{"/tmp/probe"}; return r }()}},
		{"duplicate path", []Rule{func() Rule {
			r := validTestRule("probe")
			r.Paths = []string{"/usr/bin/probe", "/usr/bin/probe"}
			return r
		}()}},
		{"wildcard path", []Rule{func() Rule { r := validTestRule("probe"); r.Paths = []string{"/usr/bin/pro*"}; return r }()}},
		{"unknown risk", []Rule{func() Rule { r := validTestRule("probe"); r.Risk = "extreme"; return r }()}},
		{"missing approval class", []Rule{func() Rule { r := validTestRule("probe"); r.ApprovalClass = ""; return r }()}},
		{"unknown approval class", []Rule{func() Rule { r := validTestRule("probe"); r.ApprovalClass = "nope"; return r }()}},
		{"critical without approval", []Rule{func() Rule { r := validTestRule("probe"); r.Risk = "critical"; r.RequiresApproval = false; return r }()}},
		{"high without approval", []Rule{func() Rule { r := validTestRule("probe"); r.Risk = "high"; r.RequiresApproval = false; return r }()}},
		{"dangerous class without approval", []Rule{func() Rule {
			r := validTestRule("probe")
			r.ApprovalClass = "destructive"
			r.RequiresApproval = false
			return r
		}()}},
		{"unknown network mode", []Rule{func() Rule { r := validTestRule("probe"); r.NetworkMode = "cloud"; return r }()}},
		{"proxy without extractor", []Rule{func() Rule {
			r := validTestRule("probe")
			r.NetworkMode = NetworkProxy
			r.ExtractTargets = nil
			return r
		}()}},
		{"gateway without extractor", []Rule{func() Rule {
			r := validTestRule("probe")
			r.NetworkMode = NetworkGateway
			r.ExtractTargets = nil
			return r
		}()}},
		{"nil validate", []Rule{func() Rule { r := validTestRule("probe"); r.Validate = nil; return r }()}},
		{"nil redirect allowed", []Rule{func() Rule { r := validTestRule("probe"); r.RedirectAllowed = nil; return r }()}},
		{"zero max args", []Rule{func() Rule { r := validTestRule("probe"); r.MaxArgs = 0; return r }()}},
		{"negative max args", []Rule{func() Rule { r := validTestRule("probe"); r.MaxArgs = -1; return r }()}},
		{"excessive max args", []Rule{func() Rule { r := validTestRule("probe"); r.MaxArgs = 1000; return r }()}},
		{"empty output parser", []Rule{func() Rule { r := validTestRule("probe"); r.OutputParser = ""; return r }()}},
		{"unsafe output parser", []Rule{func() Rule { r := validTestRule("probe"); r.OutputParser = "../x"; return r }()}},
		{"lab only without profile", []Rule{func() Rule { r := validTestRule("probe"); r.LabOnly = true; return r }()}},
		{"unknown lab profile", []Rule{func() Rule { r := validTestRule("probe"); r.LabOnly = true; r.LabProfile = "lab-nope"; return r }()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if reg, err := NewRegistry(tc.rules...); err == nil {
				t.Fatalf("NewRegistry accepted invalid rules: %#v", reg.Names())
			}
		})
	}
}

func TestDefaultRegistryClosedAllowlist(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatalf("DefaultRegistry: %v", err)
	}
	names := reg.Names()
	want := []string{"curl", "openssl"}
	if len(names) != len(want) {
		t.Fatalf("DefaultRegistry names = %#v, want %#v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("DefaultRegistry names = %#v, want %#v", names, want)
		}
	}
	absent := []string{
		"bash", "sh", "dash", "zsh", "echo", "cat", "python3", "python", "perl", "ruby",
		"node", "find", "xargs", "env", "sudo", "tee", "dd", "mount", "chmod", "chown",
		"rm", "mv", "cp", "ln", "nc", "ncat", "socat", "ssh", "scp", "git", "awk", "sed",
		"tar", "unzip", "curl2", "OpenSSL", "/usr/bin/curl", "",
	}
	for _, name := range absent {
		if _, ok := reg.Lookup(name); ok {
			t.Fatalf("DefaultRegistry unexpectedly allows %q", name)
		}
	}
	curl, ok := reg.Lookup("curl")
	if !ok {
		t.Fatal("curl rule missing")
	}
	if curl.NetworkMode != NetworkProxy || !curl.RequiresApproval || curl.Risk != string(RiskMedium) {
		t.Fatalf("unexpected curl rule metadata: %#v", curl)
	}
	if curl.AllowPipelineIn || curl.AllowPipelineOut {
		t.Fatal("curl pipelines must be disabled by default")
	}
	if curl.RequiresCredential {
		t.Fatal("curl must not require credentials by default")
	}
	openssl, ok := reg.Lookup("openssl")
	if !ok {
		t.Fatal("openssl rule missing")
	}
	if openssl.NetworkMode != NetworkGateway || !openssl.RequiresApproval || openssl.Risk != string(RiskMedium) {
		t.Fatalf("unexpected openssl rule metadata: %#v", openssl)
	}
	if openssl.AllowPipelineIn || openssl.AllowPipelineOut {
		t.Fatal("openssl pipelines must be disabled by default")
	}
	if reg.AllowPipeline("curl", "openssl") {
		t.Fatal("default registry must not allow pipelines without explicit pair registration")
	}
}

func TestRegistryPipelinePairs(t *testing.T) {
	producer := validTestRule("producer")
	producer.AllowPipelineOut = true
	consumer := validTestRule("consumer")
	consumer.AllowPipelineIn = true
	plain := validTestRule("plain")

	reg, err := NewRegistryWithPipelines([]PipelinePair{{Producer: "producer", Consumer: "consumer"}}, producer, consumer, plain)
	if err != nil {
		t.Fatalf("NewRegistryWithPipelines: %v", err)
	}
	if !reg.AllowPipeline("producer", "consumer") {
		t.Fatal("expected registered pipeline pair to be allowed")
	}
	if reg.AllowPipeline("consumer", "producer") {
		t.Fatal("reverse pipeline pair must not be allowed")
	}
	if reg.AllowPipeline("producer", "plain") || reg.AllowPipeline("plain", "consumer") {
		t.Fatal("unregistered pipeline pair must not be allowed")
	}

	badPairs := []struct {
		name  string
		pairs []PipelinePair
		rules []Rule
	}{
		{"unknown producer", []PipelinePair{{Producer: "missing", Consumer: "consumer"}}, []Rule{producer, consumer}},
		{"unknown consumer", []PipelinePair{{Producer: "producer", Consumer: "missing"}}, []Rule{producer, consumer}},
		{"producer flag false", []PipelinePair{{Producer: "plain", Consumer: "consumer"}}, []Rule{producer, consumer, plain}},
		{"consumer flag false", []PipelinePair{{Producer: "producer", Consumer: "plain"}}, []Rule{producer, consumer, plain}},
		{"duplicate pair", []PipelinePair{{Producer: "producer", Consumer: "consumer"}, {Producer: "producer", Consumer: "consumer"}}, []Rule{producer, consumer}},
		{"self pair", []PipelinePair{{Producer: "producer", Consumer: "producer"}}, []Rule{func() Rule { r := producer; r.AllowPipelineIn = true; return r }()}},
	}
	for _, tc := range badPairs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewRegistryWithPipelines(tc.pairs, tc.rules...); err == nil {
				t.Fatal("expected pipeline registry error")
			}
		})
	}
}

func TestRegistryNamesSortedAndLookupCopy(t *testing.T) {
	reg, err := NewRegistry(validTestRule("zeta"), validTestRule("alpha"))
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	names := reg.Names()
	if !sort.StringsAreSorted(names) || strings.Join(names, ",") != "alpha,zeta" {
		t.Fatalf("Names = %#v", names)
	}
	r, ok := reg.Lookup("alpha")
	if !ok {
		t.Fatal("alpha missing")
	}
	r.Paths[0] = "/usr/bin/mutated"
	again, _ := reg.Lookup("alpha")
	if again.Paths[0] != "/usr/bin/alpha" {
		t.Fatal("Lookup returned mutable registry state")
	}
}
