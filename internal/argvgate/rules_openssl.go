package argvgate

import (
	"errors"
	"strconv"
	"strings"

	"pwnix/internal/toolcatalog"
)

const maxOpensslArgs = 32

func newOpensslRule() Rule {
	return Rule{
		Name:             "openssl",
		Paths:            []string{"/usr/bin/openssl"},
		AllowPipelineIn:  false,
		AllowPipelineOut: false,
		NetworkMode:      NetworkGateway,
		MaxArgs:          maxOpensslArgs,
		Validate: func(argv []string, env []EnvAssignment) (ValidatedCommand, error) {
			return validateOpenssl(argv, env)
		},
		ExtractTargets: func(argv []string) ([]string, error) {
			vc, err := validateOpenssl(argv, nil)
			if err != nil {
				return nil, err
			}
			return copyStrings(vc.Targets), nil
		},
		Risk:             string(RiskMedium),
		ApprovalClass:    "recon",
		RequiresApproval: true,
		OutputParser:     "text",
		RedirectAllowed: func(r Redirect) (SafeRedirect, error) {
			return SafeRedirectFor(r)
		},
	}
}

func validateOpenssl(argv []string, env []EnvAssignment) (ValidatedCommand, error) {
	if len(argv) < 2 || argv[0] != "openssl" {
		return ValidatedCommand{}, errors.New("argvgate: openssl: command must be openssl with x509 or s_client subcommand")
	}
	if len(argv) > maxOpensslArgs {
		return ValidatedCommand{}, errors.New("argvgate: openssl: too many arguments")
	}
	if err := ValidateEnv(env); err != nil {
		return ValidatedCommand{}, err
	}
	for _, arg := range argv {
		if ContainsSecretBearingValue(arg) {
			return ValidatedCommand{}, errors.New("argvgate: openssl: secret-bearing argument rejected")
		}
	}
	switch argv[1] {
	case "x509":
		return validateOpensslX509(argv)
	case "s_client":
		return validateOpensslSClient(argv)
	default:
		return ValidatedCommand{}, errors.New("argvgate: openssl: only x509 and s_client subcommands are allowed")
	}
}

func validateOpensslX509(argv []string) (ValidatedCommand, error) {
	seen := map[string]bool{}
	hasIn := false
	for i := 2; i < len(argv); i++ {
		tok := argv[i]
		if tok == "" || !strings.HasPrefix(tok, "-") || tok == "--" {
			return ValidatedCommand{}, errors.New("argvgate: openssl x509: unexpected argument or option")
		}
		if seen[tok] {
			return ValidatedCommand{}, errors.New("argvgate: openssl x509: duplicate option")
		}
		seen[tok] = true
		switch tok {
		case "-noout", "-text", "-subject", "-issuer", "-serial", "-dates",
			"-fingerprint", "-hash", "-modulus", "-pubkey":
			continue
		// x509 deliberately allows no CAfile/trust/engine/provider/pass/write
		// options; only safe read-only inspection flags are accepted.
		case "-in":
			if i+1 >= len(argv) {
				return ValidatedCommand{}, errors.New("argvgate: openssl x509: option requires a path")
			}
			i++
			value := argv[i]
			if err := ValidateWorkInputPath(value); err != nil {
				return ValidatedCommand{}, errors.New("argvgate: openssl x509: input path is not allowed")
			}
			hasIn = true
		case "-checkend":
			if i+1 >= len(argv) {
				return ValidatedCommand{}, errors.New("argvgate: openssl x509: checkend requires a value")
			}
			i++
			value := argv[i]
			if value == "" {
				return ValidatedCommand{}, errors.New("argvgate: openssl x509: checkend value is invalid")
			}
			for j := 0; j < len(value); j++ {
				if value[j] < '0' || value[j] > '9' {
					return ValidatedCommand{}, errors.New("argvgate: openssl x509: checkend value is invalid")
				}
			}
			n, err := strconv.ParseUint(value, 10, 31)
			if err != nil {
				return ValidatedCommand{}, errors.New("argvgate: openssl x509: checkend value is out of range")
			}
			_ = n
		default:
			return ValidatedCommand{}, errors.New("argvgate: openssl x509: option is not allowed")
		}
	}
	if !hasIn {
		return ValidatedCommand{}, errors.New("argvgate: openssl x509: -in is required")
	}
	return ValidatedCommand{
		Name:        "openssl",
		Argv:        copyStrings(argv),
		Targets:     []string{},
		NetworkMode: NetworkOffline,
	}, nil
}

func validateOpensslSClient(argv []string) (ValidatedCommand, error) {
	seen := map[string]bool{}
	var connectRaw, serverName string
	hasConnect := false
	tls12, tls13 := false, false
	for i := 2; i < len(argv); i++ {
		tok := argv[i]
		if tok == "" || !strings.HasPrefix(tok, "-") || tok == "--" {
			return ValidatedCommand{}, errors.New("argvgate: openssl s_client: unexpected argument or option")
		}
		if seen[tok] {
			return ValidatedCommand{}, errors.New("argvgate: openssl s_client: duplicate option")
		}
		seen[tok] = true
		switch tok {
		case "-brief", "-showcerts", "-verify_return_error":
			continue
		case "-tls1_2":
			tls12 = true
			continue
		case "-tls1_3":
			tls13 = true
			continue
		case "-connect":
			if i+1 >= len(argv) {
				return ValidatedCommand{}, errors.New("argvgate: openssl s_client: -connect requires a value")
			}
			i++
			connectRaw = argv[i]
			hasConnect = true
		case "-servername":
			if i+1 >= len(argv) {
				return ValidatedCommand{}, errors.New("argvgate: openssl s_client: -servername requires a value")
			}
			i++
			serverName = argv[i]
			if serverName == "" {
				return ValidatedCommand{}, errors.New("argvgate: openssl s_client: -servername requires a non-empty hostname")
			}
		default:
			return ValidatedCommand{}, errors.New("argvgate: openssl s_client: option is not allowed")
		}
	}
	if tls12 && tls13 {
		return ValidatedCommand{}, errors.New("argvgate: openssl s_client: conflicting TLS version flags")
	}
	if !hasConnect {
		return ValidatedCommand{}, errors.New("argvgate: openssl s_client: -connect is required")
	}
	target, err := ParseTarget(connectRaw)
	if err != nil || target.Kind != "host" {
		return ValidatedCommand{}, errors.New("argvgate: openssl s_client: invalid -connect target")
	}
	if serverName != "" {
		if _, err := toolcatalog.ValidateHostname(serverName); err != nil {
			return ValidatedCommand{}, errors.New("argvgate: openssl s_client: invalid -servername")
		}
	}
	return ValidatedCommand{
		Name:        "openssl",
		Argv:        copyStrings(argv),
		Targets:     []string{target.Raw},
		NetworkMode: NetworkGateway,
	}, nil
}
