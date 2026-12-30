package argvgate

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const maxCurlArgs = 32

var (
	curlTimeoutPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	headerNamePattern  = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

func newCurlRule() Rule {
	return Rule{
		Name:             "curl",
		Paths:            []string{"/usr/bin/curl"},
		AllowPipelineIn:  false,
		AllowPipelineOut: false,
		NetworkMode:      NetworkProxy,
		MaxArgs:          maxCurlArgs,
		Validate: func(argv []string, env []EnvAssignment) (ValidatedCommand, error) {
			return validateCurl(argv, env)
		},
		ExtractTargets: func(argv []string) ([]string, error) {
			vc, err := validateCurl(argv, nil)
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

func parseCurlTimeout(raw string) error {
	if !curlTimeoutPattern.MatchString(raw) {
		return errors.New("argvgate: curl: timeout must be a positive number")
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || !(v > 0) || v > 3600 {
		return errors.New("argvgate: curl: timeout must be greater than 0 and at most 3600 seconds")
	}
	return nil
}

func curlHeaderDenied(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "host", "te", "trailer", "expect", "upgrade", "connection",
		"proxy-connection", "content-length", "transfer-encoding",
		"keep-alive", "forwarded", "x-real-ip", "x-host",
		"x-http-method", "x-http-method-override", "x-method",
		"x-method-override", "x-original-method", "x-original-uri",
		"x-original-url", "x-original-host", "x-override-host",
		"x-override-url", "x-rewrite-host", "x-rewrite-url",
		"x-forwarded-host", "x-forwarded-for", "x-forwarded-proto",
		"x-forwarded-port", "x-forwarded-server", "true-client-ip",
		"cf-connecting-ip", "x-client-ip":
		return true
	}
	for _, fragment := range []string{
		"authorization", "cookie", "token", "secret", "key", "auth",
		"session", "password", "passwd", "x-forwarded", "x-original",
		"x-rewrite", "x-override", "x-method", "method-override",
		"http-method", "original-url", "original-uri", "original-host",
		"rewrite-url", "override-url", "override-host", "forwarded",
	} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

func validateCurlHeader(raw string) error {
	if raw == "" || len(raw) > 1024 {
		return errors.New("argvgate: curl: header is empty or too long")
	}
	if strings.HasPrefix(raw, "@") || strings.Contains(raw, "{{") || strings.Contains(raw, "}}") {
		return errors.New("argvgate: curl: header file/placeholder references are not allowed")
	}
	idx := strings.IndexByte(raw, ':')
	if idx <= 0 {
		return errors.New("argvgate: curl: header must have the form Name: value")
	}
	name := strings.TrimSpace(raw[:idx])
	value := strings.TrimSpace(raw[idx+1:])
	if !headerNamePattern.MatchString(name) {
		return errors.New("argvgate: curl: header name is invalid")
	}
	if curlHeaderDenied(name) {
		return errors.New("argvgate: curl: header is not allowed")
	}
	if value == "" {
		return errors.New("argvgate: curl: header value must not be empty")
	}
	for _, r := range value {
		if r < 0x20 || r > 0x7e {
			return errors.New("argvgate: curl: header value contains invalid characters")
		}
	}
	return nil
}

// allowedCurlMethod restricts -X/--request to real HTTP methods a pentest
// chain needs (POST login/SQLi, PUT/PATCH, DELETE, OPTIONS), excluding TRACE
// and CONNECT. Case-insensitive, matching curl.
func allowedCurlMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}

func validateCurl(argv []string, env []EnvAssignment) (ValidatedCommand, error) {
	if len(argv) == 0 || argv[0] != "curl" {
		return ValidatedCommand{}, errors.New("argvgate: curl: command must be exactly curl")
	}
	if len(argv) > maxCurlArgs {
		return ValidatedCommand{}, errors.New("argvgate: curl: too many arguments")
	}
	if err := ValidateEnv(env); err != nil {
		return ValidatedCommand{}, err
	}
	for _, arg := range argv {
		if ContainsSecretBearingValue(arg) {
			return ValidatedCommand{}, errors.New("argvgate: curl: secret-bearing argument rejected")
		}
	}
	var (
		urlFlag    string
		urlPos     string
		headerSeen int
		dataSeen   int
		head       bool
	)
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "" {
			return ValidatedCommand{}, errors.New("argvgate: curl: empty argument is not allowed")
		}
		if strings.HasPrefix(tok, "-") {
			if tok == "-" || tok == "--" {
				return ValidatedCommand{}, errors.New("argvgate: curl: option is not allowed")
			}
			switch tok {
			case "-s", "--silent", "-S", "--show-error":
				continue
			case "-I", "--head":
				head = true
				continue
			}
			value := ""
			hasValue := false
			flagName := tok
			switch {
			case tok == "-H" || tok == "--header":
				flagName = "-H"
				if i+1 >= len(argv) {
					return ValidatedCommand{}, errors.New("argvgate: curl: header option requires a value")
				}
				i++
				value = argv[i]
				hasValue = true
			case strings.HasPrefix(tok, "--header="):
				flagName = "-H"
				value = strings.TrimPrefix(tok, "--header=")
				hasValue = true
			case tok == "--max-time" || tok == "--connect-timeout":
				if i+1 >= len(argv) {
					return ValidatedCommand{}, errors.New("argvgate: curl: timeout option requires a value")
				}
				i++
				value = argv[i]
				hasValue = true
			case strings.HasPrefix(tok, "--max-time="):
				flagName = "--max-time"
				value = strings.TrimPrefix(tok, "--max-time=")
				hasValue = true
			case strings.HasPrefix(tok, "--connect-timeout="):
				flagName = "--connect-timeout"
				value = strings.TrimPrefix(tok, "--connect-timeout=")
				hasValue = true
			case tok == "-X" || tok == "--request":
				flagName = "-X"
				if i+1 >= len(argv) {
					return ValidatedCommand{}, errors.New("argvgate: curl: request method option requires a value")
				}
				i++
				value = argv[i]
				hasValue = true
			case strings.HasPrefix(tok, "--request="):
				flagName = "-X"
				value = strings.TrimPrefix(tok, "--request=")
				hasValue = true
			case tok == "-d" || tok == "--data" || tok == "--data-raw" || tok == "--data-binary":
				flagName = "-d"
				if i+1 >= len(argv) {
					return ValidatedCommand{}, errors.New("argvgate: curl: data option requires a value")
				}
				i++
				value = argv[i]
				hasValue = true
			case strings.HasPrefix(tok, "--data=") || strings.HasPrefix(tok, "--data-raw=") || strings.HasPrefix(tok, "--data-binary="):
				flagName = "-d"
				value = tok[strings.IndexByte(tok, '=')+1:]
				hasValue = true
			case tok == "--url":
				if i+1 >= len(argv) {
					return ValidatedCommand{}, errors.New("argvgate: curl: url option requires a value")
				}
				i++
				value = argv[i]
				hasValue = true
				flagName = "--url"
			case strings.HasPrefix(tok, "--url="):
				flagName = "--url"
				value = strings.TrimPrefix(tok, "--url=")
				hasValue = true
			default:
				return ValidatedCommand{}, errors.New("argvgate: curl: unknown or disallowed option")
			}
			if !hasValue {
				return ValidatedCommand{}, errors.New("argvgate: curl: option requires a value")
			}
			switch flagName {
			case "-H":
				if err := validateCurlHeader(value); err != nil {
					return ValidatedCommand{}, err
				}
				headerSeen++
				if headerSeen > 16 {
					return ValidatedCommand{}, errors.New("argvgate: curl: too many headers")
				}
			case "--max-time", "--connect-timeout":
				if err := parseCurlTimeout(value); err != nil {
					return ValidatedCommand{}, err
				}
			case "-X":
				if !allowedCurlMethod(value) {
					return ValidatedCommand{}, errors.New("argvgate: curl: disallowed request method")
				}
			case "-d":
				// @ would make curl read a local file into the body (upload/
				// exfil vector); agents must pre-encode payloads instead.
				if strings.HasPrefix(value, "@") {
					return ValidatedCommand{}, errors.New("argvgate: curl: data file references are not allowed")
				}
				dataSeen++
				if dataSeen > 8 {
					return ValidatedCommand{}, errors.New("argvgate: curl: too many data arguments")
				}
			case "--url":
				if value == "" || strings.HasPrefix(value, "@") {
					return ValidatedCommand{}, errors.New("argvgate: curl: invalid url option")
				}
				if urlFlag != "" {
					return ValidatedCommand{}, errors.New("argvgate: curl: multiple URLs are not allowed")
				}
				urlFlag = value
			default:
				return ValidatedCommand{}, errors.New("argvgate: curl: unknown option")
			}
			continue
		}
		if strings.HasPrefix(tok, "@") {
			return ValidatedCommand{}, errors.New("argvgate: curl: file reference arguments are not allowed")
		}
		if urlPos != "" {
			return ValidatedCommand{}, errors.New("argvgate: curl: multiple URLs are not allowed")
		}
		urlPos = tok
	}
	_ = head // method (GET default, -I HEAD, -X/-d others) is validated above.
	urlValue := urlFlag
	if urlValue != "" && urlPos != "" {
		return ValidatedCommand{}, errors.New("argvgate: curl: ambiguous multiple URLs")
	}
	if urlValue == "" {
		urlValue = urlPos
	}
	if urlValue == "" {
		return ValidatedCommand{}, errors.New("argvgate: curl: URL is required")
	}
	target, err := ParseTarget(urlValue)
	if err != nil || target.Kind != "url" {
		return ValidatedCommand{}, errors.New("argvgate: curl: invalid URL target")
	}
	return ValidatedCommand{
		Name:        "curl",
		Argv:        copyStrings(argv),
		Targets:     []string{target.Raw},
		NetworkMode: NetworkProxy,
	}, nil
}
