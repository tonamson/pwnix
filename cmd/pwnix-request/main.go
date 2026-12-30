// Command pwnix-request is a stateful HTTP(S) request wrapper for the
// pwnix-sandbox-web container. Unlike rt-fetch (GET/HEAD only), it supports the
// full method set, request headers (Authorization, Cookie, Content-Type, ...)
// and a request body, and it returns the response headers (including
// Set-Cookie) so an agent can thread cookies/tokens across a multi-step flow.
//
// Scope is enforced by the sandbox egress proxy (http.ProxyFromEnvironment), the
// same model as rt-fetch; this binary adds no network of its own. It prints one
// JSON object and exits non-zero only for invalid arguments or transport/read
// failures; HTTP status codes >= 400 are printed and exit 0.
//
// ponytail: no server-side cookie jar. The agent threads Set-Cookie -> Cookie
// and bearer tokens across calls via -H; add a per-run jar only if the model
// proves unable to carry session state itself.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	defaultMaxBytes    = 1048576
	maxAllowedBytes    = 2097152
	defaultBodyMaxLen  = 1048576
	defaultTimeout     = 20 * time.Second
	maxTimeoutS        = 30
	maxHeaders         = 32
	maxHeaderValueLen  = 8192
	maxRespHeaderBytes = 32768
)

var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodDelete: true, http.MethodPatch: true,
	http.MethodOptions: true,
}

type headerList []string

func (h *headerList) String() string { return strings.Join(*h, ", ") }
func (h *headerList) Set(v string) error {
	*h = append(*h, v)
	return nil
}

type requestResult struct {
	Status      int                 `json:"status"`
	ContentType string              `json:"content_type"`
	Headers     map[string][]string `json:"headers"`
	Body        string              `json:"body"`
	Truncated   bool                `json:"truncated"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

func newHTTPClient(timeoutS int) *http.Client {
	timeout := defaultTimeout
	if timeoutS > 0 {
		timeout = time.Duration(timeoutS) * time.Second
	}
	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.Proxy = http.ProxyFromEnvironment
	// Do not auto-follow redirects: a redirect can bounce to an out-of-scope or
	// loopback host; surface it to the agent instead.
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func run(args []string, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("pwnix-request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	method := fs.String("X", http.MethodGet, "HTTP method")
	rawURL := fs.String("url", "", "target URL (http or https)")
	body := fs.String("data", "", "request body (inline)")
	maxBytes := fs.Int("max-bytes", defaultMaxBytes, "maximum response bytes to read")
	timeoutS := fs.Int("timeout-s", 0, "request timeout in seconds (1-30, default 20)")
	var headers headerList
	fs.Var(&headers, "H", "request header 'Name: Value' (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "pwnix-request: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 1
	}
	*method = strings.ToUpper(strings.TrimSpace(*method))
	if !allowedMethods[*method] {
		fmt.Fprintf(stderr, "pwnix-request: invalid -X method %q\n", *method)
		return 1
	}
	if *maxBytes < 1 || *maxBytes > maxAllowedBytes {
		fmt.Fprintf(stderr, "pwnix-request: -max-bytes must be between 1 and %d\n", maxAllowedBytes)
		return 1
	}
	timeoutSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout-s" {
			timeoutSet = true
		}
	})
	if timeoutSet && (*timeoutS < 1 || *timeoutS > maxTimeoutS) {
		fmt.Fprintf(stderr, "pwnix-request: -timeout-s must be between 1 and %d seconds\n", maxTimeoutS)
		return 1
	}
	if len(*body) > defaultBodyMaxLen {
		fmt.Fprintf(stderr, "pwnix-request: -data exceeds %d bytes\n", defaultBodyMaxLen)
		return 1
	}
	if err := validateTargetURL(*rawURL); err != nil {
		fmt.Fprintf(stderr, "pwnix-request: invalid -url: %v\n", err)
		return 1
	}
	hdr, err := parseHeaders(headers)
	if err != nil {
		fmt.Fprintf(stderr, "pwnix-request: %v\n", err)
		return 1
	}

	switch {
	case client == nil:
		client = newHTTPClient(*timeoutS)
	case timeoutSet:
		c := *client
		c.Timeout = time.Duration(*timeoutS) * time.Second
		client = &c
	}

	var bodyReader io.Reader
	if *body != "" {
		bodyReader = strings.NewReader(*body)
	}
	req, err := http.NewRequestWithContext(context.Background(), *method, *rawURL, bodyReader)
	if err != nil {
		fmt.Fprintf(stderr, "pwnix-request: build request: %v\n", err)
		return 1
	}
	req.Header = hdr

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "pwnix-request: request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(*maxBytes)+1))
	if err != nil {
		fmt.Fprintf(stderr, "pwnix-request: read body: %v\n", err)
		return 1
	}
	truncated := false
	if len(data) > *maxBytes {
		data = data[:*maxBytes]
		truncated = true
	}

	out := requestResult{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     boundResponseHeaders(resp.Header),
		Body:        string(data),
		Truncated:   truncated,
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(stderr, "pwnix-request: write output: %v\n", err)
		return 1
	}
	return 0
}

// parseHeaders turns repeated "Name: Value" flags into an http.Header,
// rejecting CRLF (header injection), empty names and oversize values.
func parseHeaders(raw headerList) (http.Header, error) {
	if len(raw) > maxHeaders {
		return nil, fmt.Errorf("too many -H headers (max %d)", maxHeaders)
	}
	h := make(http.Header, len(raw))
	for _, item := range raw {
		if strings.ContainsAny(item, "\r\n") {
			return nil, errors.New("header must not contain CR or LF")
		}
		idx := strings.IndexByte(item, ':')
		if idx <= 0 {
			return nil, fmt.Errorf("header %q must be 'Name: Value'", item)
		}
		name := strings.TrimSpace(item[:idx])
		value := strings.TrimSpace(item[idx+1:])
		if name == "" {
			return nil, fmt.Errorf("header %q has empty name", item)
		}
		if len(value) > maxHeaderValueLen {
			return nil, fmt.Errorf("header %q value exceeds %d bytes", name, maxHeaderValueLen)
		}
		if strings.ContainsAny(name, " \t") {
			return nil, fmt.Errorf("header name %q must not contain whitespace", name)
		}
		h.Add(name, value)
	}
	return h, nil
}

// boundResponseHeaders returns a copy of the response headers capped at
// maxRespHeaderBytes total, sorted for stable output; Set-Cookie is kept so the
// agent can carry the session forward.
func boundResponseHeaders(src http.Header) map[string][]string {
	out := make(map[string][]string, len(src))
	names := make([]string, 0, len(src))
	for k := range src {
		names = append(names, k)
	}
	sort.Strings(names)
	total := 0
	for _, k := range names {
		for _, v := range src[k] {
			total += len(k) + len(v)
			if total > maxRespHeaderBytes {
				return out
			}
			out[k] = append(out[k], v)
		}
	}
	return out
}

func validateTargetURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("url is required")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("url must not contain whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("url is invalid: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("url scheme must be http or https; got %q", u.Scheme)
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return errors.New("url must include a host")
	}
	return nil
}
