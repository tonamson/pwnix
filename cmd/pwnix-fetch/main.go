// Command rt-fetch is a fixed-argv HTTP(S) fetch wrapper for the
// pwnix-sandbox-web container. It prints a single JSON object with status,
// content type, body, and truncation flag. It exits non-zero only for invalid
// arguments or transport/read failures; HTTP status codes >= 400 are still
// printed and exit 0.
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
	"strings"
	"time"
)

const (
	defaultMaxBytes = 1048576
	maxAllowedBytes = 2097152
	defaultTimeout  = 20 * time.Second
	maxTimeoutS     = 30
)

type fetchResult struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Truncated   bool   `json:"truncated"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// newHTTPClient builds the production client: 20s default timeout (or
// the validated -timeout-s override) and environment proxy support via
// http.ProxyFromEnvironment (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY).
func newHTTPClient(timeoutS int) *http.Client {
	timeout := defaultTimeout
	if timeoutS > 0 {
		timeout = time.Duration(timeoutS) * time.Second
	}
	var transport *http.Transport
	if defaultTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = defaultTransport.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.Proxy = http.ProxyFromEnvironment
	return &http.Client{Timeout: timeout, Transport: transport}
}

// run is the testable entry point. When client is nil it uses the production
// client; tests may inject a client with custom transport or timeout.
func run(args []string, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("rt-fetch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	method := fs.String("X", http.MethodGet, "HTTP method: GET or HEAD")
	rawURL := fs.String("url", "", "target URL (http or https)")
	maxBytes := fs.Int("max-bytes", defaultMaxBytes, "maximum response bytes to read")
	timeoutS := fs.Int("timeout-s", 0, "request timeout in seconds (1-30, default 20)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	timeoutSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout-s" {
			timeoutSet = true
		}
	})
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "rt-fetch: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 1
	}
	if *method != http.MethodGet && *method != http.MethodHead {
		fmt.Fprintf(stderr, "rt-fetch: invalid -X method %q: must be GET or HEAD\n", *method)
		return 1
	}
	if *maxBytes < 1 || *maxBytes > maxAllowedBytes {
		fmt.Fprintf(stderr, "rt-fetch: -max-bytes must be between 1 and %d\n", maxAllowedBytes)
		return 1
	}
	if timeoutSet && (*timeoutS < 1 || *timeoutS > maxTimeoutS) {
		fmt.Fprintf(stderr, "rt-fetch: -timeout-s must be between 1 and %d seconds\n", maxTimeoutS)
		return 1
	}
	if err := validateTargetURL(*rawURL); err != nil {
		fmt.Fprintf(stderr, "rt-fetch: invalid -url: %v\n", err)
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

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, *method, *rawURL, nil)
	if err != nil {
		fmt.Fprintf(stderr, "rt-fetch: build request: %v\n", err)
		return 1
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "rt-fetch: request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	body := ""
	truncated := false
	if *method != http.MethodHead {
		limit := int64(*maxBytes) + 1
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
		if err != nil {
			fmt.Fprintf(stderr, "rt-fetch: read body: %v\n", err)
			return 1
		}
		if len(data) > *maxBytes {
			data = data[:*maxBytes]
			truncated = true
		}
		body = string(data)
	}

	out := fetchResult{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
		Truncated:   truncated,
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(stderr, "rt-fetch: write output: %v\n", err)
		return 1
	}
	return 0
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
