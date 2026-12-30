// Command pwnix-race fires a small bounded burst of concurrent identical
// HTTP(S) requests, released from a single barrier so they arrive near
// simultaneously, to test race conditions (double-spend, coupon/limit bypass,
// TOCTOU). It is not a load tool: the request count is hard-capped. Scope is
// enforced by the sandbox egress proxy (http.ProxyFromEnvironment). It prints a
// status histogram and one sample body as JSON; a race win usually shows as an
// unexpected status distribution (e.g. two 200s where only one should succeed).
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
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCount    = 20
	maxCount        = 50
	defaultTimeout  = 20 * time.Second
	maxTimeoutS     = 30
	maxHeaders      = 32
	sampleBodyBytes = 4096
	maxBodyLen      = 1048576
)

var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodDelete: true, http.MethodPatch: true,
}

type headerList []string

func (h *headerList) String() string     { return strings.Join(*h, ", ") }
func (h *headerList) Set(v string) error { *h = append(*h, v); return nil }

type raceResult struct {
	Count      int            `json:"count"`
	Sent       int            `json:"sent"`
	Statuses   map[string]int `json:"statuses"`
	ElapsedMs  int64          `json:"elapsed_ms"`
	SampleBody string         `json:"sample_body,omitempty"`
	Note       string         `json:"note"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil)) }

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
	// Allow all bursts to use fresh conns concurrently.
	transport.MaxIdleConnsPerHost = maxCount
	transport.MaxConnsPerHost = 0
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func run(args []string, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("pwnix-race", flag.ContinueOnError)
	fs.SetOutput(stderr)
	method := fs.String("X", http.MethodPost, "HTTP method")
	rawURL := fs.String("url", "", "target URL (http or https)")
	body := fs.String("data", "", "request body (inline)")
	count := fs.Int("n", defaultCount, "number of concurrent requests (1-50)")
	timeoutS := fs.Int("timeout-s", 0, "per-request timeout seconds (1-30)")
	var headers headerList
	fs.Var(&headers, "H", "request header 'Name: Value' (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	*method = strings.ToUpper(strings.TrimSpace(*method))
	if !allowedMethods[*method] {
		fmt.Fprintf(stderr, "pwnix-race: invalid -X method %q\n", *method)
		return 1
	}
	if *count < 1 || *count > maxCount {
		fmt.Fprintf(stderr, "pwnix-race: -n must be between 1 and %d\n", maxCount)
		return 1
	}
	if len(*body) > maxBodyLen {
		fmt.Fprintf(stderr, "pwnix-race: -data exceeds %d bytes\n", maxBodyLen)
		return 1
	}
	timeoutSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout-s" {
			timeoutSet = true
		}
	})
	if timeoutSet && (*timeoutS < 1 || *timeoutS > maxTimeoutS) {
		fmt.Fprintf(stderr, "pwnix-race: -timeout-s must be between 1 and %d\n", maxTimeoutS)
		return 1
	}
	if err := validateTargetURL(*rawURL); err != nil {
		fmt.Fprintf(stderr, "pwnix-race: invalid -url: %v\n", err)
		return 1
	}
	hdr, err := parseHeaders(headers)
	if err != nil {
		fmt.Fprintf(stderr, "pwnix-race: %v\n", err)
		return 1
	}
	if client == nil {
		client = newHTTPClient(*timeoutS)
	}

	type resp struct {
		status int
		body   string
		err    error
	}
	results := make([]resp, *count)
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(*count)
	start := time.Now()
	for i := 0; i < *count; i++ {
		go func(idx int) {
			defer wg.Done()
			var reader io.Reader
			if *body != "" {
				reader = strings.NewReader(*body)
			}
			req, rErr := http.NewRequestWithContext(context.Background(), *method, *rawURL, reader)
			if rErr != nil {
				results[idx] = resp{err: rErr}
				return
			}
			req.Header = hdr.Clone()
			<-barrier // release all goroutines together
			r, dErr := client.Do(req)
			if dErr != nil {
				results[idx] = resp{err: dErr}
				return
			}
			defer r.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(r.Body, sampleBodyBytes))
			results[idx] = resp{status: r.StatusCode, body: string(b)}
		}(i)
	}
	close(barrier)
	wg.Wait()
	elapsed := time.Since(start).Milliseconds()

	statuses := map[string]int{}
	sent := 0
	sample := ""
	for _, r := range results {
		if r.err != nil {
			statuses["error"]++
			continue
		}
		sent++
		statuses[strconv.Itoa(r.status)]++
		if sample == "" {
			sample = r.body
		}
	}
	note := fmt.Sprintf("%d concurrent %s requests; %d distinct outcome(s). A race win usually shows as an unexpected status mix.", *count, *method, distinctCount(statuses))

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(raceResult{
		Count: *count, Sent: sent, Statuses: statuses,
		ElapsedMs: elapsed, SampleBody: sample, Note: note,
	}); err != nil {
		fmt.Fprintf(stderr, "pwnix-race: write output: %v\n", err)
		return 1
	}
	return 0
}

func distinctCount(m map[string]int) int {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return len(keys)
}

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
		if name == "" || strings.ContainsAny(name, " \t") {
			return nil, fmt.Errorf("invalid header name in %q", item)
		}
		h.Add(name, value)
	}
	return h, nil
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
