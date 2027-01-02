// gen-juiceshop-bench regenerates benchmark/labs/juice-shop-full.json from a
// live OWASP Juice Shop instance by reading its authoritative challenge list
// at GET {target}/api/Challenges. Curated high-signal subset remains at
// benchmark/labs/juice-shop.json; this generator targets full scoreboard
// coverage for measuring harness recall across engine upgrades.
//
//	go run ./tools/gen-juiceshop-bench -target http://127.0.0.1:3000 -out benchmark/labs/juice-shop-full.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

type apiResp struct {
	Status string `json:"status"`
	Data   []struct {
		Key         string `json:"key"`
		Name        string `json:"name"`
		Category    string `json:"category"`
		Description string `json:"description"`
		Difficulty  int    `json:"difficulty"`
	} `json:"data"`
}

type matchBlock struct {
	OWASP          string   `json:"owasp"`
	AssetContains  string   `json:"asset_contains,omitempty"`
	Keywords       []string `json:"keywords,omitempty"`
	CWE            string   `json:"cwe,omitempty"`
}

type bug struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	OWASP    string     `json:"owasp"`
	CWE      string     `json:"cwe,omitempty"`
	Severity string     `json:"severity"`
	Points   int        `json:"points"`
	Match    matchBlock `json:"match"`
}

type catalogue struct {
	Lab     string `json:"lab"`
	Title   string `json:"title"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Target  string `json:"target"`
	Note    string `json:"note"`
	Bugs    []bug  `json:"bugs"`
}

var categoryOWASP = map[string]string{
	"Broken Access Control":       "A01",
	"Cryptographic Issues":        "A02",
	"Sensitive Data Exposure":     "A02",
	"Injection":                   "A03",
	"Improper Input Validation":   "A03",
	"XSS":                         "A03",
	"Insecure Deserialization":    "A08",
	"XXE":                         "A05",
	"Security Misconfiguration":   "A05",
	"Vulnerable Components":       "A06",
	"Broken Authentication":       "A07",
	"Broken Anti Automation":      "A07",
	"Observability Failures":      "A09",
	"Unvalidated Redirects":       "A10",
	"Miscellaneous":               "A10",
	"Security through Obscurity":  "A04",
}

// severityFor keeps the existing curated catalogue's severity ladder:
// difficulty 1-2 => medium, 3-4 => high, 5-6 => critical. Points track
// difficulty separately so hard challenges are worth more than severity alone.
func severityFor(d int) string {
	switch {
	case d <= 2:
		return "medium"
	case d <= 4:
		return "high"
	default:
		return "critical"
	}
}

func pointsFor(d int) int {
	return map[int]int{1: 2, 2: 3, 3: 5, 4: 7, 5: 10, 6: 15}[d]
}

var stop = map[string]bool{
	"the": true, "a": true, "an": true, "in": true, "of": true, "to": true,
	"for": true, "and": true, "or": true, "is": true, "on": true, "via": true,
	"by": true, "as": true, "at": true, "be": true, "with": true, "from": true,
	"your": true, "you": true, "that": true, "this": true, "it": true,
	"challenge": true, "one": true,
}

var wordPat = regexp.MustCompile(`[a-zA-Z0-9]+`)

func keywords(name string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, w := range wordPat.FindAllString(strings.ToLower(name), -1) {
		if len(w) < 3 || stop[w] || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

func main() {
	target := flag.String("target", "http://127.0.0.1:3000", "Juice Shop base URL")
	out := flag.String("out", "benchmark/labs/juice-shop-full.json", "output JSON path")
	version := flag.String("version", "v20.5.0", "Juice Shop version label")
	timeout := flag.Duration("timeout", 15*time.Second, "HTTP timeout")
	flag.Parse()

	client := &http.Client{Timeout: *timeout}
	resp, err := client.Get(strings.TrimRight(*target, "/") + "/api/Challenges")
	if err != nil {
		fatal("fetch challenges: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		fatal("GET /api/Challenges: %s\n%s", resp.Status, body)
	}
	var r apiResp
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		fatal("decode: %v", err)
	}
	if r.Status != "success" || len(r.Data) == 0 {
		fatal("unexpected response (status=%q count=%d)", r.Status, len(r.Data))
	}

	sort.Slice(r.Data, func(i, j int) bool { return r.Data[i].Key < r.Data[j].Key })
	bugs := make([]bug, 0, len(r.Data))
	unknownCat := map[string]int{}
	for _, c := range r.Data {
		owasp, ok := categoryOWASP[c.Category]
		if !ok {
			unknownCat[c.Category]++
			owasp = "A10"
		}
		kw := keywords(c.Name)
		// Category words feed the keyword list so findings tagged by
		// category still match even if the title doesn't survive
		// translation through the harness summariser.
		for _, w := range keywords(c.Category) {
			dup := false
			for _, existing := range kw {
				if existing == w {
					dup = true
					break
				}
			}
			if !dup {
				kw = append(kw, w)
			}
		}
		bugs = append(bugs, bug{
			ID:       "js-" + c.Key,
			Title:    c.Name,
			OWASP:    owasp,
			Severity: severityFor(c.Difficulty),
			Points:   pointsFor(c.Difficulty),
			Match: matchBlock{
				OWASP:    owasp,
				Keywords: kw,
			},
		})
	}
	if len(unknownCat) > 0 {
		fmt.Fprintf(os.Stderr, "warning: unknown categories defaulted to A10: %v\n", unknownCat)
	}

	cat := catalogue{
		Lab:     "juice-shop",
		Title:   "OWASP Juice Shop (full scoreboard)",
		Version: *version,
		Source:  "https://github.com/juice-shop/juice-shop",
		Target:  *target,
		Note:    "Auto-generated from live GET /api/Challenges. Regenerate with `go run ./tools/gen-juiceshop-bench`. Category→OWASP mapping best-effort (see tools/gen-juiceshop-bench/main.go); curated high-signal subset at benchmark/labs/juice-shop.json.",
		Bugs:    bugs,
	}
	buf, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		fatal("marshal: %v", err)
	}
	buf = append(buf, '\n')
	if err := os.WriteFile(*out, buf, 0o644); err != nil {
		fatal("write %s: %v", *out, err)
	}
	fmt.Printf("wrote %s (%d bugs)\n", *out, len(bugs))
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "gen-juiceshop-bench: "+format+"\n", a...)
	os.Exit(1)
}
