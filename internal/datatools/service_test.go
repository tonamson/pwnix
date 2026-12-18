package datatools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/toolcatalog"
)

const fixtureCommit = "40ec65b3d4b2d48f7879791ef5066b4e481f42cb"

func fixtureSHA(n int) string {
	chars := "0123456789abcdef"
	b := make([]byte, 64)
	for i := range b {
		b[i] = chars[(i+n)%len(chars)]
	}
	return string(b)
}

type fixtureEntry struct {
	Category     string   `json:"category"`
	Title        string   `json:"title"`
	Path         string   `json:"path"`
	SourcePath   string   `json:"source_path,omitempty"`
	SHA256       string   `json:"sha256"`
	Bytes        int64    `json:"bytes"`
	Headings     []string `json:"headings,omitempty"`
	Snippets     []string `json:"snippets,omitempty"`
	SourceCommit string   `json:"source_commit,omitempty"`
	License      string   `json:"license,omitempty"`
}

type fixtureIndexDoc struct {
	Version      int            `json:"version"`
	Source       string         `json:"source"`
	SourceCommit string         `json:"source_commit"`
	License      string         `json:"license"`
	Entries      []fixtureEntry `json:"entries"`
}

func makeFixtureEntry(n int, category, title, path string, headings, snippets []string) fixtureEntry {
	return fixtureEntry{
		Category:     category,
		Title:        title,
		Path:         path,
		SHA256:       fixtureSHA(n),
		Bytes:        int64(len(strings.Join(snippets, ""))),
		Headings:     headings,
		Snippets:     snippets,
		SourceCommit: fixtureCommit,
		License:      "MIT",
	}
}

func makeFixtureIndexJSON(t *testing.T, entries []fixtureEntry) []byte {
	t.Helper()
	doc := fixtureIndexDoc{
		Version:      1,
		Source:       "PayloadsAllTheThings",
		SourceCommit: fixtureCommit,
		License:      "MIT",
		Entries:      entries,
	}
	b, err := json.Marshal(doc)
	require.NoError(t, err)
	return b
}

func defaultFixtureEntries() []fixtureEntry {
	return []fixtureEntry{
		makeFixtureEntry(1, "xss", "Polyglot XSS", "payloads/xss/02-polyglot.md",
			[]string{"Polyglot XSS", "Common Payloads"},
			[]string{`jaVasCript:alert(1)`, `"><img src=x onerror=alert(1)>`}),
		makeFixtureEntry(2, "xss", "XSS Filter Bypass", "payloads/xss/01-filter-bypass.md",
			[]string{"XSS Filter Bypass"},
			[]string{`<script>alert(document.cookie)</script>`}),
		makeFixtureEntry(3, "sqli", "SQL Injection", "payloads/sqli/README.md",
			[]string{"SQL Injection"},
			[]string{`' OR '1'='1`, `UNION SELECT username,password FROM users`}),
		makeFixtureEntry(4, "graphql-api", "GraphQL Injection", "payloads/graphql-api/README.md",
			[]string{"GraphQL Injection"},
			[]string{`{__schema{types{name}}}`}),
		makeFixtureEntry(5, "xss", "Secret Snippet", "payloads/xss/secret.md",
			[]string{"Secret Snippet"},
			[]string{"Authorization: Bearer sk-abcdef1234567890 password=hunter2"}),
		makeFixtureEntry(6, "ssrf", "Server Side Request Forgery", "payloads/ssrf/README.md",
			nil,
			[]string{"http://169.254.169.254/latest/meta-data/"}),
	}
}

func newFixtureService(t *testing.T, entries []fixtureEntry) (*Service, *fixtureFileReader) {
	t.Helper()
	reader := &fixtureFileReader{data: map[string][]byte{
		PayloadIndexDatasetID: makeFixtureIndexJSON(t, entries),
	}}
	return NewService(reader), reader
}

func TestPayloadLookupBasicSearchCitationsAndCache(t *testing.T) {
	svc, reader := newFixtureService(t, defaultFixtureEntries())
	require.Empty(t, reader.callSnapshot(), "service must load the dataset lazily")
	require.Empty(t, svc.loaded)

	resp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "POLYGLOT"})
	require.NoError(t, err)
	require.Equal(t, "POLYGLOT", resp.Query)
	require.Equal(t, DefaultLimit, resp.Limit)
	require.Equal(t, "untrusted", resp.Trust)
	require.NotEmpty(t, resp.Results)
	first := resp.Results[0]
	require.Equal(t, "xss", first.Category)
	require.Equal(t, "payloads/xss/02-polyglot.md", first.File)
	require.Equal(t, "Polyglot XSS", first.Title)
	require.Contains(t, first.Snippet, "jaVasCript")
	require.LessOrEqual(t, len(first.Snippet), 4096)
	require.Equal(t, Citation{
		Category:     "xss",
		File:         "payloads/xss/02-polyglot.md",
		Title:        "Polyglot XSS",
		SourceCommit: fixtureCommit,
		SHA256:       fixtureSHA(1),
		License:      "MIT",
		Trust:        "untrusted",
	}, first.Citation)
	require.Equal(t, []string{PayloadIndexDatasetID}, reader.callSnapshot())

	raw, err := svc.LookupJSON(context.Background(), PayloadLookupArgs{Query: "onerror"})
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	results := decoded["results"].([]any)
	require.NotEmpty(t, results)
	citation := results[0].(map[string]any)["citation"].(map[string]any)
	require.ElementsMatch(t, []string{"category", "file", "title", "source_commit", "sha256", "license", "trust"}, mapKeys(citation))
	require.Equal(t, "MIT", citation["license"])
	require.Equal(t, "untrusted", citation["trust"])
	require.Equal(t, fixtureCommit, citation["source_commit"])
	require.Equal(t, fixtureSHA(1), citation["sha256"])
	require.Contains(t, string(raw), `"trust":"untrusted"`)

	// Lazy loaded index cached: more calls do not re-read the dataset.
	_, err = svc.Lookup(context.Background(), PayloadLookupArgs{Query: "script"})
	require.NoError(t, err)
	require.Equal(t, []string{PayloadIndexDatasetID}, reader.callSnapshot())
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestPayloadLookupSearchFieldsCaseInsensitive(t *testing.T) {
	entries := []fixtureEntry{
		{
			Category: "ssti", Title: "Template Notes", Path: "payloads/ssti/notes.md",
			SHA256: fixtureSHA(7), Headings: []string{"Unique Heading Marker"},
			Snippets: []string{"snippet-only-token appears here"}, SourceCommit: fixtureCommit, License: "MIT",
		},
	}
	svc, _ := newFixtureService(t, entries)
	for _, tc := range []struct {
		query string
		want  bool
	}{
		{"unique heading marker", true},
		{"HEADING MARKER", true},
		{"SNIPPET-ONLY-TOKEN", true},
		{"template notes", true},
		{"nomatch", false},
	} {
		resp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: tc.query})
		require.NoError(t, err, tc.query)
		require.Equal(t, tc.want, len(resp.Results) > 0, tc.query)
		if tc.want {
			require.Equal(t, 1, resp.Total)
			require.Equal(t, "payloads/ssti/notes.md", resp.Results[0].File)
			require.NotEmpty(t, resp.Results[0].Snippet)
		} else {
			require.NotNil(t, resp.Results)
			require.Empty(t, resp.Results)
			require.Equal(t, 0, resp.Total)
		}
	}
}

func TestPayloadLookupCategoryFilterAndLimit(t *testing.T) {
	entries := defaultFixtureEntries()
	for i := 0; i < 6; i++ {
		entries = append(entries, makeFixtureEntry(20+i, "command-injection", fmt.Sprintf("Match %d", i),
			fmt.Sprintf("payloads/command-injection/match-%d.md", i), []string{"match"}, []string{"match snippet"}))
	}
	svc, _ := newFixtureService(t, entries)

	resp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "injection"})
	require.NoError(t, err)
	require.Equal(t, 2, len(resp.Results)) // sqli README + graphql-api README
	// Verify category filtering separates payload categories.
	sqliResp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "injection", Category: "sqli", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, sqliResp.Results)
	for _, item := range sqliResp.Results {
		require.Equal(t, "sqli", item.Category)
	}
	noneResp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "injection", Category: "ssrf"})
	require.NoError(t, err)
	require.Empty(t, noneResp.Results)

	limited, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "match"})
	require.NoError(t, err)
	require.Equal(t, DefaultLimit, len(limited.Results))
	require.Equal(t, 6, limited.Total)
	require.True(t, limited.Truncated)
	require.Equal(t, DefaultLimit, limited.Limit)

	maxed, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "match", Limit: 10})
	require.NoError(t, err)
	require.Len(t, maxed.Results, 6)
	require.False(t, maxed.Truncated)

	one, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "match", Limit: 1})
	require.NoError(t, err)
	require.Len(t, one.Results, 1)
	require.True(t, one.Truncated)
	require.Equal(t, 6, one.Total)

	for _, args := range []PayloadLookupArgs{
		{Query: ""},
		{Query: "   "},
		{Query: "xss\x00"},
		{Query: "xss\nnext"},
		{Query: strings.Repeat("a", 257)},
		{Query: "xss", Limit: -1},
		{Query: "xss", Limit: 11},
		{Query: "xss", Category: "not-a-category"},
		{Query: "xss", Category: "XSS"},
	} {
		_, err := svc.Lookup(context.Background(), args)
		require.Error(t, err, "%+v", args)
	}
}

func TestPayloadLookupBoundsSnippetsAndRedactsUntrustedContent(t *testing.T) {
	longSnippet := strings.Repeat("é", 2048) // 4096 bytes, within index max runes
	entries := []fixtureEntry{
		makeFixtureEntry(31, "xss", "Long Snippet", "payloads/xss/long.md", nil, []string{longSnippet}),
		makeFixtureEntry(32, "xss", "Authorization Notes", "payloads/xss/auth.md", nil,
			[]string{"Authorization: Bearer sk-abcdef1234567890 password=hunter2"}),
		makeFixtureEntry(33, "xss", "Custom Needle", "payloads/xss/custom.md", nil,
			[]string{"needle appears here"}),
	}
	svc, _ := newFixtureService(t, entries)

	resp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "é"})
	require.NoError(t, err)
	require.NotEmpty(t, resp.Results)
	require.LessOrEqual(t, len([]byte(resp.Results[0].Snippet)), MaxSnippetBytes)
	require.LessOrEqual(t, len(resp.Results[0].Snippet), 4096)

	raw, err := svc.LookupJSON(context.Background(), PayloadLookupArgs{Query: "Authorization"})
	require.NoError(t, err)
	text := string(raw)
	require.NotContains(t, text, "sk-abcdef1234567890")
	require.NotContains(t, text, "hunter2")
	require.Contains(t, text, "[REDACTED]")

	// Query echo is redacted too; raw secret never appears in output.
	raw, err = svc.LookupJSON(context.Background(), PayloadLookupArgs{Query: "Authorization token=supersecret"})
	require.NoError(t, err)
	require.NotContains(t, string(raw), "supersecret")
	require.Contains(t, string(raw), "[REDACTED]")

	svc.Redactor = testRedactor{replacer: strings.NewReplacer("needle", "[CUSTOM]")}
	raw, err = svc.LookupJSON(context.Background(), PayloadLookupArgs{Query: "needle"})
	require.NoError(t, err)
	require.NotContains(t, string(raw), "needle appears")
	require.Contains(t, string(raw), "[CUSTOM]")
}

func TestPayloadLookupIndexValidationAndDoS(t *testing.T) {
	t.Run("reader lazy failures and retry", func(t *testing.T) {
		valid := makeFixtureIndexJSON(t, defaultFixtureEntries())
		reader := &fixtureFileReader{err: errors.New("dind unavailable")}
		svc := NewService(reader)
		_, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "dind unavailable")
		require.Equal(t, []string{PayloadIndexDatasetID}, reader.callSnapshot())

		reader.mu.Lock()
		reader.err = nil
		reader.data = map[string][]byte{PayloadIndexDatasetID: valid}
		reader.mu.Unlock()
		resp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
		require.NoError(t, err)
		require.NotEmpty(t, resp.Results)

		_, err = NewService(nil).Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "reader is not configured")

		empty := NewService(&fixtureFileReader{data: map[string][]byte{PayloadIndexDatasetID: {}}})
		_, err = empty.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
		require.Error(t, err)

		ds, ok := toolcatalog.GetDataSet(PayloadIndexDatasetID)
		require.True(t, ok)
		oversize := NewService(&fixtureFileReader{data: map[string][]byte{PayloadIndexDatasetID: make([]byte, ds.MaxBytes+1)}})
		_, err = oversize.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "max_bytes")
	})

	t.Run("invalid index documents rejected", func(t *testing.T) {
		validEntries := defaultFixtureEntries()
		tooManyEntries := make([]fixtureEntry, 513)
		for i := range tooManyEntries {
			tooManyEntries[i] = makeFixtureEntry(i, "xss", fmt.Sprintf("T%d", i), fmt.Sprintf("payloads/xss/%d.md", i), nil, []string{"x"})
		}
		valid := makeFixtureIndexJSON(t, validEntries)
		cases := map[string][]byte{
			"empty":              nil,
			"malformed":          []byte(`{"version":1,`),
			"not object":         []byte(`[]`),
			"trailing":           append(append([]byte(nil), valid...), []byte(`{"x":1}`)...),
			"unknown field":      []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[],"extra":true}`),
			"version":            []byte(`{"version":2,"source":"s","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[{"category":"xss","title":"t","path":"payloads/x.md","sha256":"` + fixtureSHA(1) + `"}]}`),
			"empty entries":      []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[]}`),
			"bad license":        []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"Apache-2.0","entries":[{"category":"xss","title":"t","path":"payloads/x.md","sha256":"` + fixtureSHA(1) + `"}]}`),
			"bad commit":         []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"deadbeef","license":"MIT","entries":[{"category":"xss","title":"t","path":"payloads/x.md","sha256":"` + fixtureSHA(1) + `"}]}`),
			"bad category":       []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[{"category":"other","title":"t","path":"payloads/x.md","sha256":"` + fixtureSHA(1) + `"}]}`),
			"bad path traversal": []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[{"category":"xss","title":"t","path":"payloads/../etc/passwd","sha256":"` + fixtureSHA(1) + `"}]}`),
			"bad path root":      []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[{"category":"xss","title":"t","path":"/etc/passwd","sha256":"` + fixtureSHA(1) + `"}]}`),
			"empty title":        []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[{"category":"xss","title":"","path":"payloads/x.md","sha256":"` + fixtureSHA(1) + `"}]}`),
			"bad sha":            []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[{"category":"xss","title":"t","path":"payloads/x.md","sha256":"abc"}]}`),
			"negative bytes":     []byte(`{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + fixtureCommit + `","license":"MIT","entries":[{"category":"xss","title":"t","path":"payloads/x.md","sha256":"` + fixtureSHA(1) + `","bytes":-1}]}`),
			"too many entries":   makeFixtureIndexJSON(t, tooManyEntries),
		}
		badHeading := make([]string, 17)
		for i := range badHeading {
			badHeading[i] = "h"
		}
		cases["too many headings"] = makeFixtureIndexJSON(t, []fixtureEntry{{
			Category: "xss", Title: "t", Path: "payloads/x.md", SHA256: fixtureSHA(1), Headings: badHeading,
		}})
		cases["heading too long"] = makeFixtureIndexJSON(t, []fixtureEntry{{
			Category: "xss", Title: "t", Path: "payloads/x.md", SHA256: fixtureSHA(1), Headings: []string{strings.Repeat("h", 257)},
		}})
		badSnippets := make([]string, 17)
		for i := range badSnippets {
			badSnippets[i] = "s"
		}
		cases["too many snippets"] = makeFixtureIndexJSON(t, []fixtureEntry{{
			Category: "xss", Title: "t", Path: "payloads/x.md", SHA256: fixtureSHA(1), Snippets: badSnippets,
		}})
		cases["snippet too long"] = makeFixtureIndexJSON(t, []fixtureEntry{{
			Category: "xss", Title: "t", Path: "payloads/x.md", SHA256: fixtureSHA(1), Snippets: []string{strings.Repeat("s", 2049)},
		}})
		for name, data := range cases {
			svc := NewService(&fixtureFileReader{data: map[string][]byte{PayloadIndexDatasetID: data}})
			_, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
			require.Error(t, err, name)
		}
	})

	t.Run("max bounds accepted and output bounded", func(t *testing.T) {
		entries := make([]fixtureEntry, 512)
		for i := range entries {
			entries[i] = makeFixtureEntry(i, "xss", fmt.Sprintf("Boundary %d", i),
				fmt.Sprintf("payloads/xss/boundary-%d.md", i), []string{"boundary"}, []string{"boundary snippet"})
		}
		svc, _ := newFixtureService(t, entries)
		resp, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: strings.Repeat("a", 256)})
		require.NoError(t, err)
		require.Empty(t, resp.Results)
		resp, err = svc.Lookup(context.Background(), PayloadLookupArgs{Query: "boundary", Limit: 10})
		require.NoError(t, err)
		require.Len(t, resp.Results, 10)
		require.Equal(t, 512, resp.Total)
		require.True(t, resp.Truncated)
		raw, err := svc.LookupJSON(context.Background(), PayloadLookupArgs{Query: "boundary", Limit: 10})
		require.NoError(t, err)
		require.LessOrEqual(t, len(raw), maxOutputBytes)
	})

	t.Run("canceled context does not read", func(t *testing.T) {
		svc, reader := newFixtureService(t, defaultFixtureEntries())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := svc.Lookup(ctx, PayloadLookupArgs{Query: "xss"})
		require.Error(t, err)
		require.Empty(t, reader.callSnapshot())
	})

	t.Run("concurrent lookups load once", func(t *testing.T) {
		svc, reader := newFixtureService(t, defaultFixtureEntries())
		var wg sync.WaitGroup
		errCh := make(chan error, 16)
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"}); err != nil {
					errCh <- err
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			require.NoError(t, err)
		}
		require.Equal(t, []string{PayloadIndexDatasetID}, reader.callSnapshot())
	})
}

func TestPayloadLookupWaitersCanCancelAndRetryAfterLeaderCancellation(t *testing.T) {
	t.Run("waiter honors own context cancellation during in-flight load", func(t *testing.T) {
		valid := makeFixtureIndexJSON(t, defaultFixtureEntries())
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		reader := &fixtureFileReader{data: map[string][]byte{PayloadIndexDatasetID: valid}}
		reader.callFn = func(id string) ([]byte, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return append([]byte(nil), valid...), nil
		}
		svc := NewService(reader)

		firstErr := make(chan error, 1)
		go func() {
			_, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
			firstErr <- err
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("reader was not invoked")
		}

		waitCtx, cancelWait := context.WithCancel(context.Background())
		waitErr := make(chan error, 1)
		go func() {
			_, err := svc.Lookup(waitCtx, PayloadLookupArgs{Query: "xss"})
			waitErr <- err
		}()
		time.Sleep(20 * time.Millisecond)
		cancelWait()
		select {
		case err := <-waitErr:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent lookup blocked awaiting in-flight load despite context cancellation")
		}
		close(release)
		select {
		case err := <-firstErr:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("first lookup did not complete")
		}
		require.Equal(t, []string{PayloadIndexDatasetID}, reader.callSnapshot())

		_, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
		require.NoError(t, err)
		require.Len(t, reader.callSnapshot(), 1)
	})

	t.Run("live waiter retries when leader context expires", func(t *testing.T) {
		valid := makeFixtureIndexJSON(t, defaultFixtureEntries())
		reader := &fixtureFileReader{data: map[string][]byte{PayloadIndexDatasetID: valid}}
		entered := make(chan struct{}, 1)
		var mu sync.Mutex
		calls := 0
		reader.context = func(ctx context.Context, id string) error {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			if n == 1 {
				entered <- struct{}{}
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}
		svc := NewService(reader)

		leaderCtx, cancelLeader := context.WithCancel(context.Background())
		leaderErr := make(chan error, 1)
		go func() {
			_, err := svc.Lookup(leaderCtx, PayloadLookupArgs{Query: "xss"})
			leaderErr <- err
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("leader did not reach reader")
		}

		waiterErr := make(chan error, 1)
		go func() {
			_, err := svc.Lookup(context.Background(), PayloadLookupArgs{Query: "xss"})
			waiterErr <- err
		}()
		time.Sleep(20 * time.Millisecond)
		cancelLeader()
		select {
		case err := <-leaderErr:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("leader lookup did not return after cancellation")
		}
		select {
		case err := <-waiterErr:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("waiter lookup did not retry after leader cancellation")
		}
		mu.Lock()
		gotCalls := calls
		mu.Unlock()
		require.Equal(t, 2, gotCalls)
	})
}
