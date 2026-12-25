/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
)

const (
	// lokiPageSize stays below Loki's default max_entries_limit_per_query (5000).
	lokiPageSize = 1000
	// lokiMaxRange stays below Loki's default max_query_length (30d1h).
	lokiMaxRange = 30 * 24 * time.Hour
	// lokiClockSkew is how far into the future Loki accepts entries by default
	// (creation_grace_period), so how far ahead the newest entry may be.
	lokiClockSkew  = 10 * time.Minute
	lokiQueryRange = "loki/api/v1/query_range"
	lokiSeries     = "loki/api/v1/series"
	// beforeChain is how long before its first hashed event the whole log is
	// checked for events without a hash.
	beforeChain = 365 * 24 * time.Hour
	// unreadable marks a log line that is not an audit event.
	unreadable = "unreadable"
)

// lokiTimeout limits one request, so that a Loki which hangs is noticed. It is
// long because Loki may take a minute (query_timeout) for a busy period. A
// variable for the tests.
var lokiTimeout = time.Minute

// AuditFilter defines filtering criteria for audit log queries.
type AuditFilter struct {
	Domain string
	Action string
	Actor  string
	Since  time.Duration
	// Limit is the most entries to return, newest first. 0 means all.
	Limit int
}

// AuditEntry is one audit event read back from Loki, in the form it was written.
type AuditEntry = audit.Event

// auditLine is one raw log line with the time Loki filed it under.
type auditLine struct {
	time int64
	text string
}

// lokiQueryResponse represents the Loki HTTP query_range response.
type lokiQueryResponse struct {
	Status string `json:"status"`
	Data   struct {
		Result []struct {
			Values [][]string `json:"values"` // [[timestamp_ns, log_line], ...]
		} `json:"result"`
	} `json:"data"`
}

// QueryAuditLog returns the newest audit events that match the filters, newest
// first, and whether the limit left older ones out.
func (q *Querier) QueryAuditLog(ctx context.Context, lokiURL string, filters AuditFilter) (entries []AuditEntry, more bool, err error) {
	since := filters.Since
	if since == 0 {
		since = 24 * time.Hour
	}

	// Filter on the event itself, not on stream labels: the writer sets only the
	// job label, and a selector on a label that doesn't exist matches nothing.
	var logql strings.Builder
	fmt.Fprintf(&logql, "{job=%q}", audit.LokiJob)
	if filters.Domain != "" || filters.Actor != "" || filters.Action != "" {
		logql.WriteString(" | json")
	}
	for _, f := range []struct{ field, value string }{
		{"domain", filters.Domain}, {"actor", filters.Actor}, {"action", filters.Action},
	} {
		if f.value != "" {
			fmt.Fprintf(&logql, " | %s=%q", f.field, f.value)
		}
	}

	now := time.Now()
	lines, more, err := fetchAuditLines(ctx, lokiURL, logql.String(), now.Add(-since), now.Add(lokiClockSkew), filters.Limit)
	if err != nil {
		return nil, false, err
	}
	for _, line := range lines {
		entries = append(entries, parseAuditLine(line))
	}
	return entries, more, nil
}

// VerifyAuditLog checks that no audit event since the given time was changed,
// removed or added in Loki. Zero means the whole log, from event 1.
func (q *Querier) VerifyAuditLog(ctx context.Context, lokiURL string, since time.Duration) (*audit.ChainReport, error) {
	excerpt, err := q.ReadAuditLog(ctx, lokiURL, since)
	if err != nil {
		return nil, err
	}
	return excerpt.Verify(), nil
}

// ReadAuditLog returns the lines of the audit log as they are, with what is needed
// to check them. Zero means the whole log, from event 1.
func (q *Querier) ReadAuditLog(ctx context.Context, lokiURL string, since time.Duration, earlier ...string) (*audit.Excerpt, error) {
	head, err := audit.ReadHead(ctx, q.client) // before and after the lines, see VerifyChain
	if err != nil {
		return nil, err
	}
	now := time.Now()
	from := now.Add(-since)
	if since == 0 {
		// Go back further than event 1, to count the events from before the chain.
		from = now.Add(-beforeChain)
		if head != nil {
			from = head.Began.Add(-beforeChain)
		}
	}
	found, _, err := fetchAuditLines(ctx, lokiURL, fmt.Sprintf("{job=%q}", audit.LokiJob), from, now.Add(lokiClockSkew), 0)
	if err != nil {
		return nil, err
	}
	after, err := audit.ReadHead(ctx, q.client)
	if err != nil {
		return nil, err
	}
	lines := make([]audit.Line, 0, len(found))
	for _, line := range found {
		lines = append(lines, audit.Line{Time: time.Unix(0, line.time).UTC(), Text: line.text})
	}
	log := &audit.Excerpt{From: from.UTC(), Whole: since == 0, Read: now.UTC(), Head: head, After: after, Lines: lines}
	if since == 0 || head == nil || len(earlier) == 0 {
		return log, nil
	}
	found, _, err = fetchAuditLines(ctx, lokiURL, fmt.Sprintf("{job=%q} |~ `\"action\":\"(%s)\"`", audit.LokiJob, strings.Join(earlier, "|")),
		head.Began.Add(-beforeChain), from, 0)
	if err != nil {
		return nil, err
	}
	for _, line := range found {
		log.Earlier = append(log.Earlier, audit.Line{Time: time.Unix(0, line.time).UTC(), Text: line.text})
	}
	return log, nil
}

// fetchAuditLines reads the lines filed in [start, end), newest first, up to
// limit (0 means all). It asks in pages and in periods Loki accepts by default.
// The same line filed twice is one event sent twice, and is returned once.
func fetchAuditLines(ctx context.Context, lokiURL, logql string, start, end time.Time, limit int) ([]auditLine, bool, error) {
	loki, err := newLokiClient(lokiURL)
	if err != nil {
		return nil, false, err
	}
	var lines []auditLine
	seen := map[string]bool{}
	for first := true; start.Before(end); first = false {
		from := end.Add(-lokiMaxRange)
		if from.Before(start) {
			from = start
		}
		// The newest period nearly always has events. For the others it is much
		// cheaper to ask the index first.
		if !first {
			empty, err := loki.isEmpty(ctx, from.UnixNano(), end.UnixNano())
			if err != nil {
				return nil, false, err
			}
			if empty {
				end = from
				continue
			}
		}
		for to := end.UnixNano(); ; {
			page, err := loki.fetchPage(ctx, logql, from.UnixNano(), to)
			if err != nil {
				return nil, false, err
			}
			for _, line := range page {
				if !seen[line.text] {
					seen[line.text] = true
					lines = append(lines, line)
				}
			}
			if limit > 0 && len(lines) > limit {
				return lines[:limit], true, nil
			}
			if len(page) < lokiPageSize {
				break
			}
			// The page may end between lines filed at the same nanosecond, so
			// ask for that nanosecond again (the end of a range is exclusive).
			next := page[len(page)-1].time + 1
			if next >= to {
				return nil, false, fmt.Errorf("more than %d audit lines at one instant (%s): can't read past them",
					lokiPageSize, time.Unix(0, next-1).UTC().Format(time.RFC3339Nano))
			}
			to = next
		}
		end = from
	}
	return lines, false, nil
}

// lokiClient asks one Loki. Its errors never contain the credentials that the
// URL may hold.
type lokiClient struct {
	base *url.URL
	http http.Client
}

func newLokiClient(lokiURL string) (*lokiClient, error) {
	if lokiURL == "" {
		return nil, fmt.Errorf("no Loki URL configured: give --loki-url")
	}
	base, err := url.Parse(lokiURL)
	// An @ after the host means that a password with a / in it was cut in two, and
	// what looks like the host is a part of it. The error of Parse quotes the URL.
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" ||
		strings.Contains(base.Path+base.RawQuery+base.Fragment, "@") {
		return nil, fmt.Errorf("the Loki URL is not valid: it must look like http://localhost:3100, " +
			"with special characters in a password percent-encoded")
	}
	return &lokiClient{base: base, http: http.Client{Timeout: lokiTimeout}}, nil
}

// lokiStatusError is an answer of Loki other than 200.
type lokiStatusError struct {
	code int
	body string
}

func (e *lokiStatusError) Error() string {
	return fmt.Sprintf("the Loki server returned HTTP %d: %s", e.code, e.body)
}

// get asks Loki and decodes the answer into result.
func (l *lokiClient) get(ctx context.Context, path string, params url.Values, result any) error {
	target := l.base.JoinPath(path)
	target.RawQuery = params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return fmt.Errorf("build the request to Loki at %s", l)
	}
	resp, err := l.http.Do(req)
	if err != nil {
		return l.connectionError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &lokiStatusError{resp.StatusCode, strings.TrimSpace(string(body))}
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return l.connectionError(err)
	}
	if err := json.Unmarshal(body, result); err != nil {
		return fmt.Errorf("decode Loki response: %w", err)
	}
	return nil
}

// String is the address without credentials.
func (l *lokiClient) String() string {
	return l.base.Scheme + "://" + l.base.Host
}

func (l *lokiClient) connectionError(err error) error {
	namespace := "cho-monitoring"
	if name, ok := strings.CutSuffix(l.base.Hostname(), ".svc"); ok {
		if _, name, ok = strings.Cut(name, "."); ok {
			namespace = name
		}
	}
	tip := fmt.Sprintf("Tip: kubectl port-forward -n %s svc/loki 3100:3100, then --loki-url http://localhost:3100", namespace)
	// The outer error quotes the URL.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("the Loki at %s did not answer within %s: is it overloaded? A shorter --since asks less of it\n%s",
			l, lokiTimeout, tip)
	}
	return fmt.Errorf("can't reach Loki at %s: %w\n%s", l, err, tip)
}

// isEmpty asks the index whether [from, to) has no audit line at all. If Loki
// can't say, the period counts as not empty and is read.
func (l *lokiClient) isEmpty(ctx context.Context, from, to int64) (bool, error) {
	var answer struct {
		Data []map[string]string `json:"data"`
	}
	err := l.get(ctx, lokiSeries, url.Values{
		"match[]": []string{fmt.Sprintf("{job=%q}", audit.LokiJob)},
		"start":   []string{strconv.FormatInt(from, 10)},
		"end":     []string{strconv.FormatInt(to, 10)},
	}, &answer)
	if refused := (*lokiStatusError)(nil); errors.As(err, &refused) {
		return false, nil
	}
	return answer.Data != nil && len(answer.Data) == 0, err
}

// fetchPage runs one query for [from, to) and returns its lines newest first.
func (l *lokiClient) fetchPage(ctx context.Context, logql string, from, to int64) ([]auditLine, error) {
	var lokiResp lokiQueryResponse
	if err := l.get(ctx, lokiQueryRange, url.Values{
		"query":     []string{logql},
		"start":     []string{strconv.FormatInt(from, 10)},
		"end":       []string{strconv.FormatInt(to, 10)},
		"limit":     []string{strconv.Itoa(lokiPageSize)},
		"direction": []string{"backward"},
	}, &lokiResp); err != nil {
		return nil, err
	}
	if lokiResp.Status != "success" {
		return nil, fmt.Errorf("decode Loki response: %s doesn't answer like Loki", l)
	}

	// Loki sorts within a stream, and `| json` makes a stream per set of values.
	var lines []auditLine
	for _, stream := range lokiResp.Data.Result {
		for _, val := range stream.Values {
			if len(val) < 2 {
				return nil, fmt.Errorf("decode Loki response: entry without a line")
			}
			ts, err := strconv.ParseInt(val[0], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("decode Loki timestamp: %w", err)
			}
			lines = append(lines, auditLine{time: ts, text: val[1]})
		}
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].time > lines[j].time })
	return lines, nil
}

// parseAuditLine decodes a log line. A line that isn't an audit event is kept,
// marked as unreadable, under the time Loki filed it.
func parseAuditLine(line auditLine) AuditEntry {
	var entry AuditEntry
	if err := json.Unmarshal([]byte(line.text), &entry); err != nil || entry.Action == "" {
		return AuditEntry{
			Timestamp: time.Unix(0, line.time).UTC(),
			Action:    unreadable,
			Result:    unreadable,
			Details:   map[string]string{"line": line.text},
		}
	}
	return entry
}
