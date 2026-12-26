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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
)

const (
	// lokiSpan is the longest period of one query for lines.
	lokiSpan = 24 * time.Hour
	// lokiTries is how often in a row Loki may fail before that is an error. A day with many events
	// can be too long for it twice, until it is asked for six hours, and then it may still be busy for a moment.
	lokiTries = 5
	// lokiMaxRange stays below Loki's default max_query_length (30d1h).
	lokiMaxRange = 30 * 24 * time.Hour
	// lokiClockSkew is how far into the future Loki accepts entries by default
	// (creation_grace_period), so how far ahead the newest entry may be.
	lokiClockSkew = 10 * time.Minute
	// clockSetBack is how far before the period this looks for lines that belong into it by their numbers. Loki takes none that is more
	// than an hour older than the newest it has, unless it is set up otherwise. mostSetBack is how many lines it looks for: where more
	// are missing, it wasn't a clock.
	clockSetBack   = 24 * time.Hour
	mostSetBack    = 5000
	lokiQueryRange = "loki/api/v1/query_range"
	lokiSeries     = "loki/api/v1/series"
	// beforeChain is how long before its first hashed event the whole log is
	// checked for events without a hash.
	beforeChain = 365 * 24 * time.Hour
	// unreadable marks a log line that is not an audit event.
	unreadable = "unreadable"
)

// lokiPages is how many lines one question asks for. The first stays below Loki's default
// max_entries_limit_per_query (5000).
//
// The parts of Loki send each other 4 MiB at most by default (grpc_server_max_recv_msg_size). If an
// answer is longer, Loki 3.5.5 says nothing at all: the part that has the answer can't hand it over, and the
// one that was asked waits for it. Only if 128 lines of it are longer it says so, after 17 seconds. A shorter period alone helps only when it is down to a few seconds, and
// each try costs lokiTimeout. Fewer lines help at once: 50 of chorister's longest, about 64 KB each, or 15 of the longest
// that a Loki takes by default (256 KB). The last is for a Loki that takes longer ones: somebody else can add those.
// It isn't 1, because a full page counts as cut (see fetch).
var lokiPages = []int{1000, 50, 15, 2}

const (
	// lokiSilent is the last of lokiPages that silence alone leads to. An answer of so few lines goes out in one piece, so if
	// that is too long, Loki says so. One that says nothing is only slow.
	lokiSilent = 2
	// lokiMessage is how long an answer of a Loki with default settings can be, see lokiPages.
	lokiMessage = 4 << 20
	// lokiPatience is how many full pages have to come before this asks for more lines again. If Loki can't answer after that, it takes
	// twice as many, up to lokiMostPatience: a try that fails costs lokiTimeout, and one that doesn't is worth it in a long log.
	lokiPatience, lokiMostPatience = 2, 64
)

// pageSize is how many lines one question asks for. A Loki that can't answer is asked for fewer, and for more again once it answers:
// it may have been slow for a moment only, and a long log with few lines at a time is thousands of questions.
type pageSize struct {
	mu    sync.Mutex
	index int // in lokiPages
	// Since the last time that Loki couldn't answer: full pages, and how many lines and bytes those had.
	full, lines, bytes int
	needs              int  // how many full pages it takes to go up
	rose               bool // it went up since then
}

// size is how many lines to ask for.
func (p *pageSize) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return lokiPages[p.index]
}

// failed says that Loki couldn't answer: it was silent, or the answer was too long.
func (p *pageSize) failed(silent bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if last := len(lokiPages) - 1; p.index < last && (!silent || p.index < lokiSilent) {
		p.index++
	}
	p.needs = max(p.needs, lokiPatience)
	if p.rose {
		p.needs = min(2*p.needs, lokiMostPatience)
	}
	p.full, p.lines, p.bytes, p.rose = 0, 0, 0, false
}

// answered says that Loki sent these lines when it was asked for so many.
func (p *pageSize) answered(lines []auditLine, limit int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Only a full page says that more would be better, and how long those are.
	if p.index == 0 || len(lines) < limit || limit < lokiPages[p.index] {
		return
	}
	p.lines += len(lines)
	for _, line := range lines {
		p.bytes += len(line.text)
	}
	if p.full++; p.full >= p.needs && p.bytes/p.lines*lokiPages[p.index-1] < lokiMessage {
		p.index--
		p.full, p.rose = 0, true
	}
}

// Variables for the tests.
var (
	// lokiTimeout limits one request, so that a Loki which hangs is noticed. It is
	// long because Loki may take a minute (query_timeout) for a busy period.
	lokiTimeout = time.Minute
	// lokiPause is how long a Loki that failed is left alone, times the failures so far.
	lokiPause = 2 * time.Second
	// progressEvery is the time between two calls of Querier.Progress.
	progressEvery = 5 * time.Second
)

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
	//
	// The first line of an event counts. The others of a long one come after that, because
	// they would take the place of other events. No text in an event looks like this one: there
	// the quotation marks have a backslash.
	var logql strings.Builder
	fmt.Fprintf(&logql, "{job=%q} !~ `\"first\":[0-9]+,\"prev\"`", audit.LokiJob)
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
	lines, more, err := q.fetchAuditLines(ctx, lokiURL, logql.String(), now.Add(-since), now.Add(lokiClockSkew), filters.Limit)
	if err != nil {
		return nil, false, err
	}
	log := &audit.Excerpt{}
	for _, line := range lines {
		log.Lines = append(log.Lines, line.asLine())
	}
	if len(lines) > 0 {
		rest, err := q.fetchParts(ctx, lokiURL, log.Long(), time.Unix(0, lines[len(lines)-1].time), now.Add(lokiClockSkew))
		if err != nil {
			return nil, false, err
		}
		log.Lines = append(log.Lines, rest...)
		between, err := q.fetchParts(ctx, lokiURL, log.Between(), time.Unix(0, lines[len(lines)-1].time), now.Add(lokiClockSkew))
		if err != nil {
			return nil, false, err
		}
		log.Proof = between
	}
	begin := log.Beginnings()
	for _, line := range lines {
		entries = append(entries, entriesOf(line, begin[line.text])...)
	}
	return entries, more, nil
}

func (l auditLine) asLine() audit.Line {
	return audit.Line{Time: time.Unix(0, l.time).UTC(), Text: l.text}
}

// fetchParts reads the lines of the events with these numbers.
func (q *Querier) fetchParts(ctx context.Context, lokiURL string, numbers []uint64, start, end time.Time) (lines []audit.Line, err error) {
	const atOnce = 500 // They stand in the address of the question.
	for some := range slices.Chunk(numbers, atOnce) {
		all := make([]string, 0, len(some))
		for _, number := range some {
			all = append(all, strconv.FormatUint(number, 10))
		}
		found, _, err := q.fetchAuditLines(ctx, lokiURL, fmt.Sprintf("{job=%q} |~ `\"(seq|first)\":(%s),\"`", audit.LokiJob, strings.Join(all, "|")), start, end, 0)
		if err != nil {
			return nil, err
		}
		for _, line := range found {
			lines = append(lines, line.asLine())
		}
	}
	return lines, nil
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
	found, _, err := q.fetchAuditLines(ctx, lokiURL, fmt.Sprintf("{job=%q}", audit.LokiJob), from, now.Add(lokiClockSkew), 0)
	if err != nil {
		return nil, err
	}
	after, err := audit.ReadHead(ctx, q.client)
	if err != nil {
		return nil, err
	}
	lines := make([]audit.Line, 0, len(found))
	for _, line := range found {
		lines = append(lines, line.asLine())
	}
	log := &audit.Excerpt{From: from.UTC(), Whole: since == 0, Read: now.UTC(), Head: head, After: after, Lines: lines}
	if since == 0 || head == nil {
		return log, nil
	}
	// The clock was set back while the period began: then some of its lines are filed before that, and nobody took them out.
	if lacks := log.Lacks(mostSetBack); len(lacks) > 0 {
		filed, err := q.fetchParts(ctx, lokiURL, lacks, from.Add(-clockSetBack), from)
		if err != nil {
			return nil, err
		}
		log.Fill(filed)
	}
	if log.Before, err = q.readBefore(ctx, lokiURL, log); err != nil {
		return nil, err
	}
	if len(earlier) > 0 {
		found, _, err = q.fetchAuditLines(ctx, lokiURL, fmt.Sprintf("{job=%q} |~ `\"action\":\"(%s)\"`", audit.LokiJob, strings.Join(earlier, "|")),
			head.Began.Add(-beforeChain), from, 0)
		if err != nil {
			return nil, err
		}
		for _, line := range found {
			log.Earlier = append(log.Earlier, line.asLine())
		}
	}
	// The period can begin in the middle of an event. And somebody can have added what was picked out: then
	// there can be two lines with one number.
	begun := log.Begun()
	numbers := append(log.EarlierNumbers(), begun...)
	same, err := q.fetchParts(ctx, lokiURL, numbers, head.Began.Add(-time.Hour), from)
	if err != nil {
		return nil, err
	}
	log.AddEarlier(same, begun)
	oldest := log.EarlierSince()
	if oldest.IsZero() {
		return log, nil
	}
	// What says that these are real is every line between them and the period. That is much, so only their hashes stay.
	var steps audit.Steps
	err = q.eachAuditLine(ctx, lokiURL, fmt.Sprintf("{job=%q}", audit.LokiJob), oldest.Add(-lokiClockSkew), from, func(line auditLine) bool {
		steps.Add(line.text)
		return true
	})
	if err != nil {
		return nil, err
	}
	log.Connect(&steps)
	return log, nil
}

// readBefore looks for the line that the first one of the period follows. Without it nobody could tell whether that is really the
// first one: somebody can have taken out others.
func (q *Querier) readBefore(ctx context.Context, lokiURL string, log *audit.Excerpt) (*audit.Before, error) {
	follows := log.Follows()
	if follows == nil {
		return nil, nil
	}
	before, numbers := &audit.Before{}, make([]string, 0, 2)
	for _, number := range follows.Numbers() {
		numbers = append(numbers, strconv.FormatUint(number, 10))
	}
	// Nearly always it is on the last day that has events. Somebody can have added others with its number, or newer ones, so the
	// question is for that number first.
	for _, look := range []struct {
		logql string
		is    func(text string) bool
	}{
		{fmt.Sprintf("{job=%q} |~ `\"seq\":(%s),\"`", audit.LokiJob, strings.Join(numbers, "|")), follows.Is},
		// The newest one that is left. Other clusters can write into the same Loki.
		{fmt.Sprintf("{job=%q} |~ `\"chain\":%s,\"`", audit.LokiJob, regexp.QuoteMeta(strconv.Quote(log.Head.Chain))), follows.Older},
	} {
		err := q.eachAuditLine(ctx, lokiURL, look.logql, log.Head.Began.Add(-time.Hour), log.From, func(line auditLine) bool {
			if look.is(line.text) {
				found := line.asLine()
				before.Line = &found
			}
			return before.Line == nil
		})
		if err != nil || before.Line != nil {
			return before, err
		}
	}
	return before, nil
}

// fetchAuditLines reads the lines filed in [start, end), newest first, up to
// limit (0 means all). The same line filed twice is one event sent twice, and
// is returned once.
func (q *Querier) fetchAuditLines(ctx context.Context, lokiURL, logql string, start, end time.Time, limit int) (lines []auditLine, more bool, err error) {
	seen := map[string]bool{}
	err = q.eachAuditLine(ctx, lokiURL, logql, start, end, func(line auditLine) bool {
		if seen[line.text] {
			return true
		}
		if more = limit > 0 && len(lines) == limit; more {
			return false
		}
		seen[line.text] = true
		lines = append(lines, line)
		return true
	})
	if err != nil {
		return nil, false, err
	}
	return lines, more, nil
}

// eachAuditLine reads the lines filed in [start, end), newest first, until take returns false.
//
// It asks day by day. Loki takes time for every hour of a period, also for an
// empty one, so one question about a month can take longer than Loki may answer.
//
// A question that picks out lines goes on with two days, four and so on, as long as Loki is quick and finds few. The way back
// to the beginning of the log is a few dozen questions then, also for a log of years.
func (q *Querier) eachAuditLine(ctx context.Context, lokiURL, logql string, start, end time.Time, take func(auditLine) bool) error {
	loki, err := newLokiClient(lokiURL)
	if err != nil {
		return err
	}
	loki.tell, loki.told, loki.start, loki.pages = q.Progress, time.Now(), start, &q.pages
	if loki.tell == nil {
		loki.tell = func(string) {}
	}
	search, days := strings.Contains(logql, " |~ "), 1
	for start.Before(end) {
		window := later(start, end.Add(-lokiMaxRange))
		// The period up to now nearly always has events. For the others it is much
		// cheaper to ask the index first.
		if end.Before(time.Now()) && loki.isEmpty(ctx, window.UnixNano(), end.UnixNano()) {
			end = window
			continue
		}
		for window.Before(end) {
			// Days of UTC, because Loki files by those.
			from := later(window, end.Add(-1).UTC().Truncate(lokiSpan).Add(-time.Duration(days-1)*lokiSpan))
			asked := time.Now()
			found, err := loki.fetch(ctx, logql, from.UnixNano(), end.UnixNano())
			if err != nil {
				return err
			}
			switch {
			case !search:
			case time.Since(asked) > lokiTimeout/8 || len(found) > lokiPages[1]:
				days = 1
			case time.Duration(days)*lokiSpan < lokiMaxRange:
				days *= 2 // It takes about twice as long, so far less than Loki may take.
			}
			for _, line := range found {
				if !take(line) {
					return nil
				}
			}
			end = from
		}
	}
	return nil
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// lokiClient asks one Loki. Its errors never contain the credentials that the
// URL may hold.
type lokiClient struct {
	base *url.URL
	http http.Client

	tell  func(string) // see Querier.Progress
	told  time.Time    // when it last said how far it is
	start time.Time    // how far back it will go
	lines int          // how many it has read

	pages *pageSize // see Querier.pages
}

// progress says how far back the log is read, if that wasn't said just now.
func (l *lokiClient) progress(at int64) {
	if time.Since(l.told) < progressEvery {
		return
	}
	l.told = time.Now()
	const minute = "2006-01-02 15:04"
	l.tell(fmt.Sprintf("Reading the audit log: %d events so far, back to %s, going back to %s UTC",
		l.lines, time.Unix(0, at).UTC().Format(minute), l.start.UTC().Format(minute)))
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

// passing is a failure that may be over at the next try, or with a shorter period.
type passing struct{ error }

func (p *passing) Unwrap() error { return p.error }

// silence is no answer for as long as this waits.
type silence struct{ error }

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
		err := l.connectionError(err)
		if refused := (*net.OpError)(nil); errors.As(err, &refused) && refused.Op == "dial" {
			return err // Nobody is there. A second try would only delay the tip.
		}
		return &passing{err}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		err := &lokiStatusError{resp.StatusCode, strings.TrimSpace(string(body))}
		if err.code == http.StatusTooManyRequests || err.code >= http.StatusInternalServerError {
			return &passing{err}
		}
		return err
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return &passing{l.connectionError(err)}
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
		return &silence{fmt.Errorf("the Loki at %s did not answer within %s: is it overloaded? %s", l, lokiTimeout, tip)}
	}
	return fmt.Errorf("can't reach Loki at %s: %w. %s", l, err, tip)
}

// isEmpty asks the index whether [from, to) has no audit line at all. If Loki
// can't say, the period counts as not empty and is read.
func (l *lokiClient) isEmpty(ctx context.Context, from, to int64) bool {
	var answer struct {
		Data []map[string]string `json:"data"`
	}
	err := l.get(ctx, lokiSeries, url.Values{
		"match[]": []string{fmt.Sprintf("{job=%q}", audit.LokiJob)},
		"start":   []string{strconv.FormatInt(from, 10)},
		"end":     []string{strconv.FormatInt(to, 10)},
	}, &answer)
	l.progress(to)
	return err == nil && answer.Data != nil && len(answer.Data) == 0
}

// fetch returns all lines filed in [from, to), newest first. If Loki fails, or
// has more than a page, it asks for the two halves instead.
//
// A full page is not used: Loki cuts it per group of lines with the same labels,
// so a line in the middle may be missing (seen with 3.5.5, whose detected_level
// makes such groups). Reading on from its last line would lose that event.
func (l *lokiClient) fetch(ctx context.Context, logql string, from, to int64) (lines []auditLine, err error) {
	type period struct {
		from, to int64
		limit    int // how many lines to ask for, if not pages.size()
	}
	failed, silent := 0, false
	for left := []period{{from: from, to: to}}; len(left) > 0; {
		p := left[len(left)-1]
		limit := cmp.Or(p.limit, l.pages.size())
		page, err := l.fetchPage(ctx, logql, p.from, p.to, limit)
		if err == nil {
			l.pages.answered(page, limit)
		}
		if err == nil && len(page) < limit {
			failed = 0
			lines = append(lines, page...)
			left = left[:len(left)-1]
			l.lines += len(page)
			l.progress(p.from)
			continue
		}
		middle := p.from + (p.to-p.from)/2
		if tooMuch := (*lokiStatusError)(nil); errors.As(err, &tooMuch) && strings.Contains(tooMuch.body, "larger than max") {
			// See lokiPages. It has waited long enough before it said so.
			if middle > p.from {
				l.pages.failed(false)
				left = append(left[:len(left)-1], period{from: p.from, to: middle}, period{from: middle, to: p.to})
				continue
			}
		}
		if err != nil {
			failed++
			if again := (*passing)(nil); !errors.As(err, &again) || ctx.Err() != nil {
				return nil, err
			}
			fewer := ""
			if none := (*silence)(nil); errors.As(err, &none) {
				silent = true
				l.pages.failed(true)
				fewer = fmt.Sprintf(", for %d lines at a time", l.pages.size())
			}
			if failed == lokiTries {
				err = fmt.Errorf("asked %d times for the audit log around %s: %w", failed, stamp(p.from), err)
				if silent {
					err = fmt.Errorf("%w. A Loki that wasn't set up by chorister may also have an answer that is longer than its parts may send each other: "+
						"set grpc_server_max_recv_msg_size and grpc_server_max_send_msg_size to %d in its configuration (see docs/audit-log.md)", err, 100<<20)
				}
				return nil, err
			}
			pause := time.Duration(failed) * lokiPause
			l.tell(fmt.Sprintf("Trying again in %s%s: %v", pause, fewer, err))
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(pause):
			}
		}
		switch {
		case middle > p.from:
			left = append(left[:len(left)-1], period{from: p.from, to: middle}, period{from: middle, to: p.to})
		case err != nil:
			left[len(left)-1].limit = 0
		case limit >= lokiPages[0]:
			return nil, fmt.Errorf("%d audit lines or more at one instant (%s): can't read past them", limit, stamp(p.from))
		default:
			// This is as short as a period gets, so it takes more lines after all.
			left[len(left)-1].limit = min(2*limit, lokiPages[0])
		}
	}
	return lines, nil
}

func stamp(ns int64) string { return time.Unix(0, ns).UTC().Format(time.RFC3339Nano) }

// fetchPage runs one query for [from, to) and returns its lines newest first.
func (l *lokiClient) fetchPage(ctx context.Context, logql string, from, to int64, limit int) ([]auditLine, error) {
	var lokiResp lokiQueryResponse
	if err := l.get(ctx, lokiQueryRange, url.Values{
		"query":     []string{logql},
		"start":     []string{strconv.FormatInt(from, 10)},
		"end":       []string{strconv.FormatInt(to, 10)},
		"limit":     []string{strconv.Itoa(limit)},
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

// entriesOf returns the events that begin in a log line. A line that isn't an audit event is kept,
// marked as unreadable, under the time Loki filed it.
func entriesOf(line auditLine, events []audit.Event) []AuditEntry {
	if len(events) == 0 || events[0].Action == "" {
		return []AuditEntry{{
			Timestamp: time.Unix(0, line.time).UTC(),
			Action:    unreadable,
			Result:    unreadable,
			Details:   map[string]string{"line": line.text},
		}}
	}
	return events
}
