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
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

func TestQueryAuditLog_ReadsWhatTheControllerWrote(t *testing.T) {
	loki := lokitest.New(t)
	logger := audit.NewLokiLogger(loki.URL)
	for _, e := range []audit.Event{
		{Action: "promote", Resource: "ledger", Domain: "payments", Actor: "alice@corp.com", Result: "success",
			Details: map[string]string{"image": "ledger:2"}},
		{Action: "promote", Resource: "login", Domain: "auth", Actor: "bob@corp.com", Result: "success"},
	} {
		e.Timestamp = time.Now()
		if err := logger.Log(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	loki.Add(time.Now().Add(-time.Hour), "not an event")

	entries, _, err := (&Querier{}).QueryAuditLog(context.Background(), loki.URL,
		AuditFilter{Domain: "payments", Action: "promote", Actor: "alice@corp.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Resource != "ledger" || entries[0].Details["image"] != "ledger:2" {
		t.Fatalf("want the one payments event with its details, got %+v", entries)
	}

	for _, one := range []AuditFilter{{Domain: "payments"}, {Actor: "alice@corp.com"}} {
		entries, _, err = (&Querier{}).QueryAuditLog(context.Background(), loki.URL, one)
		if err != nil || len(entries) != 1 || entries[0].Resource != "ledger" {
			t.Errorf("filter %+v: want the one payments event, got %+v, %v", one, entries, err)
		}
	}

	loki.Add(time.Now().Add(5*time.Minute), `{"action":"a","resource":"clock ahead"}`)
	entries, _, err = (&Querier{}).QueryAuditLog(context.Background(), loki.URL, AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 || entries[0].Resource != "clock ahead" {
		t.Fatalf("want 4 entries, the one of a server whose clock is ahead first, got %+v", entries)
	}
	bad := entries[3]
	if bad.Action != unreadable || bad.Details["line"] != "not an event" || time.Since(bad.Timestamp) < 59*time.Minute {
		t.Errorf("a line that isn't an event must show as such, at its own time, got %+v", bad)
	}
}

// Loki answers at most 5000 lines and 30 days per query, and where it cuts, a line
// in the middle can be missing. The reader has to get past all that and return the newest events, or say that it left some out.
func TestQueryAuditLog_LongLogs(t *testing.T) {
	loki := lokitest.New(t)
	now := time.Now().Add(-time.Minute)
	const total = 2500
	// Three events share each instant, so that a page of 1000 can end between them.
	// The first 2200 fill several pages, the others are two months older.
	for i := range total {
		at := now.Add(-time.Duration(i/3) * time.Minute)
		if i >= 2200 {
			at = at.Add(-60 * 24 * time.Hour)
		}
		loki.Add(at, fmt.Sprintf(`{"action":"a","resource":"r%d"}`, i))
	}
	loki.Add(now, `{"action":"a","resource":"r0"}`) // sent twice, one event

	for _, tc := range []struct {
		limit, want int
		more        bool
	}{{0, total, false}, {total, total, false}, {total - 1, total - 1, true}, {3, 3, true}} {
		entries, more, err := (&Querier{}).QueryAuditLog(context.Background(), loki.URL,
			AuditFilter{Since: 90 * 24 * time.Hour, Limit: tc.limit})
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != tc.want || more != tc.more {
			t.Errorf("limit %d: got %d entries, more=%v", tc.limit, len(entries), more)
		}
		seen := map[string]bool{}
		for _, e := range entries {
			if seen[e.Resource] {
				t.Fatalf("limit %d: %s returned twice", tc.limit, e.Resource)
			}
			seen[e.Resource] = true
		}
		if !slices.Contains([]string{"r0", "r1", "r2"}, entries[0].Resource) {
			t.Errorf("limit %d: starts with %s, want the newest", tc.limit, entries[0].Resource)
		}
	}
}

// Loki splits a period into hours, and each costs time even if it is empty. A
// year with two days of events must not cost a year of queries, only the days of
// their two months.
func TestQueryAuditLog_SkipsEmptyPeriods(t *testing.T) {
	loki := lokitest.New(t)
	now := time.Now()
	loki.Add(now.Add(-time.Minute), `{"action":"a","resource":"new"}`)
	loki.Add(now.Add(-200*24*time.Hour), `{"action":"a","resource":"old"}`)
	oldest := now.Add(-201 * 24 * time.Hour).UnixNano()

	for _, tc := range []struct {
		name    string
		series  func(w http.ResponseWriter, start, end int64)
		queries int32
	}{
		{"index says what is empty", func(w http.ResponseWriter, start, end int64) {
			data := "[]"
			if at := now.Add(-200 * 24 * time.Hour).UnixNano(); start <= at && at < end {
				data = `[{"job":"chorister-audit"}]`
			}
			_, _ = fmt.Fprintf(w, `{"status":"success","data":%s}`, data)
		}, 62},
		{"index doesn't answer", func(w http.ResponseWriter, _, _ int64) { http.Error(w, "no", http.StatusNotFound) }, 378},
		{"index answers something else", func(w http.ResponseWriter, _, _ int64) { _, _ = w.Write([]byte("{}")) }, 378},
	} {
		var queries atomic.Int32
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/loki/api/v1/series" {
				var start, end int64
				_, _ = fmt.Sscan(r.FormValue("start"), &start)
				_, _ = fmt.Sscan(r.FormValue("end"), &end)
				if r.FormValue("match[]") != `{job="chorister-audit"}` || end <= oldest-int64(366*24*time.Hour) {
					t.Errorf("unexpected question to the index: %v", r.Form)
				}
				tc.series(w, start, end)
				return
			}
			queries.Add(1)
			loki.Config.Handler.ServeHTTP(w, r)
		}))
		defer proxy.Close()
		entries, _, err := (&Querier{}).QueryAuditLog(context.Background(), proxy.URL, AuditFilter{Since: 365 * 24 * time.Hour})
		if err != nil || len(entries) != 2 {
			t.Errorf("%s: want both events, got %+v, %v", tc.name, entries, err)
		}
		// The period ends some minutes from now. Shortly before midnight that is a day more.
		if got := queries.Load(); got != tc.queries && got != tc.queries+1 {
			t.Errorf("%s: want %d queries, got %d", tc.name, tc.queries, got)
		}
	}
}

// A Loki that doesn't answer, or not in full, is an error that says so. It must
// not look like an empty log or keep the command waiting.
func TestQueryAuditLog_LokiFails(t *testing.T) {
	defer func(d time.Duration) { lokiTimeout = d }(lokiTimeout)
	lokiTimeout = 200 * time.Millisecond
	defer func(d time.Duration) { lokiPause = d }(lokiPause)
	lokiPause = time.Millisecond
	release := make(chan struct{})
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"hangs": {func(http.ResponseWriter, *http.Request) { <-release }, "did not answer within 200ms"},
		"hangs halfway": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"data":`))
			w.(http.Flusher).Flush()
			<-release
		}, "did not answer within 200ms"},
		"refuses": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"success"}`))
		}, "HTTP 503"},
		"some other server": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }, "doesn't answer like Loki"},
		"not Loki":          {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, "decode"},
	} {
		server := httptest.NewServer(tc.handler)
		defer server.Close()
		_, _, err := (&Querier{}).QueryAuditLog(context.Background(), server.URL, AuditFilter{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want an error with %q, got %v", name, tc.want, err)
		}
		if strings.HasPrefix(name, "hangs") && !strings.Contains(fmt.Sprint(err), "set grpc_server_max_recv_msg_size") {
			t.Errorf("%s: nobody says what to do if it is a Loki with short messages: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: the summary of the evidence shows a line break as \\n: %v", name, err)
		}
	}
	close(release)
}

// Loki breaks the connection when a period takes it longer than 30 seconds, and a
// busy one refuses for a moment. The log must come complete all the same.
func TestQueryAuditLog_BusyLoki(t *testing.T) {
	defer func(pause, every time.Duration) { lokiPause, progressEvery = pause, every }(lokiPause, progressEvery)
	lokiPause, progressEvery = time.Millisecond, 0
	loki := lokitest.New(t)
	now := time.Now()
	const total = 400
	for i := range total {
		loki.Add(now.Add(-time.Duration(i)*5*time.Hour-time.Minute), fmt.Sprintf(`{"action":"a","resource":"r%d"}`, i))
	}
	var asked atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loki/api/v1/query_range" {
			var start, end int64
			_, _ = fmt.Sscan(r.FormValue("start"), &start)
			_, _ = fmt.Sscan(r.FormValue("end"), &end)
			if first, last := time.Unix(0, start).UTC(), time.Unix(0, end-1).UTC(); first.YearDay() != last.YearDay() {
				t.Errorf("one question about more than a day: %s to %s", first, last)
			}
			if n := asked.Add(1); time.Duration(end-start) > 7*time.Hour {
				panic(http.ErrAbortHandler)
			} else if n%50 == 0 {
				http.Error(w, "too many outstanding requests", http.StatusTooManyRequests)
				return
			}
		}
		loki.Config.Handler.ServeHTTP(w, r)
	}))
	defer proxy.Close()

	var said []string
	q := &Querier{Progress: func(s string) { said = append(said, s) }}
	entries, _, err := q.QueryAuditLog(context.Background(), proxy.URL, AuditFilter{Since: 90 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != total {
		t.Fatalf("got %d events, want %d", len(entries), total)
	}
	for i, e := range entries {
		if e.Resource != fmt.Sprintf("r%d", i) {
			t.Fatalf("number %d is %s, want them newest first", i, e.Resource)
		}
	}
	for _, want := range []string{"Trying again in 1ms: ", fmt.Sprintf(" %d events so far, back to ", total)} {
		if !strings.Contains(strings.Join(said, "\n"), want) {
			t.Errorf("nobody was told %q", want)
		}
	}
}

func TestQueryAuditLog_NeverPrintsCredentials(t *testing.T) {
	refusing := httptest.NewServer(http.NotFoundHandler())
	refusing.Close()
	for _, lokiURL := range []string{
		"http://jane:hunter2@" + strings.TrimPrefix(refusing.URL, "http://"),
		"http://hunter2@" + strings.TrimPrefix(refusing.URL, "http://") + "/loki?token=hunter2",
		"http://jane:hunter2%zz@localhost:1",
		"http://jane:/hunter2@localhost:1",
		"http://jane:12/hunter2@localhost:1",
		"http://jane:12#hunter2@localhost:1",
		"jane:hunter2@localhost:3100",
	} {
		_, _, err := (&Querier{}).QueryAuditLog(context.Background(), lokiURL, AuditFilter{})
		if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "jane") {
			t.Errorf("want an error without the credentials, got %v", err)
		}
	}

	// They are still sent.
	loki := lokitest.New(t)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); user != "jane" || password != "hunter2" {
			t.Errorf("want the credentials of the URL, got %q %q", user, password)
		}
		loki.Config.Handler.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	if _, _, err := (&Querier{}).QueryAuditLog(context.Background(),
		strings.Replace(proxy.URL, "http://", "http://jane:hunter2@", 1)+"/", AuditFilter{}); err != nil {
		t.Error(err)
	}
}
