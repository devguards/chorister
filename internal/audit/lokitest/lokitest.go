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

// Package lokitest is a stand-in for Loki in tests. It keeps lines in memory
// and applies the limits a default Loki applies, as given in its docs.
package lokitest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	maxEntries  = 5000                        // max_entries_limit_per_query
	maxRange    = 30*24*time.Hour + time.Hour // max_query_length
	maxLineSize = 256 << 10                   // max_line_size
	maxAge      = 7 * 24 * time.Hour          // reject_old_samples_max_age
	maxMessage  = 4 << 20                     // grpc_server_max_recv_msg_size
)

// Line is one stored log line.
type Line struct {
	Time   int64
	Labels map[string]string
	Text   string
}

// Server is a fake Loki.
type Server struct {
	*httptest.Server
	mu     sync.Mutex
	lines  []Line
	status int
	lose   bool
	disk   disk
}

// disk is how a Loki 3.5.5 treats its own log on the disk, tried with the real one. While the disk
// is full, it takes lines and keeps them in memory only. Its log is torn then: also what it writes
// later is lost with a kill, even that of the next start, until a checkpoint has replaced it.
type disk struct {
	full, torn    bool
	kept          int // lines that a kill doesn't take away
	starts        int
	failures      int
	checkpoints   int // counts one when it begins
	checkpointing bool
	hidden        bool
}

// New starts a fake Loki that stops with the test.
func New(t testing.TB) *Server {
	s := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /loki/api/v1/push", s.push)
	mux.HandleFunc("GET /loki/api/v1/query_range", s.query)
	mux.HandleFunc("GET /loki/api/v1/series", s.series)
	mux.HandleFunc("GET /metrics", s.metrics)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "//") { // Loki redirects these, and the redirected push ends in 405
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

// Behind is a server in front of s. It passes on what answer returns false for.
func Behind(t testing.TB, s *Server, answer func(http.ResponseWriter, *http.Request) bool) (url string) {
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !answer(w, r) {
			s.Config.Handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(front.Close)
	return front.URL
}

// Add stores a line in the audit stream directly, without the push limits.
func (s *Server) Add(at time.Time, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, Line{Time: at.UnixNano(), Labels: map[string]string{"job": "chorister-audit"}, Text: text})
}

// Texts returns the lines of the audit stream in the order they came in.
func (s *Server) Texts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	texts := make([]string, 0, len(s.lines))
	for _, l := range s.lines {
		if l.Labels["job"] == "chorister-audit" {
			texts = append(texts, l.Text)
		}
	}
	return texts
}

// Edit replaces the stored lines with what edit returns.
func (s *Server) Edit(edit func([]Line) []Line) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = edit(s.lines)
}

// Refuse makes every push fail with the given status; 0 accepts them again.
func (s *Server) Refuse(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

// LoseAnswers makes every push store its lines and then break the connection.
func (s *Server) LoseAnswers(lose bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lose = lose
}

// Fill makes the disk full, or gives it room again.
func (s *Server) Fill(full bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.disk.full = full
}

// Checkpoint ends the checkpoint that is being written, if there is one, and begins the next.
func (s *Server) Checkpoint() {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := &s.disk
	if d.full {
		d.checkpointing = false
		return
	}
	if d.checkpointing {
		d.torn, d.kept = false, len(s.lines)
	}
	d.checkpointing = true
	d.checkpoints++
}

// Kill stops Loki without a warning and starts it again.
func (s *Server) Kill() {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := &s.disk
	if d.torn {
		s.lines = s.lines[:d.kept]
	}
	*d = disk{full: d.full, torn: d.torn, kept: d.kept, starts: d.starts + 1}
}

// HideMetrics makes this a Loki that doesn't say how it is.
func (s *Server) HideMetrics() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.disk.hidden = true
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disk.hidden {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	_, _ = fmt.Fprintf(w, `# HELP loki_ingester_wal_disk_full_failures_total Total number of wal write failures due to full disk.
# TYPE loki_ingester_wal_disk_full_failures_total counter
loki_ingester_wal_disk_full_failures_total %d
loki_ingester_checkpoint_creations_failed_total 0
loki_ingester_checkpoint_creations_total %d
process_start_time_seconds 1.798274%03d41e+09
`, s.disk.failures, s.disk.checkpoints, s.disk.starts)
}

func (s *Server) push(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != 0 {
		http.Error(w, "refused by the test", s.status)
		return
	}
	var body struct {
		Streams []struct {
			Stream map[string]string
			Values [][2]string
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for _, stream := range body.Streams {
		for _, v := range stream.Values {
			ts, err := strconv.ParseInt(v[0], 10, 64)
			switch {
			case err != nil:
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			case time.Since(time.Unix(0, ts)) > maxAge:
				http.Error(w, "timestamp too old", http.StatusBadRequest)
				return
			case len(v[1]) > maxLineSize:
				http.Error(w, "max entry size exceeded", http.StatusBadRequest)
				return
			}
			s.lines = append(s.lines, Line{Time: ts, Labels: stream.Stream, Text: v[1]})
		}
	}
	if s.disk.full {
		s.disk.torn = true
		s.disk.failures++
	}
	if !s.disk.torn {
		s.disk.kept = len(s.lines)
	}
	if s.lose {
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(http.StatusNoContent)
}

var (
	selector = regexp.MustCompile(`^\{([^}]*)\}`)
	matcher  = regexp.MustCompile(`(\w+)=("(?:[^"\\]|\\.)*")`)
	line     = regexp.MustCompile("[|!]~ `([^`]*)`")
)

func (s *Server) query(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	stored := slices.Clone(s.lines)
	s.mu.Unlock() // One question that gets no answer doesn't hold up the others.
	q := r.URL.Query()
	start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
	end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit > maxEntries || time.Duration(end-start) > maxRange {
		http.Error(w, "query exceeds a limit", http.StatusBadRequest)
		return
	}

	logql := q.Get("query")
	labels := matcher.FindAllStringSubmatch(selector.FindString(logql), -1)
	texts := line.FindAllStringSubmatch(logql, -1)
	fits := func(text string) bool {
		return !slices.ContainsFunc(texts, func(m []string) bool { return regexp.MustCompile(m[1]).MatchString(text) != (m[0][0] == '|') })
	}
	fields := matcher.FindAllStringSubmatch(line.ReplaceAllString(selector.ReplaceAllString(logql, ""), ""), -1)

	var hits []Line
	for _, l := range stored {
		if l.Time < start || l.Time >= end || !fits(l.Text) {
			continue
		}
		ok := true
		for _, m := range labels {
			ok = ok && strconv.Quote(l.Labels[m[1]]) == m[2]
		}
		var event map[string]any
		if len(fields) > 0 {
			_ = json.Unmarshal([]byte(l.Text), &event)
		}
		for _, m := range fields {
			value, _ := event[m[1]].(string)
			ok = ok && strconv.Quote(value) == m[2]
		}
		if ok {
			hits = append(hits, l)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Time > hits[j].Time })
	if len(hits) > limit {
		// Loki cuts per group of lines with the same labels, and gives each line a level that it
		// guesses from the text. So where it cuts, a newer line can be missing and an older one there.
		hits = append(hits[:limit-1:limit-1], hits[limit])
	}

	// Tried with a real one. The part that has the lines sends 128 at once. If those are too long, it says so, after 17
	// seconds. If only the answer is, the part that has it can't hand it over, and the one that was asked waits for it.
	size := 0
	for some := range slices.Chunk(hits, 128) {
		batch := 0
		for _, l := range some {
			batch += len(l.Text)
		}
		if batch > maxMessage {
			http.Error(w, fmt.Sprintf("rpc error: code = ResourceExhausted desc = trying to send message larger than max (%d vs. %d)", batch, maxMessage), http.StatusInternalServerError)
			return
		}
		size += batch
	}
	if size > maxMessage {
		<-r.Context().Done()
		return
	}

	// One stream per line, oldest first: nothing may rely on the stream order.
	result := []any{}
	for i := len(hits) - 1; i >= 0; i-- {
		result = append(result, map[string]any{
			"stream": hits[i].Labels,
			"values": [][2]string{{strconv.FormatInt(hits[i].Time, 10), hits[i].Text}},
		})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "success",
		"data":   map[string]any{"resultType": "streams", "result": result},
	})
}

// series returns the labels of the lines in a period, whatever job is asked for.
func (s *Server) series(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	start, _ := strconv.ParseInt(r.FormValue("start"), 10, 64)
	end, _ := strconv.ParseInt(r.FormValue("end"), 10, 64)
	series := []map[string]string{}
	for _, l := range s.lines {
		if l.Time >= start && l.Time < end {
			series = append(series, l.Labels)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": series})
}
