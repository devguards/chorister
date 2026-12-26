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
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// aLog is a log of n events, filed as at says for each of them.
func aLog(t *testing.T, n int, at func(i int) time.Time) (*lokitest.Server, client.Client) {
	t.Helper()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for range n {
		if err := logger.Log(context.Background(), audit.Event{Action: "Small"}); err != nil {
			t.Fatal(err)
		}
	}
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for i := range stored {
			stored[i].Time = at(i).UnixNano()
		}
		return stored
	})
	return loki, cluster
}

// A Loki that was slow for a moment isn't one that can't send many lines. If the check goes on with 2 lines at a time, or with
// 15, a log of a year takes hours, and it is the questions that keep such a Loki busy.
func TestReadAuditLog_SlowLoki(t *testing.T) {
	defer func(timeout, pause time.Duration) { lokiTimeout, lokiPause = timeout, pause }(lokiTimeout, lokiPause)
	lokiTimeout, lokiPause = time.Second, time.Millisecond
	const total = 1500
	now := time.Now()
	loki, cluster := aLog(t, total, func(i int) time.Time { return now.Add(-time.Duration(total-i) * 50 * time.Second) })
	for _, tc := range []struct {
		name string
		slow func(asked int32, limit int) bool
		most [2]int32 // questions for all of it, and for all of it once more
	}{
		{"never", func(int32, int) bool { return false }, [2]int32{45, 45}},
		{"once", func(asked int32, _ int) bool { return asked == 1 }, [2]int32{60, 45}},
		{"four times in a row", func(asked int32, _ int) bool { return asked <= 4 }, [2]int32{120, 45}},
		{"now and then", func(asked int32, _ int) bool { return asked%30 == 1 }, [2]int32{250, 250}},
		{"always for many lines", func(_ int32, limit int) bool { return limit > 50 }, [2]int32{160, 160}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked, waited atomic.Int32
			fewest := lokiPages[0]
			front := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
				limit, err := strconv.Atoi(r.FormValue("limit"))
				if err != nil {
					return false // a question to the index
				}
				fewest = min(fewest, limit)
				if tc.slow(asked.Add(1), limit) {
					waited.Add(1)
					<-r.Context().Done()
					return true
				}
				return false
			})
			q, before := NewQuerier(cluster), int32(0)
			for round := range 2 {
				log, err := q.ReadAuditLog(context.Background(), front, 0)
				if err != nil {
					t.Fatal(err)
				}
				if r := log.Verify(); r.Verified != total || len(r.Problems) != 0 {
					t.Errorf("want %d events, got %d, %v", total, r.Verified, r.Problems)
				}
				n := asked.Load() - before
				before += n
				t.Logf("round %d: %d questions, waited %d times so far", round+1, n, waited.Load())
				if n > tc.most[round] {
					t.Errorf("round %d: asked %d times, want %d at most", round+1, n, tc.most[round])
				}
			}
			// An answer of 50 lines is never too long for Loki to say so, and 2 lines at a time take forever.
			if fewest < 15 {
				t.Errorf("asked for %d lines at a time, although Loki was only slow", fewest)
			}
			// Each try with many lines that this Loki can't do costs a minute.
			if n := waited.Load(); tc.name == "always for many lines" && n > 6 {
				t.Errorf("waited %d times for an answer with many lines, want 6 at most", n)
			}
		})
	}
}

// The line before the period is nearly always on the day before it. If it isn't in the log at all, only the way back to the
// beginning shows that, and for a log of years that must not take a question for each of its days.
func TestReadAuditLog_BeforeInALogOfYears(t *testing.T) {
	const days = 5 * 365
	now := time.Now()
	loki, cluster := aLog(t, days, func(i int) time.Time { return now.Add(-time.Duration(days-i)*24*time.Hour + time.Hour) })
	ageOf(t, cluster, (days+1)*24*time.Hour)
	var whole []lokitest.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line { whole = slices.Clone(stored); return stored })
	const since = 9*24*time.Hour + 12*time.Hour
	first := days - 9 // where the period begins in whole
	for _, tc := range []struct {
		name     string
		lines    []lokitest.Line
		most     int32
		problems string
	}{
		{"it is there", whole, 15, ""},
		{"it is gone", slices.Delete(slices.Clone(whole), first-1, first), 150, "unproven"},
		{"only the oldest are left", slices.Concat(whole[:10], whole[first:]), 150, "unproven"},
		{"another cluster writes there too", others(whole[:first], whole[first:]), 280, "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loki.Edit(func([]lokitest.Line) []lokitest.Line { return slices.Clone(tc.lines) })
			var asked atomic.Int32
			front := lokitest.Behind(t, loki, func(http.ResponseWriter, *http.Request) bool { asked.Add(1); return false })
			log, err := NewQuerier(cluster).ReadAuditLog(context.Background(), front, since)
			if err != nil {
				t.Fatal(err)
			}
			problems := log.Verify().Problems
			kinds := make([]string, 0, len(problems))
			for _, p := range problems {
				kinds = append(kinds, p.Kind)
			}
			if got := fmt.Sprint(strings.Join(kinds, " ")); got != tc.problems {
				t.Errorf("want problems %q, got %q", tc.problems, got)
			}
			t.Logf("%d questions", asked.Load())
			if n := asked.Load(); n > tc.most {
				t.Errorf("asked %d times, want %d at most", n, tc.most)
			}
		})
	}
}

// Longer periods are for questions that find little. If there is much, a longer one only takes Loki longer, and is asked again in halves.
func TestReadAuditLog_ManyEarlier(t *testing.T) {
	const total = 40 * 100
	now := time.Now()
	loki, cluster := aLog(t, 2, func(i int) time.Time { return now.Add(time.Duration(i-2) * time.Minute) })
	ageOf(t, cluster, 50*24*time.Hour)
	for i := range total {
		loki.Add(now.Add(-time.Duration(i)*24*time.Hour/100-25*time.Hour), fmt.Sprintf(`{"action":"Found","resource":"r%d"}`, i))
	}
	var longest time.Duration
	front := lokitest.Behind(t, loki, func(_ http.ResponseWriter, r *http.Request) bool {
		start, _ := strconv.ParseInt(r.FormValue("start"), 10, 64)
		end, _ := strconv.ParseInt(r.FormValue("end"), 10, 64)
		// Before the first of them it finds nothing, and may take longer periods.
		if strings.Contains(r.FormValue("query"), "Found") && start > now.Add(-40*24*time.Hour).UnixNano() {
			longest = max(longest, time.Duration(end-start))
		}
		return false
	})
	log, err := NewQuerier(cluster).ReadAuditLog(context.Background(), front, 24*time.Hour, "Found")
	if err != nil || len(log.Earlier) != total {
		t.Fatalf("want %d lines from before the period, got %v", total, err)
	}
	if longest > 2*24*time.Hour {
		t.Errorf("asked for %s at once, although each day has 100", longest)
	}
}

// others returns the lines as if another cluster had written the first ones.
func others(theirs, ours []lokitest.Line) []lokitest.Line {
	theirs = slices.Clone(theirs)
	for i := range theirs {
		theirs[i].Text = strings.Replace(theirs[i].Text, `"chain":"prod"`, `"chain":"test"`, 1)
	}
	return slices.Concat(theirs, ours)
}

// How many lines this asks for goes by what Loki could answer so far.
func TestPageSize(t *testing.T) {
	page := func(n, long int) []auditLine {
		return slices.Repeat([]auditLine{{text: strings.Repeat("x", long)}}, n)
	}
	// up says how many full pages it takes until p asks for more, or 0 if a thousand aren't enough.
	up := func(p *pageSize, long int) int {
		size := p.size()
		for i := range 1000 {
			p.answered(page(size, long), size)
			if p.size() > size {
				return i + 1
			}
		}
		return 0
	}
	p := &pageSize{}
	p.answered(page(1000, 1000), 1000)
	if p.size() != 1000 {
		t.Fatalf("starts with %d lines", p.size())
	}
	for _, step := range []struct {
		silent bool
		want   int
	}{{true, 50}, {true, 15}, {true, 15}, {false, 2}, {false, 2}, {true, 2}} {
		if p.failed(step.silent); p.size() != step.want {
			t.Errorf("silent=%v: asks for %d lines, want %d", step.silent, p.size(), step.want)
		}
	}
	for range 100 {
		p.answered(page(1, 1000), 2)  // Nothing was cut, so more lines wouldn't help.
		p.answered(page(1, 1000), 1)  // One instant, see fetch.
		p.answered(nil, lokiPages[3]) // A quiet day.
	}
	if p.size() != 2 {
		t.Errorf("nothing says that Loki could send more, and this asks for %d", p.size())
	}

	// 15 lines of 256 KB fit into an answer, 50 don't. 50 of 64 KB do.
	if n := up(p, 256<<10); n != 2 || p.size() != 15 {
		t.Errorf("after %d pages %d lines", n, p.size())
	}
	if n := up(p, 256<<10); n != 0 {
		t.Errorf("asks for 50 lines of 256 KB after %d pages, and Loki can't send those", n)
	}
	p = &pageSize{}
	p.failed(true)
	p.failed(true)
	if n := up(p, 64<<10); n != 2 || p.size() != 50 {
		t.Errorf("after %d pages %d lines", n, p.size())
	}

	// Each try that fails makes the next one come later, but never only after thousands of questions.
	p = &pageSize{}
	took := make([]int, 0, 8)
	for range cap(took) {
		p.failed(true)
		took = append(took, up(p, 1000))
	}
	if want := []int{2, 4, 8, 16, 32, 64, 64, 64}; !slices.Equal(took, want) {
		t.Errorf("asks for more after %v full pages, want %v", took, want)
	}
}
