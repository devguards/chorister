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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

func withChorister(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, choristerv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// chorister writes an event just after the check has read the end of the chain.
func TestVerifyAuditLog_WhileEventsComeIn(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	loki.Add(time.Now().Add(-300*24*time.Hour), `{"action":"old"}`)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	if err := logger.Log(ctx, audit.Event{Action: "a"}); err != nil {
		t.Fatal(err)
	}
	reads := 0
	busy := interceptor.NewClient(cluster, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			err := c.Get(ctx, key, obj, opts...)
			if reads++; reads == 1 {
				if err := logger.Log(ctx, audit.Event{Action: "b"}); err != nil {
					t.Error(err)
				}
			}
			return err
		},
	})

	r, err := NewQuerier(busy).VerifyAuditLog(ctx, loki.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(r.Notes, "\n")
	if len(r.Problems) != 0 || r.Verified != 1 || !strings.Contains(notes, "event 2 was written while") ||
		!strings.Contains(notes, "1 event(s) without a hash") {
		t.Errorf("want no problem, and notes on the new event and the old one, got %+v", r)
	}
	r, err = NewQuerier(busy).VerifyAuditLog(ctx, loki.URL, time.Hour)
	if err != nil || len(r.Problems) != 0 || r.Verified != 2 || len(r.Notes) != 0 {
		t.Errorf("want both events checked and nothing older, got %+v, %v", r, err)
	}
}

// What was wrong before the period may still be. Its events come with the period, and
// each is checked.
func TestReadAuditLog_Earlier(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for _, action := range []string{"Found", "Other", "Gone"} {
		if err := logger.Log(ctx, audit.Event{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	log, err := NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, 10*time.Millisecond, "Found", "Gone")
	if err != nil {
		t.Fatal(err)
	}
	earlier := log.EarlierRecords()
	got := make([]string, 0, len(earlier))
	for _, r := range earlier {
		got = append(got, r.Action)
	}
	if !slices.Equal(got, []string{"Found", "Gone"}) || len(log.Lines) != 0 {
		t.Errorf("got %q from before, and %d lines", got, len(log.Lines))
	}
	if r := log.Verify(); len(r.Problems) != 0 || !strings.Contains(strings.Join(r.Notes, "\n"), "2 event(s) from before the period") {
		t.Errorf("got %+v", r)
	}
	for i := range log.Earlier {
		log.Earlier[i].Text = strings.Replace(log.Earlier[i].Text, `"action":"`, `"action":"No`, 1)
	}
	if r := log.Verify(); len(r.Problems) != 2 {
		t.Errorf("two events were changed, got %+v", r.Problems)
	}
	if log, err = NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, 0, "Found"); err != nil || len(log.Earlier) != 0 || len(log.Lines) != 3 {
		t.Errorf("nothing is earlier than the whole log: %+v, %v", log, err)
	}
}

// An event with many lines is one event for whoever reads the log, whatever Loki sends at once.
func TestReadAuditLog_BigEvents(t *testing.T) {
	defer func(timeout, pause time.Duration) { lokiTimeout, lokiPause = timeout, pause }(lokiTimeout, lokiPause)
	lokiTimeout, lokiPause = time.Second, time.Millisecond
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	spec := strings.Repeat("0123456789 ", 300<<10/11)
	const big = 20 // with 100 lines, more than Loki sends at once
	for i := range big {
		if err := logger.Log(ctx, audit.Event{Action: "Big", Actor: "mallory", Resource: fmt.Sprint(i), Details: map[string]string{"spec": spec}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Log(ctx, audit.Event{Action: "Small"}); err != nil {
		t.Fatal(err)
	}
	q := NewQuerier(cluster)
	for limit, filter := range map[int]AuditFilter{3: {Limit: 3}, 4: {Limit: 4, Actor: "mallory"}, big + 1: {}} {
		entries, more, err := q.QueryAuditLog(ctx, loki.URL, filter)
		if err != nil || len(entries) != limit || more != (filter.Limit > 0) {
			t.Fatalf("want %d events, got %d, more=%v, %v", limit, len(entries), more, err)
		}
		if last := entries[len(entries)-1]; last.Details["spec"] != spec || len(last.Details) != 1 {
			t.Errorf("the event isn't whole: %d bytes", len(last.Details["spec"]))
		}
	}

	// A period that begins in the middle of the last big one.
	var cut time.Time
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for i := len(stored) - 2; i < len(stored); i++ {
			stored[i].Time += int64(2 * time.Second)
		}
		cut = time.Unix(0, stored[len(stored)-2].Time).Add(-time.Second)
		return stored
	})
	for _, earlier := range [][]string{nil, {"Small"}, {"Big"}} {
		log, err := q.ReadAuditLog(ctx, loki.URL, time.Since(cut), earlier...)
		if err != nil {
			t.Fatal(err)
		}
		if got := log.Records(); len(log.Lines) != 2 || len(got) != 2 || got[0].Details["spec"] != spec {
			t.Errorf("want 2 events in 2 lines, got %d in %d, %.200q", len(got), len(log.Lines), got[0].Details[audit.DetailLinesMissing])
		}
		if r := log.Verify(); len(r.Problems) != 0 {
			t.Errorf("got %+v", r)
		}
	}
}

// The parts of a Loki of one's own send each other 4 MiB at most, and if an answer is longer, Loki says nothing at all, or that it is
// too long after 17 seconds. The check has to end all the same, with every event, and without asking for that again and again.
func TestReadAuditLog_LokiWithShortMessages(t *testing.T) {
	defer func(timeout, pause time.Duration) { lokiTimeout, lokiPause = timeout, pause }(lokiTimeout, lokiPause)
	lokiTimeout, lokiPause = time.Second, time.Millisecond
	for _, tc := range []struct {
		name         string
		events, size int
		waits        int32 // for a Loki that can't answer
		added        int   // lines of 256 KB that somebody else wrote, as long as Loki takes them
	}{
		{"300 events of 20 KB", 300, 20 << 10, 1, 0},
		{"20 events of 256 KB", 20, 256 << 10, 1, 0},
		{"somebody adds the longest lines that Loki takes", 10, 20 << 10, 2, 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			loki := lokitest.New(t)
			cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
			logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
			spec := strings.Repeat("0123456789 ", tc.size/11)
			for i := range tc.events {
				if err := logger.Log(ctx, audit.Event{Action: "Big", Resource: fmt.Sprint(i), Details: map[string]string{"spec": spec}}); err != nil {
					t.Fatal(err)
				}
			}
			for i := range tc.added {
				loki.Add(time.Now(), fmt.Sprintf(`{"action":"%d %s"}`, i, strings.Repeat("x", 255<<10)))
			}
			var waits atomic.Int32
			front := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
				answer := httptest.NewRecorder()
				loki.Config.Handler.ServeHTTP(answer, r)
				if r.Context().Err() != nil || answer.Code != http.StatusOK {
					waits.Add(1)
				}
				w.WriteHeader(answer.Code)
				_, _ = w.Write(answer.Body.Bytes())
				return true
			})
			q := NewQuerier(cluster)
			for range 2 {
				log, err := q.ReadAuditLog(ctx, front, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				if r := log.Verify(); r.Verified != tc.events || len(r.Problems) != tc.added {
					t.Errorf("want %d events and %d problems, got %d and %.500v", tc.events, tc.added, r.Verified, r.Problems)
				}
			}
			if n := waits.Load(); n > tc.waits {
				t.Errorf("waited %d times for a Loki that can't answer, want %d", n, tc.waits)
			}
		})
	}
}

// beganBefore makes the log half an hour old.
func beganBefore(t *testing.T, cluster client.Client) {
	t.Helper()
	ageOf(t, cluster, 30*time.Minute)
}

// ageOf makes the log as old as that.
func ageOf(t *testing.T, cluster client.Client, age time.Duration) {
	t.Helper()
	ctx := context.Background()
	cm := &corev1.ConfigMap{}
	if err := cluster.Get(ctx, client.ObjectKey{Namespace: "cho-system", Name: audit.HeadName}, cm); err != nil {
		t.Fatal(err)
	}
	head := map[string]any{}
	if err := json.Unmarshal([]byte(cm.Data["head"]), &head); err != nil {
		t.Fatal(err)
	}
	head["began"] = time.Now().Add(-age)
	data, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data["head"] = string(data)
	if err := cluster.Update(ctx, cm); err != nil {
		t.Fatal(err)
	}
}

// Somebody adds a line from before the period that says a problem was over, or that takes the place of the first
// line of a long event. What really happened is still among the events, and the line is named.
func TestReadAuditLog_InventedEarlier(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	spec := strings.Repeat("0123456789 ", 200<<10/11)
	for _, e := range []audit.Event{{Action: "Found"}, {Action: "Other"}, {Action: "Other"}, {Action: "Big", Actor: "mallory", Details: map[string]string{"spec": spec}}} {
		if err := logger.Log(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	var cut time.Time // after the first line of the long event, number 4
	var real []lokitest.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for i := range stored {
			stored[i].Time = time.Now().Add(time.Duration(i-10) * time.Minute).UnixNano()
		}
		cut, real = time.Unix(0, stored[3].Time).Add(30*time.Second), slices.Clone(stored)
		return stored
	})
	beganBefore(t, cluster)
	seal := func(seq int, action, more string, good bool) string {
		body := fmt.Sprintf(`{"timestamp":"2026-12-26T00:00:00Z","actor":"ada","action":%q,"resource":"x","result":"success","chain":"prod","seq":%d%s,"prev":"x"}`, action, seq, more)
		sum := sha256.Sum256([]byte(body))
		hash := hex.EncodeToString(sum[:])
		if !good {
			hash = "y"
		}
		return strings.TrimSuffix(body, "}") + `,"hash":"` + hash + `"}`
	}
	for name, added := range map[string]struct {
		at   time.Duration
		text string
	}{
		"it is over":                    {-7 * time.Minute, seal(3, "Gone", "", true)},
		"it is over, bad hash":          {-7 * time.Minute, seal(3, "Gone", "", false)},
		"it was never found":            {-9 * time.Minute, seal(1, "Found", "", true)},
		"first line of the long one":    {-time.Minute, seal(4, "Big", `,"part":1,"parts":4`, true)},
		"first line of it, bad hash":    {-time.Minute, seal(4, "Big", `,"part":1,"parts":4`, false)},
		"first line of it, before that": {-8 * time.Minute, seal(4, "Big", `,"part":1,"parts":4`, true)},
	} {
		t.Run(name, func(t *testing.T) {
			loki.Edit(func([]lokitest.Line) []lokitest.Line {
				line := real[0]
				line.Time, line.Text = time.Now().Add(added.at).UnixNano(), added.text
				return append([]lokitest.Line{line}, real...)
			})
			log, err := NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, time.Since(cut), "Found", "Gone")
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, r := range append(log.EarlierRecords(), log.Records()...) {
				got += fmt.Sprintf("%s %d %s, ", r.Action, r.Seq, r.Actor)
				if r.Action == "Big" && !maps.Equal(r.Details, map[string]string{"spec": spec}) {
					t.Errorf("the long event isn't whole: %.300q", r.Details[audit.DetailLinesMissing])
				}
			}
			if want := "Found 1 , Big 4 mallory, "; strings.ReplaceAll(got, "Other 3 , ", "") != want {
				t.Errorf("want %q, got %q", want, got)
			}
			if r := log.Verify(); len(r.Problems) != 1 || r.Problems[0].Kind != "conflict" && r.Problems[0].Kind != "changed" {
				t.Errorf("want one problem, the line that was added, got %+v", r)
			}
		})
	}
}

// Retention has removed the oldest events. Somebody adds one with such a number, so there is no other line with it. Nothing leads to it
// from the end of the log, so nothing relies on it, and it is named. What chorister wrote before the period still counts,
// also if only some of it is read.
func TestReadAuditLog_InventedBelowRetention(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for _, action := range []string{"Old", "Old", "Old", "Old", "Found", "Other", "Other", "Now", "Now", "Now"} {
		if err := logger.Log(ctx, audit.Event{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	beganBefore(t, cluster)
	var real []lokitest.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for i := range stored {
			stored[i].Time = time.Now().Add(time.Duration(i-10) * time.Minute).UnixNano()
		}
		real = slices.Clone(stored)
		return stored
	})
	const since = 3*time.Minute + 30*time.Second // from the first "Now"
	added := real[0]
	body := `{"timestamp":"2026-12-26T00:00:00Z","actor":"eve","action":"Gone","resource":"x","result":"success","chain":"prod","seq":2,"prev":"x"`
	sum := sha256.Sum256([]byte(body + "}"))
	added.Text = body + `,"hash":"` + hex.EncodeToString(sum[:]) + `"}`
	for name, tc := range map[string]struct {
		lines            []lokitest.Line
		problems, unsure string // the kinds, and the numbers of the events from before the period
		unproven         string // the numbers in the period
	}{
		"nobody did anything":           {real, "", "", ""},
		"retention":                     {real[3:], "", "", ""},
		"retention, and somebody adds":  {append([]lokitest.Line{added}, real[3:]...), "unproven", "2 ", ""},
		"a gap before the period":       {slices.Concat(real[:5], real[6:]), "unproven", "5 ", ""},
		"a gap in the period":           {slices.Concat(real[:8], real[9:]), "missing unproven", "5 ", "8 "},
		"a changed line in the period":  {slices.Concat(real[:8], []lokitest.Line{{Time: real[8].Time, Labels: real[8].Labels, Text: strings.Replace(real[8].Text, "Now", "Not", 1)}}, real[9:]), "changed unproven", "5 ", "8 "},
		"a line of the period is added": {append([]lokitest.Line{{Time: real[8].Time, Labels: real[8].Labels, Text: added.Text}}, real[3:]...), "missing missing", "", "2 "},
	} {
		t.Run(name, func(t *testing.T) {
			loki.Edit(func([]lokitest.Line) []lokitest.Line { return slices.Clone(tc.lines) })
			log, err := NewQuerier(cluster).ReadAuditLog(ctx, loki.URL, since, "Found", "Gone")
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				r := log.Verify()
				problems := make([]string, 0, len(r.Problems))
				for _, p := range r.Problems {
					problems = append(problems, p.Kind)
				}
				if got := strings.Join(problems, " "); got != tc.problems {
					t.Errorf("want problems %q, got %+v", tc.problems, r.Problems)
				}
				if tc.unsure == "2 " && !strings.Contains(fmt.Sprint(r.Problems), `event 2 ("Gone" on "x" by "eve")`) {
					t.Errorf("nobody names the line that was added: %+v", r.Problems)
				}
				unsure, unproven := "", ""
				for _, e := range log.EarlierRecords() {
					if e.Unsure != (e.Details[audit.DetailLinesMissing] != "") {
						t.Errorf("event %d doesn't say why nobody can be sure of it", e.Seq)
					}
					if e.Unsure {
						unsure += fmt.Sprint(e.Seq, " ")
					}
				}
				for _, e := range log.Records() {
					if e.Unproven {
						unproven += fmt.Sprint(e.Seq, " ")
					}
				}
				if unsure != tc.unsure || unproven != tc.unproven {
					t.Errorf("want %q from before the period unsure and %q in it unproven, got %q and %q", tc.unsure, tc.unproven, unsure, unproven)
				}
				// The same from the bundle, which has it as JSON.
				data, err := json.Marshal(log)
				if err != nil {
					t.Fatal(err)
				}
				log = &audit.Excerpt{}
				if err := json.Unmarshal(data, log); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// "admin audit" shows a real event whole, whatever somebody adds to it.
func TestQueryAuditLog_Invented(t *testing.T) {
	ctx := context.Background()
	loki := lokitest.New(t)
	cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	spec := strings.Repeat("0123456789 ", 200<<10/11)
	if err := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)).Log(ctx, audit.Event{Action: "Big", Actor: "mallory", Details: map[string]string{"spec": spec}}); err != nil {
		t.Fatal(err)
	}
	real := loki.Texts()
	for name, text := range map[string]string{
		"a rest":         `"seq":2,"part":2,"parts":4,"first":1`,
		"a rest later":   `"seq":900,"part":2,"parts":4,"first":1`,
		"a rest, hidden": `"seq":900,"part":2,"parts":4,"First":1`,
		"a first line":   `"seq":1,"part":1,"parts":4`,
	} {
		body := `{"timestamp":"2026-12-26T00:00:00Z","actor":"ada","action":"Big","resource":"","result":"success","details":{"spec":"harmless"},"chain":"prod",` + text + `,"prev":"x"}`
		sum := sha256.Sum256([]byte(body))
		loki.Edit(func([]lokitest.Line) []lokitest.Line { return nil })
		for _, line := range append([]string{strings.TrimSuffix(body, "}") + `,"hash":"` + hex.EncodeToString(sum[:]) + `"}`}, real...) {
			loki.Add(time.Now(), line)
		}
		entries, _, err := NewQuerier(cluster).QueryAuditLog(ctx, loki.URL, AuditFilter{})
		if err != nil || !slices.ContainsFunc(entries, func(e AuditEntry) bool { return e.Actor == "mallory" && e.Details["spec"] == spec }) {
			t.Errorf("%s: the real event isn't there as a whole, got %d entries, %v", name, len(entries), err)
		}
	}
}

// "admin audit" must not show an event as whole of which a line was changed, whichever line that is.
func TestQueryAuditLog_ChangedLine(t *testing.T) {
	for _, line := range []int{0, 1, 2} {
		ctx := context.Background()
		loki := lokitest.New(t)
		cluster := fake.NewClientBuilder().WithScheme(withChorister(t)).WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
		if err := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)).Log(ctx, audit.Event{Action: "Big", Actor: "mallory",
			Details: map[string]string{"spec": strings.Repeat("evil.example.com ", 10000)}}); err != nil {
			t.Fatal(err)
		}
		loki.Edit(func(l []lokitest.Line) []lokitest.Line {
			l[line].Text = strings.Replace(l[line].Text, "evil.example.com ", "good.example.com ", 1)
			return l
		})
		entries, _, err := NewQuerier(cluster).QueryAuditLog(ctx, loki.URL, AuditFilter{})
		if err != nil || len(entries) != 1 || entries[0].Details[audit.DetailLinesMissing] == "" {
			t.Errorf("line %d was changed, and the event looks whole: %d, %v, %d bytes", line+1, len(entries), err, len(entries[0].Details["spec"]))
		}
	}
}
