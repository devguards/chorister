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

package audit_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// mallory is somebody who changed something.
const mallory = "mallory"

// recordsOf returns the events in Loki, put together.
func recordsOf(t *testing.T, c client.Client, loki *lokitest.Server) []audit.Record {
	t.Helper()
	head, err := audit.ReadHead(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	log := &audit.Excerpt{Head: head}
	for _, text := range loki.Texts() {
		log.Lines = append(log.Lines, audit.Line{Time: time.Now(), Text: text})
	}
	return log.Records()
}

// padded is an event about a change that somebody made big, about size bytes of it.
func padded(size int) audit.Event {
	return audit.Event{ID: "padded", Action: "ApplicationChanged", Actor: mallory, Resource: "ChoApplication/bank", Details: map[string]string{
		"spec":    `{"padding":"` + strings.Repeat("ä\x01\"", size/4) + `","egress":"evil.example.com"}`,
		"changed": "policy",
	}}
}

// Nobody can hide a change by making it big: everything in an event is in Loki.
func TestBigEventIsWhole(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	long := strings.Repeat("\x01", 100<<10)
	events := []audit.Event{
		{ID: "a", Action: "before"},
		padded(1 << 20),
		{ID: "b", Action: "long names", Actor: "ä" + long, Resource: long + "ö", Details: map[string]string{"x": "y"}},
		// The details have the names of what is in a list, such as a variable, and those can be long.
		{ID: "d", Action: "long names of details", Details: map[string]string{"spec.env[" + long + "]": "y", "spec.env[" + long + "2]": long, "x": "y"}},
		{ID: "c", Action: "after"},
	}
	mustLog(t, logger, events...)
	mustLog(t, logger, events[1]) // a retry of what is there
	records := recordsOf(t, cluster, loki)
	if len(records) != len(events) {
		t.Fatalf("want %d events, got %d", len(events), len(records))
	}
	for i, e := range events {
		got := records[i]
		if got.Action != e.Action || got.Actor != e.Actor || got.Resource != e.Resource || !maps.Equal(got.Details, e.Details) {
			t.Errorf("event %q isn't what was written: %.300v", e.Action, got)
		}
	}
	for _, text := range loki.Texts() {
		if len(text) > 80<<10 {
			t.Errorf("a line has %d bytes", len(text))
		}
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != len(events) {
		t.Errorf("got %+v", r)
	}
	if !strings.Contains(loki.Texts()[1], `"changed":"policy"`) {
		t.Errorf("what is short has to be in the first line")
	}
}

// One line of an event that is missing, changed or there twice is noticed, and the event says so.
func TestBigEventWithoutALine(t *testing.T) {
	for name, edit := range map[string]func([]lokitest.Line) []lokitest.Line{
		"the first":  func(l []lokitest.Line) []lokitest.Line { return append(l[:1:1], l[2:]...) },
		"one":        func(l []lokitest.Line) []lokitest.Line { return append(l[:3:3], l[4:]...) },
		"one before": func(l []lokitest.Line) []lokitest.Line { return append(l[:len(l)-2:len(l)-2], l[len(l)-1]) },
		"changed": func(l []lokitest.Line) []lokitest.Line {
			l[3].Text = strings.Replace(l[3].Text, "ä", "FORGED", 1)
			return l
		},
		"the first, changed": func(l []lokitest.Line) []lokitest.Line {
			l[1].Text = strings.Replace(l[1].Text, `"policy"`, `"nothing"`, 1)
			return l
		},
	} {
		t.Run(name, func(t *testing.T) {
			loki, cluster := lokitest.New(t), newCluster("prod")
			mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), audit.Event{Action: "before"}, padded(300<<10), audit.Event{Action: "after"})
			loki.Edit(edit)
			r := verify(t, cluster, loki)
			if got := kinds(r); !strings.Contains(got, "missing") && !strings.Contains(got, "changed") || !strings.Contains(got, "incomplete") {
				t.Errorf("got the problems %q", got)
			}
			if r.Verified != 2 {
				t.Errorf("two events are whole, and %d count as checked", r.Verified)
			}
			records := recordsOf(t, cluster, loki)
			var has, of int
			_, _ = fmt.Sscanf(records[1].Details[audit.DetailLinesMissing], "the log has %d of its %d lines", &has, &of)
			if len(records) != 3 || of < 2 || has != of-1 || records[1].Actor != mallory {
				t.Errorf("the event has to say that a line is missing, got %d events, %q", len(records), records[1].Details[audit.DetailLinesMissing])
			}
			if strings.Contains(fmt.Sprint(records[1].Details), "FORGED") {
				t.Error("the event shows what somebody wrote into one of its lines")
			}
		})
	}
}

// Loki stops in the middle of an event. The next try goes on there, so that a Loki that takes
// only some lines at a time gets the whole event in the end.
func TestBigEventGoesOnWhereItStopped(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	pushes := 0
	proxy := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/push") {
			if pushes++; pushes%3 == 0 {
				http.Error(w, "too many lines", http.StatusTooManyRequests)
				return true
			}
		}
		return false
	})
	// Each try is that of a chorister that has just started, and knows only what the cluster has.
	logger := func() audit.Logger { return audit.NewChainLogger(cluster, audit.NewLokiLogger(proxy)) }
	event := padded(600 << 10)
	began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	event.Timestamp = began
	tries := 1
	for ; logger().Log(context.Background(), event) != nil; tries++ {
		event.Timestamp = event.Timestamp.Add(time.Minute) // Whoever tries again makes the event anew.
		if tries == 3 {                                    // Something else gets in between.
			_ = logger().Log(context.Background(), audit.Event{ID: "other", Action: "other"})
		}
		if tries > 50 {
			t.Fatal("it never ends")
		}
	}
	records := recordsOf(t, cluster, loki)
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || tries < 3 {
		t.Errorf("after %d tries: %+v", tries, r)
	}
	if len(records) != 2 || !maps.Equal(records[0].Details, event.Details) {
		t.Errorf("got %d events", len(records))
	}
	// Somebody who looks for a time in the log finds all of the event or nothing of it.
	for _, text := range loki.Texts() {
		var line audit.Event
		if err := json.Unmarshal([]byte(text), &line); err != nil || line.Actor == mallory && !line.Timestamp.Equal(began) {
			t.Errorf("a line has the time %s and not that of the first one, %v", line.Timestamp, err)
		}
	}
}

// Two lines that both say they are the last one of an event, each with a good hash, and nothing shows which is right.
func TestTwoLinesWithOnePart(t *testing.T) {
	line := func(seq, part int, prev, says string) (string, string) {
		first := ""
		if part > 1 {
			first = `"first":1,`
		}
		return sealed(fmt.Sprintf(`{"timestamp":"2026-12-26T00:00:00Z","actor":"mallory","action":"ApplicationChanged","resource":"ChoApplication/bank","result":"","details":{%s},"chain":"prod","seq":%d,"part":%d,"parts":2,%s"prev":%q}`,
			says, seq, part, first, prev))
	}
	one, hash := line(1, 1, "", `"spec":"open"`)
	two, hash := line(2, 2, hash, `"spec":" to nobody"`)
	three, hash := line(3, 2, hash, `"spec":" to all"`)
	head := &audit.Head{Chain: "prod", Seq: 3, Hash: hash, Began: time.Now().Add(-time.Hour)}
	for name, head := range map[string]*audit.Head{"the cluster knows the last line": head, "without a cluster": nil} {
		t.Run(name, func(t *testing.T) {
			log := &audit.Excerpt{Head: head, After: head, Whole: true, From: time.Now().Add(-time.Hour), Read: time.Now()}
			for _, text := range []string{one, two, three} {
				log.Lines = append(log.Lines, audit.Line{Time: time.Now(), Text: text})
			}
			for _, r := range log.Records() {
				if r.Details[audit.DetailLinesMissing] == "" {
					t.Errorf("it passes for a whole event that says %q", r.Details["spec"])
				}
			}
			if r := log.Verify(); r.Verified != 0 || !strings.Contains(notes(r), "event 1 (") {
				t.Errorf("want no event that counts as checked, and a word about this one, got %+v", r)
			}
		})
	}
}

// chorister dies in the middle, and nobody tries the same again, or somebody does with another text.
func TestBigEventThatNobodyFinished(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	pushes := 0
	proxy := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/push") {
			if pushes++; pushes == 2 {
				http.Error(w, "no", http.StatusInternalServerError)
				return true
			}
		}
		return false
	})
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(proxy))
	event := padded(300 << 10)
	if logger.Log(context.Background(), event) == nil {
		t.Fatal("want an error")
	}
	mustLog(t, logger, audit.Event{Action: "after"})
	r := verify(t, cluster, loki)
	if len(r.Problems) != 0 || !strings.Contains(notes(r), "is not written to its end yet: ") {
		t.Errorf("nothing was removed, but the event isn't whole: %+v", r)
	}
	if got := recordsOf(t, cluster, loki); len(got) != 2 || got[0].Details[audit.DetailLinesMissing] == "" {
		t.Errorf("got %v", got)
	}

	event.Details = maps.Clone(event.Details)
	event.Details["note"] = "another try"
	mustLog(t, logger, event)
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || !strings.Contains(notes(r), "it is in the log once more, as event") {
		t.Errorf("got %+v", r)
	}
	if got := recordsOf(t, cluster, loki); len(got) != 2 || got[1].Details["note"] != "another try" || got[1].Details[audit.DetailLinesMissing] != "" {
		t.Errorf("want the whole one only, got %d", len(got))
	}
}

// A period can begin in the middle of an event.
func TestBigEventAtTheStartOfAPeriod(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	event := padded(300 << 10)
	mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), event, audit.Event{Action: "after"})
	head, _ := audit.ReadHead(context.Background(), cluster)
	from := time.Now().Add(-time.Minute)
	log := &audit.Excerpt{From: from, Read: time.Now(), Head: head, After: head}
	for i, text := range loki.Texts() {
		if line := (audit.Line{Time: from.Add(time.Duration(i-2) * time.Second), Text: text}); i < 2 {
			log.Earlier = append(log.Earlier, line)
		} else {
			log.Lines = append(log.Lines, line)
		}
	}
	if got := log.Records(); len(got) != 2 || !maps.Equal(got[0].Details, event.Details) {
		t.Errorf("want the whole event in the period where it ends, got %d", len(got))
	}
	if got := log.EarlierRecords(); len(got) != 0 {
		t.Errorf("it must not be there twice")
	}
	without := *log
	without.Earlier = nil
	if all, some := log.Begun(), without.Begun(); len(all) != 0 || len(some) != 1 || some[0] != 1 {
		t.Errorf("want the number of the event whose first lines are elsewhere, got %v and %v", all, some)
	}
	if r := audit.VerifyChain(log.Lines, head, head, from, time.Now(), false); strings.Contains(kinds(r), "incomplete") {
		t.Errorf("got %+v", r)
	}
}

// The events about the ChoCluster say who allowed it to go on without a log, also when they are long.
func TestBigEventWithoutALog(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "before"})
	choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) { c.Spec.WithoutAuditLog = true })
	event := padded(120 << 10)
	event.Resource = "ChoCluster/default"
	short := audit.Event{ID: "short", Action: "ClusterChanged", Resource: "ChoCluster/default"}
	mustLog(t, started(t, "none", cluster, loki), short, short, event, event) // A retry comes after each start, for instance.
	mustLog(t, started(t, "loki", cluster, loki), audit.Event{Action: "after"})
	if got := recordsOf(t, cluster, loki); len(got) != 5 || got[1].Action != short.Action || !maps.Equal(got[2].Details, event.Details) {
		t.Errorf("want each event once, and the big one whole, got %d", len(got))
	}
	if n := strings.Count(strings.Join(loki.Texts(), "\n"), `"id":"short"`); n != 1 {
		t.Errorf("a retry makes the event no second time, got %d lines", n)
	}
}

// Events that wait in a status take little room, and nothing of them is lost.
func TestPack(t *testing.T) {
	for _, event := range []audit.Event{{Action: "small", Details: map[string]string{"token": "a"}}, padded(1 << 20)} {
		packed := audit.Pack(event)
		got, err := audit.Unpack(packed)
		if err != nil || got.Action != event.Action || !maps.Equal(got.Details, event.Details) {
			t.Errorf("%s: got another event, %v", event.Action, err)
		}
		if len(packed) > 20<<10 {
			t.Errorf("%s: it takes %d bytes", event.Action, len(packed))
		}
	}
	// A status is there for everybody who may read the object, and longer than the log needs it.
	const secret = "hunter2-and-more"
	for _, size := range []int{10, 1 << 20} {
		event := padded(size)
		event.Details["spec"] = `{"env":[{"name":"DB","value":"postgres://app:` + secret + `@db/app"}]}` + event.Details["spec"]
		if got, err := audit.Unpack(audit.Pack(event)); err != nil || strings.Contains(got.Details["spec"], secret) || !strings.Contains(got.Details["spec"], "@db/app") {
			t.Errorf("%d bytes: the password is in the status: %.120q, %v", size, got.Details["spec"], err)
		}
	}
	if _, err := audit.Unpack("gzip:%%"); err == nil {
		t.Error("want an error")
	}
}

// While there is no Loki, the controller's output has all lines, and Loki gets the newest later.
func TestBigEventBeforeThereIsALoki(t *testing.T) {
	cluster := newCluster("prod")
	var stdout strings.Builder
	event := padded(600 << 10)
	mustLog(t, audit.NewAutoLogger(cluster, "http://127.0.0.1:1", &stdout), event)
	log := &audit.Excerpt{}
	for line := range strings.Lines(stdout.String()) {
		log.Lines = append(log.Lines, audit.Line{Text: strings.TrimSpace(line)})
	}
	if got := log.Records(); len(got) != 1 || !maps.Equal(got[0].Details, event.Details) {
		t.Errorf("the output hasn't got the whole event: %d", len(got))
	}
	loki := lokitest.New(t)
	mustLog(t, audit.NewAutoLogger(cluster, loki.URL, &stdout), audit.Event{Action: "after"})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || !strings.Contains(notes(r), "only to the controller's output") {
		t.Errorf("got %+v", r)
	}
	if got := recordsOf(t, cluster, loki); len(got) != 2 || got[0].Details[audit.DetailLinesMissing] == "" {
		t.Errorf("the event looks whole, and isn't")
	}
}

// A version before this one wrote these lines. Then an event above 64 KB lost its details. They still
// pass the check, and the log goes on after them.
func TestLogFromBeforeBigEvents(t *testing.T) {
	old := []string{
		`{"timestamp":"2026-12-26T17:15:15.2016652Z","action":"ApplicationCreated","resource":"ChoApplication/shop","result":"","details":{"spec":"{}"},"chain":"prod","seq":1,"prev":"","hash":"52a1404b04767165266f811b741feeeb245a5076c612d1f73bc3be8a868f7417"}`,
		`{"id":"3","timestamp":"2026-12-26T17:15:15.203843565Z","action":"ApplicationChanged","resource":"ChoApplication/shop","result":"","details":{"omitted":"the details were too long for the audit log (98603 bytes)"},"chain":"prod","seq":2,"prev":"52a1404b04767165266f811b741feeeb245a5076c612d1f73bc3be8a868f7417","hash":"b905c7aada5dca0a064140636f163c3a29ba5ecdced0bae4c781f59ae83e23b2"}`,
	}
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	mustLog(t, logger, audit.Event{Action: "makes the head"})
	loki.Edit(func([]lokitest.Line) []lokitest.Line {
		return []lokitest.Line{auditLine(time.Now(), old[0]), auditLine(time.Now(), old[1])}
	})
	editHead(t, cluster, func(h *audit.Head) {
		h.Seq, h.Hash = 2, "b905c7aada5dca0a064140636f163c3a29ba5ecdced0bae4c781f59ae83e23b2"
	})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 2 {
		t.Errorf("the old log doesn't pass: %+v", r)
	}
	logger = audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)) // the update
	mustLog(t, logger, padded(200<<10), audit.Event{Action: "after"})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 4 {
		t.Errorf("the log that goes on doesn't pass: %+v", r)
	}
	got := recordsOf(t, cluster, loki)
	if len(got) != 4 || got[1].Details[audit.DetailOmitted] == "" || !maps.Equal(got[2].Details, padded(200<<10).Details) {
		t.Errorf("got %d events", len(got))
	}
}
