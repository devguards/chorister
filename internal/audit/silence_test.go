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
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/vouch"
)

func init() { vouch.Use([]byte("the key of the tests")) }

// started is a chorister that was just started with the given --audit-sink.
func started(t *testing.T, sink string, c client.Client, loki *lokitest.Server) audit.Logger {
	t.Helper()
	l, err := audit.NewLogger(sink, loki.URL, c, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// actions are those in the log, in order.
func actions(t *testing.T, loki *lokitest.Server) string {
	t.Helper()
	var lines []audit.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for _, l := range stored {
			if l.Labels["job"] == audit.LokiJob {
				lines = append(lines, audit.Line{Text: l.Text})
			}
		}
		return stored
	})
	records := (&audit.Excerpt{Lines: lines}).Records()
	list := make([]string, 0, len(records))
	for _, r := range records {
		list = append(list, r.Action)
	}
	return strings.Join(list, " ")
}

func choCluster(t *testing.T, c client.Client, change func(*choristerv1alpha1.ChoCluster)) {
	t.Helper()
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(cluster), cluster); err != nil {
		if err := c.Create(context.Background(), cluster); err != nil {
			t.Fatal(err)
		}
	}
	change(cluster)
	if err := c.Update(context.Background(), cluster); err != nil {
		t.Fatal(err)
	}
}

func dropHead(t *testing.T, c client.Client) {
	t.Helper()
	if err := c.Delete(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: audit.HeadName}}); err != nil {
		t.Fatal(err)
	}
}

func notes(r *audit.ChainReport) string { return strings.Join(r.Notes, "\n") }

// Somebody switches the log off for a moment, and on again.
func TestNone_WaitsWhereThereWasALog(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	choCluster(t, cluster, func(*choristerv1alpha1.ChoCluster) {})
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "before"})

	off := started(t, "none", cluster, loki)
	if state, err := audit.Check(t.Context(), off, 0); state != audit.StateUnavailable || err == nil || !strings.Contains(err.Error(), "withoutAuditLog") {
		t.Errorf("got %s, %v", state, err)
	}
	if err := off.Log(t.Context(), audit.Event{Action: "AdminAdded"}); err == nil {
		t.Error("an event was dropped in a cluster that has an audit log")
	}

	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "AdminAdded"})
	if got := actions(t, loki); got != "before AdminAdded" {
		t.Errorf("got %q", got)
	}
}

// The ConfigMap with the end of the log is not the only place that knows of it.
func TestNone_WaitsAlsoWithoutTheEndOfTheLog(t *testing.T) {
	since := metav1.NewTime(time.Now().Add(-time.Hour))
	record := func(c *choristerv1alpha1.ChoCluster) {
		c.Status.AuditLogSince = &since
		c.Status.Seal = vouch.Seal(audit.ClusterRecordParts(c))
	}
	for name, change := range map[string]func(*choristerv1alpha1.ChoCluster){
		"on record": record,
		"taken out of the record": func(c *choristerv1alpha1.ChoCluster) {
			record(c)
			c.Status.AuditLogSince = nil
		},
	} {
		loki, cluster := lokitest.New(t), newCluster("prod")
		choCluster(t, cluster, func(*choristerv1alpha1.ChoCluster) {})
		mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "before"})
		choCluster(t, cluster, change)
		dropHead(t, cluster)
		if err := started(t, "none", cluster, loki).Log(t.Context(), audit.Event{Action: "AdminAdded"}); err == nil {
			t.Errorf("%s: an event was dropped in a cluster that has an audit log", name)
		}
		// With another Loki behind it, nothing else would show that there were events before.
		empty := lokitest.New(t)
		mustLog(t, started(t, "auto", cluster, empty), audit.Event{Action: "after"})
		if got := actions(t, empty); got != "AuditLogBegunAgain after" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// The time is from a record that the key of now can't have sealed. The controller puts its seal on that record when it starts a new one.
func TestBegunAgainSaysThatAnotherKeyProvesNoTime(t *testing.T) {
	t.Cleanup(func() { vouch.Use([]byte("the key of the tests")) })
	began := time.Now().Add(-48 * time.Hour)
	for name, one := range map[string]struct {
		made     time.Time
		unproven bool
	}{"the same key": {began.Add(-time.Second), false}, "a new one": {began.Add(47 * time.Hour), true}} {
		key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: vouch.SecretName, CreationTimestamp: metav1.NewTime(one.made)},
			Data: map[string][]byte{"key": []byte("made up for this test, 32 bytes long")}, Immutable: ptr.To(true)}
		if err := vouch.Load(t.Context(), fake.NewClientBuilder().WithObjects(key).Build(), "home"); err != nil {
			t.Fatal(err)
		}
		loki, cluster := lokitest.New(t), newCluster("prod")
		choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) {
			c.Status.AuditLogSince = &metav1.Time{Time: began}
			c.Status.Seal = vouch.Seal(audit.ClusterRecordParts(c))
		})
		mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "a"})
		var first audit.Event
		loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
			if err := json.Unmarshal([]byte(stored[0].Text), &first); err != nil {
				t.Error(err)
			}
			return stored
		})
		if why := first.Details[audit.DetailUnproven]; first.Action != audit.ActionLogBegunAgain || strings.Contains(why, "another key for its seals since "+one.made.UTC().Format(time.RFC3339)) != one.unproven || (why != "") != one.unproven {
			t.Errorf("%s: got %s %v", name, first.Action, first.Details)
		}
	}
}

// Whoever may write the status of the ChoCluster can write any time there, for instance one after what they want to hide.
func TestBegunAgainSaysWhenNothingShowsTheTimeInTheRecord(t *testing.T) {
	began := metav1.NewTime(time.Now().Add(-time.Hour))
	sealed := func(c *choristerv1alpha1.ChoCluster) { c.Status.Seal = vouch.Seal(audit.ClusterRecordParts(c)) }
	for name, one := range map[string]struct {
		change func(*choristerv1alpha1.ChoCluster)
		want   string
	}{
		"a good seal": {sealed, ""},
		"no seal":     {func(*choristerv1alpha1.ChoCluster) {}, "its record had no good seal"},
		"chorister sealed it after somebody else wrote it": {func(c *choristerv1alpha1.ChoCluster) {
			c.Status.Audited = &choristerv1alpha1.AuditedState{Facts: []string{audit.SinceClaimed}}
			sealed(c)
		}, "its record had no good seal"},
		"chorister only noticed that it was gone": {func(c *choristerv1alpha1.ChoCluster) {
			c.Status.Audited = &choristerv1alpha1.AuditedState{Facts: []string{audit.SinceNoticed}}
			sealed(c)
		}, "The log can have begun long before"},
	} {
		loki, cluster := lokitest.New(t), newCluster("prod")
		choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) {
			c.Status.AuditLogSince = &began
			one.change(c)
		})
		mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "a"})
		var first audit.Event
		loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
			if err := json.Unmarshal([]byte(stored[0].Text), &first); err != nil {
				t.Error(err)
			}
			return stored
		})
		why := first.Details[audit.DetailUnproven]
		if first.Action != audit.ActionLogBegunAgain || first.Details["since"] != began.UTC().Format(time.RFC3339) || !strings.Contains(why, one.want) || (why == "") != (one.want == "") {
			t.Errorf("%s: got %s %v", name, first.Action, first.Details)
		}
	}
}

// Somebody tries chorister out without a log, and gets one later.
func TestNone_FirstLogSaysSinceWhenThereWasNone(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	choCluster(t, cluster, func(*choristerv1alpha1.ChoCluster) {})
	off := started(t, "none", cluster, loki)
	mustLog(t, off, audit.Event{Action: "a", Resource: "ChoCluster/default"}, audit.Event{Action: "b"})
	if state := stateOf(off, 0); state != audit.StateDisabled {
		t.Errorf("got %s", state)
	}
	if head, err := audit.ReadHead(t.Context(), cluster); head != nil || err != nil {
		t.Errorf("there is no log yet, got %+v, %v", head, err)
	}
	stateOf(started(t, "auto", cluster, loki), 0) // a check is enough
	if got := actions(t, loki); got != "AuditLogOff" {
		t.Errorf("got %q", got)
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || !strings.Contains(notes(r), "nobody recorded what happened from 20") {
		t.Errorf("got %+v", r)
	}
}

// An administrator lets chorister go on without the log.
func TestNone_AllowedByTheChoCluster(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "before"})
	choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) { c.Spec.WithoutAuditLog = true })

	off := started(t, "none", cluster, loki)
	mustLog(t, off, audit.Event{ID: "1", Action: "ClusterChanged", Resource: "ChoCluster/default"},
		audit.Event{ID: "1", Action: "ClusterChanged", Resource: "ChoCluster/default"}, audit.Event{Action: "AdminAdded"})
	if r := verify(t, cluster, loki); !strings.Contains(notes(r), "nobody records what happens since") {
		t.Errorf("got %+v", r)
	}
	// Taken back, it waits again, and the time without a log goes on until there is one.
	choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) { c.Spec.WithoutAuditLog = false })
	if err := off.Log(t.Context(), audit.Event{Action: "AdminAdded"}); err == nil {
		t.Error("an event was dropped, though the ChoCluster doesn't allow it any more")
	}

	mustLog(t, started(t, "loki", cluster, loki), audit.Event{Action: "after"})
	if got := actions(t, loki); got != "before ClusterChanged AuditLogOff after" {
		t.Errorf("got %q", got)
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || !strings.Contains(notes(r), "nobody recorded what happened from 20") || strings.Contains(notes(r), "nobody records") {
		t.Errorf("got %+v", r)
	}
}

// Whoever writes into the end of the log that Loki never took an event gets no silence by it.
func TestNone_EndOfTheLogChangedByHand(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "before"})
	editHead(t, cluster, func(h *audit.Head) { h.Delivered = false })
	if err := started(t, "none", cluster, loki).Log(t.Context(), audit.Event{Action: "AdminAdded"}); err == nil {
		t.Error("an event was dropped in a cluster that has an audit log")
	}
}

// Somebody has chorister write into another Loki for a while, or for good.
func TestMovedLog(t *testing.T) {
	loki, empty, cluster := lokitest.New(t), lokitest.New(t), newCluster("prod")
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "before"}, audit.Event{Action: "last"})
	for _, sink := range []string{"auto", "loki"} {
		away := started(t, sink, cluster, empty)
		if err := away.Log(t.Context(), audit.Event{Action: "AdminAdded"}); err == nil || !strings.Contains(err.Error(), "withoutAuditLog") {
			t.Errorf("--audit-sink=%s: an event went to a Loki without the log: %v", sink, err)
		}
	}
	if got := actions(t, empty); got != "" {
		t.Errorf("got %q", got)
	}

	// The same data at another address is the same log.
	same := lokitest.New(t)
	var lines []lokitest.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line { lines = stored; return stored })
	same.Edit(func([]lokitest.Line) []lokitest.Line { return slices.Clone(lines) })
	mustLog(t, started(t, "auto", cluster, same), audit.Event{Action: "after"})
	if got := actions(t, same); got != "before last after" {
		t.Errorf("got %q", got)
	}

	choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) { c.Spec.WithoutAuditLog = true })
	away := started(t, "auto", cluster, empty)
	mustLog(t, away, audit.Event{Action: "a"}, audit.Event{Action: "b"})
	if got := actions(t, empty); got != "AuditLogMoved a b" {
		t.Errorf("got %q", got)
	}
}

// An empty Loki took 2 to 13 seconds for a month, and chorister waits 5. So it goes back no
// further than to the last event, and asks day by day.
func TestMovedLogAsksForAShortPeriod(t *testing.T) {
	for _, tc := range []struct{ last, questions int }{{0, 1}, {10, 11}} { // days ago
		periods := askedOfMovedLog(t, time.Now().AddDate(0, 0, -tc.last))
		if len(periods) != tc.questions || slices.Max(periods) > 24*time.Hour {
			t.Errorf("last event %d days ago: asked for %v, want %d questions of a day at most", tc.last, periods, tc.questions)
		}
	}
}

func askedOfMovedLog(t *testing.T, last time.Time) (periods []time.Duration) {
	t.Helper()
	loki, empty, cluster := lokitest.New(t), lokitest.New(t), newCluster("prod")
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "before"})
	cm := &corev1.ConfigMap{}
	if err := cluster.Get(t.Context(), client.ObjectKey{Namespace: "cho-system", Name: audit.HeadName}, cm); err != nil {
		t.Fatal(err)
	}
	head := map[string]any{}
	if err := json.Unmarshal([]byte(cm.Data["head"]), &head); err != nil {
		t.Fatal(err)
	}
	head["began"], head["time"] = time.Now().AddDate(-1, 0, 0), last
	text, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data["head"] = string(text)
	if err := cluster.Update(t.Context(), cm); err != nil {
		t.Fatal(err)
	}

	answer := empty.Config.Handler
	empty.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Has("start") {
			start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
			end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
			periods = append(periods, time.Duration(end-start))
		}
		answer.ServeHTTP(w, r)
	})
	if err := started(t, "auto", cluster, empty).Log(t.Context(), audit.Event{Action: "x"}); err == nil || !strings.Contains(err.Error(), "doesn't have the last audit event") {
		t.Errorf("got %v", err)
	}
	return periods
}

// The garbage collector deletes the end of the log at once for an owner that somebody wrote there. chorister knows it from the last event.
func TestTheLogGoesOnWhenItsEndIsDeleted(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	log := started(t, "auto", cluster, loki)
	mustLog(t, log, audit.Event{ID: "1", Action: "a"}, audit.Event{ID: "2", Action: "b"})
	dropHead(t, cluster)
	mustLog(t, log, audit.Event{ID: "2", Action: "b"}, audit.Event{ID: "3", Action: "c"})
	if got := actions(t, loki); got != "a b AuditLogEndPutBack c" {
		t.Errorf("got %q", got)
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 {
		t.Errorf("nothing was added or cut off, got %+v", r)
	}
	// Without an event, the next check does it.
	dropHead(t, cluster)
	stateOf(log, 0)
	if head, err := audit.ReadHead(t.Context(), cluster); err != nil || head == nil || head.Seq != 5 {
		t.Errorf("got %+v, %v", head, err)
	}
	// Another start knows nothing of it.
	dropHead(t, cluster)
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "d"})
	if head, err := audit.ReadHead(t.Context(), cluster); err != nil || head == nil || head.Seq != 1 {
		t.Errorf("got %+v, %v", head, err)
	}
}

// Whoever puts an old copy of the end back would have chorister number two events alike.
func TestTheLogGoesOnWhenAnOldCopyOfItsEndIsPutBack(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	log := started(t, "auto", cluster, loki)
	mustLog(t, log, audit.Event{Action: "a"})
	key := client.ObjectKey{Namespace: "cho-system", Name: audit.HeadName}
	old := &corev1.ConfigMap{}
	if err := cluster.Get(t.Context(), key, old); err != nil {
		t.Fatal(err)
	}
	mustLog(t, log, audit.Event{Action: "b"}, audit.Event{Action: "c"})
	now := &corev1.ConfigMap{}
	if err := cluster.Get(t.Context(), key, now); err != nil {
		t.Fatal(err)
	}
	now.Data = old.Data
	if err := cluster.Update(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	mustLog(t, log, audit.Event{Action: "d"})
	if got := actions(t, loki); got != "a b c AuditLogEndPutBack d" {
		t.Errorf("got %q", got)
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 {
		t.Errorf("got %+v", r)
	}
	var lines []lokitest.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		lines = stored
		return stored
	})
	if last := lines[len(lines)-2].Text; !strings.Contains(last, "ends at event 1,") || !strings.Contains(last, "goes on after event 3,") {
		t.Errorf("got %s", last)
	}
}

// If chorister had begun again meanwhile, that copy has the higher number, and is the older one all the same.
func TestTheLogGoesOnWhenACopyFromBeforeItBeganAgainIsPutBack(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "a"}, audit.Event{Action: "b"}, audit.Event{Action: "c"}, audit.Event{Action: "d"})
	key := client.ObjectKey{Namespace: "cho-system", Name: audit.HeadName}
	old := &corev1.ConfigMap{}
	if err := cluster.Get(t.Context(), key, old); err != nil {
		t.Fatal(err)
	}
	dropHead(t, cluster)
	log := started(t, "auto", cluster, loki)
	mustLog(t, log, audit.Event{Action: "e"})
	stored := func() string { // in the order in which they came, as some have the same number
		var all []string
		loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
			for _, line := range stored {
				var e audit.Event
				if json.Unmarshal([]byte(line.Text), &e) == nil && e.Action != "" {
					all = append(all, e.Action)
				}
			}
			return stored
		})
		return strings.Join(all, " ")
	}
	now := &corev1.ConfigMap{}
	if err := cluster.Get(t.Context(), key, now); err != nil {
		t.Fatal(err)
	}
	now.Data = old.Data
	if err := cluster.Update(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	mustLog(t, log, audit.Event{Action: "f"})
	if got := stored(); got != "a b c d e AuditLogEndPutBack f" {
		t.Errorf("got %q", got)
	}
	head, err := audit.ReadHead(t.Context(), cluster)
	if err != nil || head == nil || head.Seq != 3 {
		t.Fatalf("got %+v, %v", head, err)
	}
	var last string
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		last = stored[len(stored)-2].Text
		return stored
	})
	if !strings.Contains(last, "ends at event 4 of the log before the one that began at") || !strings.Contains(last, "goes on after event 1,") {
		t.Errorf("got %s", last)
	}

	// Another chorister that has added something meanwhile isn't somebody who put a copy there.
	mustLog(t, started(t, "auto", cluster, loki), audit.Event{Action: "g"})
	mustLog(t, log, audit.Event{Action: "h"})
	if got := stored(); got != "a b c d e AuditLogEndPutBack f g h" {
		t.Errorf("got %q", got)
	}
}
