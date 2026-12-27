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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// missing is the kind of problem most tests look for.
const missing = "missing"

func newCluster(uid string) client.WithWatch {
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(uid)}}).Build()
}

func mustLog(t *testing.T, l audit.Logger, events ...audit.Event) {
	t.Helper()
	for _, e := range events {
		if err := l.Log(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
}

// verify checks the whole log.
func verify(t *testing.T, c client.Client, loki *lokitest.Server) *audit.ChainReport {
	t.Helper()
	return verifySince(t, c, loki, time.Time{})
}

// verifySince checks the events filed since start, or all if it is zero.
func verifySince(t *testing.T, c client.Client, loki *lokitest.Server, start time.Time) *audit.ChainReport {
	t.Helper()
	head, err := audit.ReadHead(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	var lines []audit.Line
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for _, l := range stored {
			if l.Labels["job"] != "chorister-audit-check" && l.Time >= start.UnixNano() {
				lines = append(lines, audit.Line{Time: time.Unix(0, l.Time), Text: l.Text})
			}
		}
		return stored
	})
	if start.IsZero() {
		return audit.VerifyChain(lines, head, head, time.Now().Add(-time.Hour), time.Now(), true)
	}
	return audit.VerifyChain(lines, head, head, start, time.Now(), false)
}

// editHead changes what the cluster remembers, to make time pass.
func editHead(t *testing.T, c client.Client, edit func(*audit.Head)) {
	t.Helper()
	cm := &corev1.ConfigMap{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "cho-system", Name: "chorister-audit-head"}, cm); err != nil {
		t.Fatal(err)
	}
	head := &audit.Head{}
	if err := json.Unmarshal([]byte(cm.Data["head"]), head); err != nil {
		t.Fatal(err)
	}
	edit(head)
	data, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data["head"] = string(data)
	if err := c.Update(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
}

// sealed adds a correct hash to a line, which anyone can compute.
func sealed(body string) (line, hash string) {
	sum := sha256.Sum256([]byte(body))
	hash = hex.EncodeToString(sum[:])
	return strings.TrimSuffix(body, "}") + `,"hash":"` + hash + `"}`, hash
}

// forge returns n lines with correct hashes that go on after the given line.
func forge(chain string, seq, n int, prev string) []lokitest.Line {
	lines := make([]lokitest.Line, 0, n)
	for i := range n {
		var text string
		text, prev = sealed(fmt.Sprintf(`{"timestamp":"%s","actor":"ceo","action":"approve","resource":"evil","result":"ok","chain":"%s","seq":%d,"prev":"%s"}`,
			time.Now().Format(time.RFC3339), chain, seq+i, prev))
		lines = append(lines, auditLine(time.Now(), text))
	}
	return lines
}

func auditLine(at time.Time, text string) lokitest.Line {
	return lokitest.Line{Time: at.UnixNano(), Labels: map[string]string{"job": "chorister-audit"}, Text: text}
}

func hashOf(l lokitest.Line) string {
	_, hash, _ := strings.Cut(l.Text, `"hash":"`)
	return strings.TrimSuffix(hash, `"}`)
}

func kinds(r *audit.ChainReport) string {
	all := make([]string, 0, len(r.Problems))
	for _, p := range r.Problems {
		all = append(all, p.Kind)
	}
	slices.Sort(all)
	return strings.Join(slices.Compact(all), ",")
}

func TestVerifyChain_FindsTampering(t *testing.T) {
	replace := func(i int, old, with string) func([]lokitest.Line) []lokitest.Line {
		return func(l []lokitest.Line) []lokitest.Line {
			if !strings.Contains(l[i].Text, old) {
				panic("the edit changes nothing")
			}
			l[i].Text = strings.Replace(l[i].Text, old, with, 1)
			return l
		}
	}
	remove := func(from, to int) func([]lokitest.Line) []lokitest.Line {
		return func(l []lokitest.Line) []lokitest.Line { return slices.Delete(l, from, to) }
	}
	for name, tc := range map[string]struct {
		edit func([]lokitest.Line) []lokitest.Line
		want string
	}{
		"untouched":       {func(l []lokitest.Line) []lokitest.Line { return l }, ""},
		"an event twice":  {func(l []lokitest.Line) []lokitest.Line { return append(l, l[1]) }, ""},
		"other order":     {func(l []lokitest.Line) []lokitest.Line { slices.Reverse(l); return l }, ""},
		"oldest removed":  {remove(0, 2), missing},
		"only last left":  {remove(0, 4), missing},
		"content changed": {replace(2, "alice", mallory), "changed"},
		"field added":     {replace(2, `{`, `{"x":1,`), "changed"},
		"number changed":  {replace(2, `"seq":3`, `"seq":9`), "changed,missing"},
		"one removed":     {remove(2, 3), missing},
		"newest removed":  {remove(3, 5), missing},
		"all removed":     {remove(0, 5), missing},
		"hash stripped":   {replace(4, `"seq":5,`, ``), "changed,missing"},
		"line replaced": {func(l []lokitest.Line) []lokitest.Line {
			l[2].Text = `{"action":"promote","result":"success"}`
			return l
		}, "missing,unchained"},
		"garbage added": {func(l []lokitest.Line) []lokitest.Line {
			return append(l, auditLine(time.Now(), "hello"))
		}, "unreadable"},
		"one event added at the end": {func(l []lokitest.Line) []lokitest.Line {
			return append(l, forge("prod", 6, 1, hashOf(l[4]))...)
		}, "added"},
		"ten events added at the end": {func(l []lokitest.Line) []lokitest.Line {
			return append(l, forge("prod", 6, 10, hashOf(l[4]))...)
		}, "added"},
		"added under another chain": {func(l []lokitest.Line) []lokitest.Line {
			return append(l, forge("invented", 1, 1, "")...)
		}, "foreign"},
		"added as event 0": {func(l []lokitest.Line) []lokitest.Line {
			return append(l, forge("prod", 0, 1, "")...)
		}, "added"},
		"added without a hash, filed in the past": {func(l []lokitest.Line) []lokitest.Line {
			return append(l, auditLine(time.Now().Add(-time.Minute),
				`{"timestamp":"`+time.Now().Add(time.Second).Format(time.RFC3339)+`","action":"approve","actor":"ceo"}`))
		}, "unchained"},
		"middle replaced, hash fits": {func(l []lokitest.Line) []lokitest.Line {
			l[2] = forge("prod", 3, 1, hashOf(l[1]))[0]
			return l
		}, "order"},
		"another event under a number that is there, hash fits": {func(l []lokitest.Line) []lokitest.Line {
			return append(l, forge("prod", 3, 1, hashOf(l[1]))...)
		}, "conflict"},
		"first replaced, claims one before": {func(l []lokitest.Line) []lokitest.Line {
			l[0] = forge("prod", 1, 1, "x")[0]
			return l
		}, "order"},
		"tail rewritten": {func(l []lokitest.Line) []lokitest.Line {
			// The attacker computes correct hashes, as chorister would.
			other, forger := lokitest.New(t), newCluster("prod")
			logger := audit.NewChainLogger(forger, audit.NewLokiLogger(other.URL))
			for range l {
				mustLog(t, logger, audit.Event{Action: "forged", Result: "success"})
			}
			for i, text := range other.Texts() {
				l[i].Text = text
			}
			return l
		}, "conflict"},
	} {
		t.Run(name, func(t *testing.T) {
			loki, cluster := lokitest.New(t), newCluster("prod")
			logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
			for range 5 {
				mustLog(t, logger, audit.Event{Action: "promote", Actor: "alice", Result: "success",
					Details: map[string]string{"b": "<&>", "a": "bad \xff utf-8"}})
			}
			loki.Edit(tc.edit)
			if r := verify(t, cluster, loki); kinds(r) != tc.want {
				t.Errorf("want problems %q, got %+v", tc.want, r)
			}
		})
	}
}

// What the cluster remembers of the log was emptied, all or in part. Nobody may take that for
// a log that has just begun.
func TestReadHead_Incomplete(t *testing.T) {
	for name, empty := range map[string]func(*audit.Head){
		"":       func(*audit.Head) {},
		"chain":  func(h *audit.Head) { h.Chain = "" },
		"number": func(h *audit.Head) { h.Seq = 0 },
		"hash":   func(h *audit.Head) { h.Hash = "" },
		"began":  func(h *audit.Head) { h.Began = time.Time{} },
		"all":    func(h *audit.Head) { *h = audit.Head{} },
	} {
		cluster := newCluster("prod")
		logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(lokitest.New(t).URL))
		mustLog(t, logger, audit.Event{Action: "promote", Result: "success"})
		editHead(t, cluster, empty)
		head, err := audit.ReadHead(context.Background(), cluster)
		if damaged := name != ""; damaged != (err != nil) || damaged && (head != nil || !strings.Contains(err.Error(), "damaged")) {
			t.Errorf("without %q: got %v, %v", name, head, err)
		}
	}
}

// The head is deleted while chorister isn't running, and chorister starts again at 1.
func TestVerifyChain_LostHead(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	mustLog(t, logger, audit.Event{Action: "a"}, audit.Event{Action: "b"})
	head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"}}
	if err := cluster.Delete(context.Background(), head); err != nil {
		t.Fatal(err)
	}
	if r := verify(t, cluster, loki); kinds(r) != missing {
		t.Errorf("a log without a head must not pass, got %+v", r)
	}
	logger = audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)) // One that was running would still know the end.
	stateOf(logger, 0)
	if r := verify(t, cluster, loki); kinds(r) != missing {
		t.Errorf("a check must not put an empty head in its place, got %+v", r)
	}
	mustLog(t, logger, audit.Event{Action: "c"})
	if r := verify(t, cluster, loki); !strings.Contains(kinds(r), "conflict") {
		t.Errorf("a second event 1 must show, got %+v", r)
	}

	// Emptied instead of deleted.
	editHead(t, cluster, func(h *audit.Head) { *h = audit.Head{} })
	if _, err := audit.ReadHead(context.Background(), cluster); err == nil {
		t.Error("an empty end of the chain must be an error")
	}
	logger = audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)) // One that was running goes on with the end it knows.
	if err := logger.Log(context.Background(), audit.Event{Action: "d"}); err == nil {
		t.Error("the chain must not start again from an empty end")
	}
}

func TestVerifyChain_OldEventsAndOtherClusters(t *testing.T) {
	loki, one, two := lokitest.New(t), newCluster("one"), newCluster("two")
	loki.Add(time.Now(), `{"action":"Reconcile","result":"started"}`) // from an older chorister
	mustLog(t, audit.NewChainLogger(one, audit.NewLokiLogger(loki.URL)), audit.Event{Action: "a"}, audit.Event{Action: "b"})
	r := verify(t, one, loki)
	if len(r.Problems) != 0 || r.Verified != 2 || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "1 event(s) without a hash") {
		t.Errorf("want no problems, 2 intact events and the old one counted, got %+v", r)
	}

	mustLog(t, audit.NewChainLogger(two, audit.NewLokiLogger(loki.URL)), audit.Event{Action: "a"})
	if r := verify(t, one, loki); kinds(r) != "foreign" || r.Verified != 2 {
		t.Errorf("events of another cluster prove nothing here, got %+v", r)
	}
}

// Loki was not there when the chain began, so event 1 is filed a day later. An
// event without a hash that is filed in between is not from before the chain.
func TestVerifyChain_UnhashedBeforeLateEventOne(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), audit.Event{Action: "a"})
	editHead(t, cluster, func(h *audit.Head) { h.Began = h.Began.Add(-24 * time.Hour) })
	loki.Add(time.Now().Add(-time.Minute), `{"action":"approve","actor":"ceo"}`)
	if r := verify(t, cluster, loki); kinds(r) != "unchained" {
		t.Errorf("got %+v", r)
	}
}

func TestVerifyChain_MissingStart(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for range 5 {
		mustLog(t, logger, audit.Event{Action: "a", Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)})
	}
	filed := time.Now().UTC().Truncate(time.Second)
	loki.Edit(func(l []lokitest.Line) []lokitest.Line {
		l[2].Time = filed.UnixNano()
		return l[2:]
	})
	oldest := "event 3, is from 2026-01-02T03:04:05Z, and Loki filed it at " + filed.Format(time.RFC3339)

	r := verify(t, cluster, loki)
	r.AcceptExpired()
	if kinds(r) != missing {
		t.Errorf("Loki keeps everything for a day, so retention can't explain a gap in a log from today, got %+v", r)
	}
	if r := verifySince(t, cluster, loki, time.Now().Add(-time.Hour)); kinds(r) != missing {
		t.Errorf("the period begins before event 1 was written, so that has to be there, got %+v", r)
	}

	editHead(t, cluster, func(h *audit.Head) { h.Began = h.Began.Add(-48 * time.Hour) })
	if r := verifySince(t, cluster, loki, time.Now().Add(-time.Hour)); len(r.Problems) != 0 ||
		!strings.Contains(strings.Join(r.Notes, "\n"), "before 3") || !strings.Contains(strings.Join(r.Notes, "\n"), oldest) {
		t.Errorf("a period may begin in the middle, and the output has to say so, got %+v", r)
	}
	r = verify(t, cluster, loki)
	if kinds(r) != "expired" || !strings.Contains(r.Problems[0].Detail, "events 1 to 2 ") || !strings.Contains(r.Problems[0].Detail, oldest) {
		t.Errorf("a missing start that retention can explain is a problem of its own kind, got %+v", r)
	}
	r.AcceptExpired()
	if len(r.Problems) != 0 || !strings.Contains(strings.Join(r.Notes, "\n"), "events 1 to 2 ") {
		t.Errorf("once accepted it stays visible as a note, got %+v", r)
	}

	loki.Edit(func(l []lokitest.Line) []lokitest.Line { return slices.Delete(l, 1, 2) }) // event 4
	r = verify(t, cluster, loki)
	r.AcceptExpired()
	if kinds(r) != missing {
		t.Errorf("retention doesn't remove an event from the middle, got %+v", r)
	}
	loki.Edit(func(l []lokitest.Line) []lokitest.Line { return nil })
	r = verify(t, cluster, loki)
	r.AcceptExpired()
	if kinds(r) != missing || !strings.Contains(r.Problems[0].Detail, "none of its events") {
		t.Errorf("an empty log can't be accepted, got %+v", r)
	}
}

func TestVerifyChain_QuietPeriod(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	mustLog(t, logger, audit.Event{Action: "a"}, audit.Event{Action: "b"}, audit.Event{Action: "c"})
	time.Sleep(time.Millisecond)
	start := time.Now()
	r := verifySince(t, cluster, loki, start)
	if len(r.Problems) != 0 || r.Verified != 0 || !strings.Contains(strings.Join(r.Notes, "\n"), "event 3") {
		t.Errorf("nothing happened, which is no problem but has to be said, got %+v", r)
	}

	loki.Edit(func(l []lokitest.Line) []lokitest.Line { return append(l, forge("prod", 2, 1, hashOf(l[0]))...) })
	if r := verifySince(t, cluster, loki, start); kinds(r) != missing {
		t.Errorf("event 2 can't come after event 3, got %+v", r)
	}
}

// The log is read while chorister writes to it.
func TestVerifyChain_WrittenMeanwhile(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	heads := make([]*audit.Head, 3)
	lines := make([]audit.Line, 0, len(heads))
	for i := range heads {
		mustLog(t, logger, audit.Event{Action: "a"})
		head, err := audit.ReadHead(context.Background(), cluster)
		if err != nil {
			t.Fatal(err)
		}
		heads[i] = head
		lines = append(lines, audit.Line{Time: time.Now(), Text: loki.Texts()[i]})
	}
	from := time.Now().Add(-time.Hour)
	r := audit.VerifyChain(lines[:2], heads[0], heads[1], from, time.Now(), true)
	if len(r.Problems) != 0 || r.Verified != 1 || !strings.Contains(strings.Join(r.Notes, "\n"), "event 2 ") {
		t.Errorf("a new event is no problem, but isn't checked either, got %+v", r)
	}
	if r := audit.VerifyChain(lines, heads[0], heads[1], from, time.Now(), true); kinds(r) != "added" {
		t.Errorf("event 3 is one the cluster doesn't know, got %+v", r)
	}
	for name, after := range map[string]*audit.Head{"removed": nil, "set back": heads[0]} {
		if r := audit.VerifyChain(lines, heads[2], after, from, time.Now(), true); !strings.Contains(kinds(r), "conflict") {
			t.Errorf("end of the chain %s: got %+v", name, r)
		}
	}
}

// Whatever fails between two steps, the log ends up complete.
func TestChainLogger_SurvivesFailures(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	mustLog(t, logger, audit.Event{Action: "a"})

	loki.Refuse(http.StatusServiceUnavailable)
	event := audit.Event{ID: "delete-1", Action: "delete"}
	if err := logger.Log(context.Background(), event); err == nil {
		t.Fatal("an event Loki refused must be an error")
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 2 {
		t.Errorf("an event that waits for Loki is not a missing one, got %+v", r)
	}

	// 260 is what Loki answers when an administrator blocks writes.
	loki.Refuse(260)
	if err := logger.Log(context.Background(), event); err == nil {
		t.Fatal("status 260 means the event was not stored")
	}

	// The controller restarts and tries again.
	loki.Refuse(0)
	mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), event, event, audit.Event{Action: "b"})
	if n := len(loki.Texts()); n != 3 {
		t.Errorf("want 3 events, the retried one only once, got %d", n)
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 3 {
		t.Errorf("want 3 intact events, got %+v", r)
	}
}

// Loki takes the connection and never answers. client-go's retry on conflict
// reports a timeout as success, which used to lose the event.
func TestChainLogger_HangingLoki(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	audit.SetLokiTimeout(t, 50*time.Millisecond)
	var hangs atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hangs.Load() {
			_, _ = io.Copy(io.Discard, r.Body) // only then does the server notice that the client is gone
			<-r.Context().Done()
			return
		}
		loki.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(server.URL))
	mustLog(t, logger, audit.Event{ID: "a", Action: "a"})

	hangs.Store(true)
	for _, id := range []string{"b", "c"} {
		if err := logger.Log(context.Background(), audit.Event{ID: id, Action: id}); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("event %s: want a timeout, got %v", id, err)
		}
	}
	if got := stateOf(logger, time.Hour); got != audit.StateUnavailable {
		t.Errorf("want state Unavailable, got %s", got)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := logger.Log(ended, audit.Event{ID: "c", Action: "c"}); err == nil {
		t.Error("an event nobody waited for must be an error")
	}

	// Many controllers ask at once. Each has more to do than wait, such as closing paths.
	audit.SetLokiTimeout(t, 300*time.Millisecond)
	_ = stateOf(logger, 0)
	start := time.Now()
	var controllers sync.WaitGroup
	for range 20 {
		controllers.Go(func() {
			if err := logger.Log(context.Background(), audit.Event{ID: "b", Action: "b"}); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("want the timeout of the last attempt, got %v", err)
			}
		})
	}
	controllers.Wait()
	if took := time.Since(start); took > 250*time.Millisecond {
		t.Errorf("while Loki hangs, 20 events took %s, so they waited for it", took)
	}

	hangs.Store(false)
	if got := stateOf(logger, 0); got != audit.StateLoki {
		t.Errorf("a check has to ask Loki itself, got %s", got)
	}
	mustLog(t, logger, audit.Event{ID: "b", Action: "b"}, audit.Event{ID: "c", Action: "c"})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 3 {
		t.Errorf("want 3 events after the retry, got %+v", r)
	}
}

func stateOf(l audit.Logger, maxAge time.Duration) audit.State {
	state, _ := audit.Check(context.Background(), l, maxAge)
	return state
}

// A controller writes several events and then marks them all as recorded. If
// that fails, it writes all of them again.
func TestChainLogger_RetriedBatch(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	batch := []audit.Event{{ID: "requested"}, {ID: "approved by a"}, {ID: "approved by b"}}
	mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), batch...)
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)) // after a restart
	mustLog(t, logger, audit.Event{ID: "something else"})
	mustLog(t, logger, batch...)
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 4 || len(loki.Texts()) != 4 {
		t.Errorf("want 4 events, each once, got %d lines and %+v", len(loki.Texts()), r)
	}

	for i := range 1000 {
		mustLog(t, logger, audit.Event{ID: fmt.Sprint(i)})
	}
	if head, err := audit.ReadHead(context.Background(), cluster); err != nil || len(head.RecentIDs) != 256 || head.RecentIDs[255] != "999" {
		t.Errorf("the list of IDs must keep the newest and stay short: %v", err)
	}
}

// Nothing happens in the cluster, but Loki breaks and comes back.
func TestChainLogger_CheckWithoutEvents(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	checked := func() time.Time {
		head, err := audit.ReadHead(context.Background(), cluster)
		if err != nil || head == nil {
			return time.Time{}
		}
		return head.Checked
	}
	if got := stateOf(logger, 0); got != audit.StateLoki || !checked().IsZero() {
		t.Errorf("a check must not start a chain, got state %s, checked at %s", got, checked())
	}
	mustLog(t, logger, audit.Event{ID: "a", Action: "a"})
	first := checked()
	if stateOf(logger, 0); first.IsZero() || !checked().After(first) {
		t.Errorf("each check has to leave its time, got %s after %s", checked(), first)
	}
	last := checked()

	loki.Refuse(http.StatusServiceUnavailable)
	if got := stateOf(logger, time.Hour); got != audit.StateLoki {
		t.Errorf("the event a moment ago answers this, got %s", got)
	}
	if got := stateOf(logger, 0); got != audit.StateUnavailable {
		t.Errorf("want state Unavailable, got %s", got)
	}
	if !checked().Equal(last) {
		t.Error("a check that failed must not pass for one that worked")
	}
	if err := logger.Log(context.Background(), audit.Event{ID: "a", Action: "a"}); err == nil {
		t.Error("a repeated event says nothing about a Loki that is down")
	}
	loki.Refuse(0)
	if got := stateOf(logger, 0); got != audit.StateLoki {
		t.Errorf("want state Loki, got %s", got)
	}
	if n := len(loki.Texts()); n != 1 {
		t.Errorf("a check must not add to the audit log, got %d events", n)
	}

	// The head can't be saved: Loki is fine, but the next event would fail.
	readOnly := interceptor.NewClient(cluster, interceptor.Funcs{
		Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
			return errors.New("forbidden")
		},
	})
	if got := stateOf(audit.NewChainLogger(readOnly, audit.NewLokiLogger(loki.URL)), 0); got != audit.StateUnavailable {
		t.Errorf("want state Unavailable when the end of the chain can't be saved, got %s", got)
	}
}

// Two controllers run at once while one takes over from the other.
func TestChainLogger_ConcurrentWriters(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	other := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	raced := false
	racing := interceptor.NewClient(cluster, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && !raced {
				raced = true
				mustLog(t, other, audit.Event{Action: "from the other"})
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if !raced {
				raced = true
				mustLog(t, other, audit.Event{Action: "from the other"})
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	logger := audit.NewChainLogger(racing, audit.NewLokiLogger(loki.URL))
	for range 3 {
		raced = false
		mustLog(t, logger, audit.Event{Action: "mine"})
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 6 {
		t.Errorf("want one chain of 6 events, got %+v", r)
	}
}

func TestChainLogger_NoSendWithoutSave(t *testing.T) {
	loki := lokitest.New(t)
	broken := interceptor.NewClient(newCluster("prod"), interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return errors.New("API server is down")
		},
	})
	err := audit.NewChainLogger(broken, audit.NewLokiLogger(loki.URL)).Log(context.Background(), audit.Event{Action: "a"})
	if err == nil || len(loki.Texts()) != 0 {
		t.Errorf("an event whose number can't be saved must not be sent: err=%v, sent %d", err, len(loki.Texts()))
	}
}

// One event Loki can't take would block every later one.
func TestChainLogger_HugeEvents(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	many := map[string]string{}
	for i := range 10 {
		many[strings.Repeat("k", i+1)] = strings.Repeat("ä", 200_000)
	}
	mustLog(t, logger,
		audit.Event{Action: "one", Actor: strings.Repeat("ä", 200_000)},
		audit.Event{Action: "many", Details: many})
	// Six bytes each in JSON, so 8 KB of them in every field are too much for Loki.
	long := strings.Repeat("\x01", 8<<10)
	mustLog(t, logger, audit.Event{Actor: long, Action: long, Resource: long, Namespace: long,
		Application: long, Domain: long, Result: long}, audit.Event{Action: "next"})
	records := recordsOf(t, cluster, loki)
	if len(records) != 4 {
		t.Fatalf("want 4 events in Loki, got %d", len(records))
	}
	if len(records[0].Actor) != 400_000 || !maps.Equal(records[1].Details, many) || records[2].Result != long {
		t.Errorf("something is left out")
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 {
		t.Errorf("got %+v", r)
	}
}

// From an empty cluster to a running Loki, and to one that breaks later.
func TestAutoLogger_Bootstrap(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	loki.Refuse(http.StatusServiceUnavailable)
	var stdout strings.Builder
	start := func() *audit.ChainLogger { return audit.NewAutoLogger(cluster, loki.URL, &stdout) }

	logger := start()
	mustLog(t, logger, audit.Event{Action: "a"}, audit.Event{ID: "b", Action: "b"}, audit.Event{ID: "b", Action: "b"})
	if got := strings.Count(stdout.String(), "\n"); got != 2 || stateOf(logger, time.Hour) != audit.StateStdout {
		t.Fatalf("want 2 events on stdout and state StdoutOnly, got %d and %s", got, stateOf(logger, time.Hour))
	}

	loki.Refuse(0)
	logger = start() // also skips the pause before the next attempt
	if got := stateOf(logger, time.Hour); got != audit.StateLoki {
		t.Errorf("want state Loki without a new event, got %s", got)
	}
	if n := len(loki.Texts()); n != 2 {
		t.Errorf("a check must deliver the 2 events that waited, got %d", n)
	}
	mustLog(t, logger, audit.Event{Action: "c"})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 3 {
		t.Errorf("the events from before Loki must arrive too, got %+v", r)
	}

	loki.Refuse(http.StatusServiceUnavailable)
	if err := start().Log(context.Background(), audit.Event{Action: "d"}); err == nil {
		t.Error("once Loki has taken events, stdout is not enough, not even after a restart")
	}
}

// Without --loki-url the address comes from the ChoCluster, whenever that appears.
func TestAutoLogger_FindsLokiLater(t *testing.T) {
	cluster := newCluster("prod")
	var asked []string
	stop := errors.New("stop")
	transport := http.DefaultTransport
	http.DefaultTransport = roundTripper(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.Host)
		return nil, stop
	})
	t.Cleanup(func() { http.DefaultTransport = transport })

	mustLog(t, audit.NewAutoLogger(cluster, "", io.Discard), audit.Event{Action: "a"})
	if err := cluster.Create(context.Background(), &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}); err != nil {
		t.Fatal(err)
	}
	mustLog(t, audit.NewAutoLogger(cluster, "", io.Discard), audit.Event{Action: "b"})
	if !slices.Equal(asked, []string{"loki.cho-monitoring.svc:3100"}) {
		t.Errorf("asked %v", asked)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Loki never came up for a long time: the oldest events are given up for Loki,
// and the check says which.
func TestAutoLogger_LongWait(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	loki.Refuse(http.StatusServiceUnavailable)
	var stdout strings.Builder
	logger := audit.NewAutoLogger(cluster, loki.URL, &stdout)
	const total = 100
	for range total {
		mustLog(t, logger, audit.Event{Action: "a", Actor: strings.Repeat("x", 4000)})
	}
	if got := strings.Count(stdout.String(), "\n"); got != total {
		t.Errorf("want all %d events on stdout, got %d", total, got)
	}
	loki.Refuse(0)
	mustLog(t, audit.NewAutoLogger(cluster, loki.URL, &stdout), audit.Event{Action: "b"})
	r := verify(t, cluster, loki)
	if len(r.Problems) != 0 || r.Verified < 20 || r.Verified >= total {
		t.Errorf("want the newest events intact, got %+v", r)
	}
	want := fmt.Sprintf("events 1 to %d were written only", total+1-r.Verified)
	if !strings.Contains(strings.Join(r.Notes, "\n"), want) {
		t.Errorf("want note %q, got %q", want, r.Notes)
	}

}

// Loki comes up slowly: it takes the first line, but chorister doesn't wait that long for the answer. While nobody answers,
// chorister gives the oldest events up. Nobody took anything out of the log then. A line that somebody adds there is named and
// doesn't count, because it looks the same.
func TestAutoLogger_FirstLokiAnswersLate(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	mode := "late"
	front := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
		if mode == "late" {
			loki.Config.Handler.ServeHTTP(httptest.NewRecorder(), r)
		}
		if mode != "up" {
			http.Error(w, "", http.StatusGatewayTimeout)
		}
		return mode != "up"
	})
	start := func() audit.Logger { return audit.NewAutoLogger(cluster, front, io.Discard) }
	mustLog(t, start(), audit.Event{Action: "first", Actor: "ada"})
	mode = "down"
	mustLog(t, start(), audit.Event{Action: "second", Actor: "ada"}, padded(150<<10))
	mode = "up"
	mustLog(t, start(), audit.Event{Action: "after"})
	stored := loki.Texts()
	real := stored[0]
	add := func(text string) string {
		line, _ := sealed(`{"timestamp":"2026-12-26T00:00:00Z","actor":"eve","action":"added","resource":"","result":"success","chain":"prod",` + text + `}`)
		return line
	}
	follows := add(`"seq":2,"prev":"` + strings.Trim(field(real, "hash"), `"`) + `"`)
	last := field(stored[1], "seq")

	for name, tc := range map[string]struct {
		early  []string // the lines with a number of those that were given up
		kinds  string
		named  []string
		unsure int // events that nobody can be sure of
	}{
		"nobody added anything":        {[]string{real}, "", []string{`event 1 ("first" on "" by "ada")`}, 1},
		"not even that came":           {nil, "", nil, 0},
		"somebody adds one":            {[]string{real, follows}, "", []string{"event 1 ", `event 2 ("added" on "" by "eve")`}, 2},
		"it doesn't follow":            {[]string{real, add(`"seq":2,"prev":"x"`)}, "order", []string{"event 1 ", "event 2 "}, 2},
		"only what was added":          {[]string{add(`"seq":2,"prev":"x"`)}, "", []string{`event 2 ("added" on "" by "eve")`}, 1},
		"the start of the long one":    {[]string{add(`"seq":3,"part":1,"parts":6,"prev":"x"`)}, "", []string{`event 3 ("added" on "" by "eve")`}, 0},
		"a line without a number":      {[]string{add(`"seq":0,"prev":""`)}, "added", nil, 0},
		"the last one that is missing": {[]string{add(`"seq":4,"part":2,"parts":6,"first":3,"prev":"x"`)}, "order", nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			loki.Edit(func(l []lokitest.Line) []lokitest.Line {
				early := make([]lokitest.Line, 0, len(tc.early)+len(l))
				for _, text := range tc.early {
					early = append(early, auditLine(time.Now(), text))
				}
				return append(early, l[len(l)-len(stored)+1:]...)
			})
			r := verify(t, cluster, loki)
			if kinds(r) != tc.kinds {
				t.Errorf("want problems %q, got %+v", tc.kinds, r.Problems)
			}
			for _, want := range tc.named {
				if !strings.Contains(notes(r), want) {
					t.Errorf("nobody names %s: %q", want, r.Notes)
				}
			}
			unsure := 0
			for _, e := range recordsOf(t, cluster, loki) {
				if e.Unsure {
					unsure++
				} else if e.Actor == "eve" || e.Actor == "ada" {
					t.Errorf("nothing shows that chorister wrote event %d", e.Seq)
				}
			}
			if unsure != tc.unsure || r.Verified != 1 {
				t.Errorf("want %d events that nobody can be sure of and one that is whole, got %d and %d", tc.unsure, unsure, r.Verified)
			}
		})
	}
	// What is missing after those is still missed.
	loki.Edit(func(l []lokitest.Line) []lokitest.Line { return l[len(l)-len(stored)+2:] })
	if r := verify(t, cluster, loki); !strings.Contains(kinds(r), missing) || !strings.Contains(fmt.Sprint(r.Problems), "event "+last+" is not") {
		t.Errorf("want a problem because event %s is gone, got %+v", last, r)
	}
}

// Only events that wait for a first Loki may be given up. Once Loki has taken
// one, Log must not report success for an event that nobody has.
func TestAutoLogger_GivesUpNothingAfterFirstDelivery(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewAutoLogger(cluster, loki.URL, io.Discard)
	mustLog(t, logger, audit.Event{Action: "first"})

	audit.SetMaxPending(t, 1) // now every event is too long to wait
	mustLog(t, logger, audit.Event{Action: "second"})
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 2 {
		t.Errorf("want both events in Loki, got %+v", r)
	}
}

// A push to a path that begins with two slashes ends in 405.
func TestNewLogger_TrailingSlash(t *testing.T) {
	loki := lokitest.New(t)
	for _, sink := range []string{"loki", "auto"} {
		logger, err := audit.NewLogger(sink, loki.URL+"/", newCluster("prod"), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if state, err := audit.Check(context.Background(), logger, 0); state != audit.StateLoki {
			t.Errorf("--audit-sink=%s: got state %s, %v", sink, state, err)
		}
	}
}

func TestNewLogger(t *testing.T) {
	for sink, ok := range map[string]bool{"auto": true, "none": true, "noop": true, "loki": false, "lokii": false, "": false} {
		if _, err := audit.NewLogger(sink, "", newCluster("prod"), nil, nil); (err == nil) != ok {
			t.Errorf("--audit-sink=%q without a URL: got error %v", sink, err)
		}
	}
}

// chorister can die before it saved that an event is written, and write it again later, when the
// chain doesn't remember its ID any more.
func TestAnEventThatIsWrittenTwiceCountsOnce(t *testing.T) {
	cluster, loki := newCluster("prod"), lokitest.New(t)
	l := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	for i, e := range [][2]string{{"x", "Found"}, {"y", "Found"}, {"x", "Found"}, {"x", "Gone"}, {"x", "Found"}} {
		if i > 0 { // as if 256 others had come in between. It starts again, as one that runs goes by what it knows.
			editHead(t, cluster, func(h *audit.Head) { h.RecentIDs = nil })
			l = audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
		}
		mustLog(t, l, audit.Event{ID: e[0], Action: e[1], Resource: "ChoApplication/shop"})
	}
	numbers := func(log *audit.Excerpt) (seqs []uint64) {
		for _, r := range log.Records() {
			seqs = append(seqs, r.Seq)
		}
		return seqs
	}
	head, err := audit.ReadHead(context.Background(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	log := &audit.Excerpt{Whole: true, Read: time.Now(), Head: head, After: head}
	for _, text := range loki.Texts() {
		log.Lines = append(log.Lines, audit.Line{Time: time.Now(), Text: text})
	}
	if got := numbers(log); !slices.Equal(got, []uint64{1, 2, 4}) {
		t.Errorf("the events that count are %v", got)
	}
	r := log.Verify()
	if notes := strings.Join(r.Notes, "\n"); len(r.Problems) != 0 || r.Verified != 3 ||
		!strings.Contains(notes, "event 3 is event 1 once more") || !strings.Contains(notes, "event 5 is event 1 once more") {
		t.Errorf("%d verified, problems %v, notes %v", r.Verified, r.Problems, r.Notes)
	}

	// Somebody who writes into Loki can't make event 2 disappear by using its ID before it.
	resealed, _ := sealed(`{"id":"y","timestamp":"2020-01-01T00:00:00Z","action":"Found","resource":"ChoApplication/shop","result":"","chain":"prod","seq":1,"prev":""}`)
	for _, text := range []string{resealed, strings.Replace(log.Lines[0].Text, `"id":"x"`, `"id":"y"`, 1),
		`{"id":"y","action":"Found","resource":"ChoApplication/shop","timestamp":"2020-01-01T00:00:00Z"}`} {
		with := *log
		with.Lines = append([]audit.Line{{Time: time.Now(), Text: text}}, log.Lines...)
		if got := numbers(&with); !slices.Contains(got, 2) {
			t.Errorf("with %s, the events that count are %v", text, got)
		}
		if len(with.Verify().Problems) == 0 {
			t.Errorf("nobody notices %s", text)
		}
	}
}
