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
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// queue has each of the events logged by somebody of its own, while the first of them holds up the others: go on is
// closed once all the others wait. It returns what each was told.
func queue(t *testing.T, l *audit.ChainLogger, goOn chan struct{}, events ...audit.Event) []error {
	t.Helper()
	errs := make([]error, len(events))
	var all sync.WaitGroup
	for i, e := range events {
		all.Go(func() { errs[i] = l.Log(context.Background(), e) })
		waitFor(t, func() bool { return l.Waiting() == i+1 }) // so that they come in this order
	}
	close(goOn)
	all.Wait()
	return errs
}

func waitFor(t *testing.T, is func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !is(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it never happens")
		}
	}
}

// numbered are n small events, named from.0, from.1, ...
func numbered(from string, n int) (events []audit.Event) {
	for i := range n {
		events = append(events, audit.Event{ID: fmt.Sprintf("%s.%d", from, i), Action: fmt.Sprintf("%s.%d", from, i)})
	}
	return events
}

// once checks that the log is whole and has each of the events once, and returns their names in order.
func once(t *testing.T, c client.Client, loki *lokitest.Server, events ...audit.Event) string {
	t.Helper()
	if r := verify(t, c, loki); len(r.Problems) != 0 {
		t.Errorf("the log isn't whole: %+v", r.Problems)
	}
	times := map[string]int{}
	numbers := map[uint64]string{}
	for _, text := range loki.Texts() {
		var line struct {
			audit.Event
			Seq   uint64 `json:"seq"`
			First uint64 `json:"first"`
		}
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Fatal(err)
		}
		if _, sentAgain := numbers[line.Seq]; line.First == 0 && !sentAgain {
			times[line.ID]++
		}
		numbers[line.Seq] = line.ID
	}
	for _, e := range events {
		if times[e.ID] != 1 {
			t.Errorf("the log has %s %d times", e.ID, times[e.ID])
		}
	}
	records := recordsOf(t, c, loki)
	names := make([]string, 0, len(records))
	for _, r := range records {
		names = append(names, r.Action)
		if r.Details[audit.DetailLinesMissing] != "" {
			t.Errorf("%s isn't whole", r.Action)
		}
	}
	return strings.Join(names, " ")
}

// A person changes many things at once, and all others wait behind them. What waits at the same time goes at once.
func TestWhatWaitsGoesTogether(t *testing.T) {
	loki, cluster, asked := lokitest.New(t), newCluster("prod"), &asked{}
	goOn := make(chan struct{})
	logger := audit.NewChainLogger(holding(asked.client(cluster), &goOn), audit.NewLokiLogger(asked.loki(t, loki)))
	events := numbered("e", 20)
	twice := append(slices.Clone(events), events[7]) // Somebody tries again what still waits.
	if err := errors.Join(queue(t, logger, goOn, twice...)...); err != nil {
		t.Fatal(err)
	}
	if got, want := asked.take(), "get 3, list 1, metrics 3, push 2, save 3"; got != want {
		t.Errorf("the first event and then 19 at once: asked for %s, want %s", got, want)
	}
	if got, want := once(t, cluster, loki, events...), namesOf(events); got != want {
		t.Errorf("got %s, want the order in which they came: %s", got, want)
	}
}

func namesOf(events []audit.Event) string {
	names := make([]string, 0, len(events))
	for _, e := range events {
		names = append(names, e.Action)
	}
	return strings.Join(names, " ")
}

// A chorister ends, or one request fails, at each point while events go into the log together. One that was told that
// its event is there finds it there, and with all others trying again the log has each event once and no gap.
func TestStopWhileEventsGoTogether(t *testing.T) {
	for _, tt := range []struct {
		name         string
		ends, arrive bool // chorister ends there, and the request arrives although nobody hears the answer
	}{
		{"chorister ends before", true, false},
		{"chorister ends after", true, true},
		{"nothing comes of", false, false},
		{"no answer to", false, true},
	} {
		stops := 0
		for at := 1; ; at++ {
			loki, cluster := lokitest.New(t), newCluster("prod")
			mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), audit.Event{ID: "start", Action: "start"})
			editHead(t, cluster, func(h *audit.Head) { h.Loki = "" }) // The next one gets there another way.
			goOn := make(chan struct{})
			var requests atomic.Int64
			var where atomic.Value
			stopped := errors.New("stopped")
			step := func(what string, do func() error) error {
				n := int(requests.Add(1))
				if n == 1 {
					<-goOn
				}
				if n < at || n > at && !tt.ends {
					return do()
				}
				if n == at {
					where.Store(what)
					if tt.arrive {
						_ = do()
					}
				}
				return stopped
			}
			c := interceptor.NewClient(cluster, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					return step("reading the end of the chain", func() error { return c.Get(ctx, key, obj, opts...) })
				},
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					return step("saving the end of the chain", func() error { return c.Update(ctx, obj, opts...) })
				},
			})
			front := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
				if step(r.URL.Path, func() error { loki.Config.Handler.ServeHTTP(w, r); return nil }) != nil {
					panic(http.ErrAbortHandler)
				}
				return true
			})
			logger := audit.NewChainLogger(c, audit.NewLokiLogger(front))
			big := padded(70 << 10) // It takes two rounds, with others before and after it.
			events := append(append(numbered("a", 3), big), numbered("b", 3)...)
			errs := queue(t, logger, goOn, events...)

			// This is what is there if nobody comes back.
			if r := verify(t, cluster, loki); len(r.Problems) != 0 {
				t.Errorf("%s %v (%d): %+v", tt.name, where.Load(), at, r.Problems)
			}
			var again []audit.Event
			sent := strings.Join(loki.Texts(), "\n")
			told := 0
			for i, err := range errs {
				if err != nil {
					again = append(again, events[i])
					continue
				}
				told++
				if !strings.Contains(sent, fmt.Sprintf(`"id":%q`, events[i].ID)) {
					t.Errorf("%s %v (%d): %s counts as written and isn't in Loki", tt.name, where.Load(), at, events[i].ID)
				}
			}
			if where.Load() != nil {
				stops++
				head, err := audit.ReadHead(context.Background(), cluster)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("%s %v (request %d): %d of 7 were told that they are in the log, Loki has %d lines, the end of the chain is %d and has %d that wait",
					tt.name, where.Load(), at, told, len(loki.Texts()), head.Seq, len(head.Pending))
			}
			if tt.ends {
				logger = audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
			}
			var all sync.WaitGroup
			for _, e := range again {
				all.Go(func() {
					if err := logger.Log(context.Background(), e); err != nil {
						t.Errorf("%s %v (%d): %v", tt.name, where.Load(), at, err)
					}
				})
			}
			all.Wait()
			once(t, cluster, loki, events...)
			if t.Failed() || where.Load() == nil {
				break
			}
		}
		if !t.Failed() && stops < 15 {
			t.Errorf("%s: only %d points were tried", tt.name, stops)
		}
	}
}

// While a new chorister takes over, two are at work for a moment, also on the same objects.
func TestTwoChoristersLogTogether(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	var conflicts atomic.Int64
	// The API server of a cluster takes longer than the one here, so they get in each other's way.
	slow := interceptor.NewClient(cluster, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			time.Sleep(time.Millisecond)
			err := c.Update(ctx, obj, opts...)
			if apierrors.IsConflict(err) {
				conflicts.Add(1)
			}
			return err
		},
	})
	var all []audit.Event
	var writers sync.WaitGroup
	for i := range 2 {
		logger := audit.NewChainLogger(slow, audit.NewLokiLogger(loki.URL))
		for w := range 5 {
			both := numbered(fmt.Sprint("both", w), 8)
			own := numbered(fmt.Sprintf("own%d-%d", i, w), 8)
			big := padded(70 << 10)
			big.ID, big.Action = fmt.Sprint("big", i), fmt.Sprint("big", i)
			if w == 0 {
				own = append(own, big)
			}
			all = append(append(all, both...), own...)
			writers.Go(func() {
				for n := range max(len(both), len(own)) {
					for _, e := range slices.Concat(both[min(n, len(both)):min(n+1, len(both))], own[min(n, len(own)):min(n+1, len(own))]) {
						tries := 1
						for ; logger.Log(context.Background(), e) != nil; tries++ {
							if tries == 200 {
								t.Errorf("%s never gets into the log", e.ID)
								return
							}
						}
					}
				}
			})
		}
	}
	writers.Wait()
	if conflicts.Load() == 0 {
		t.Error("they never wrote at the same time, so this shows nothing")
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 {
		t.Errorf("%+v", r.Problems)
	}
	got := map[string]int{}
	for _, r := range recordsOf(t, cluster, loki) {
		if r.Details[audit.DetailLinesMissing] == "" { // A big one can have to start again, and says so.
			got[r.ID]++
		}
	}
	for _, e := range all {
		if got[e.ID] != 1 {
			t.Errorf("the log has %s %d times", e.ID, got[e.ID])
		}
	}
}

// Loki is away while very many events wait. All of them try again later, and each has to be recognised, also the ones
// that come last then.
func TestVeryManyWaitWhileLokiIsAway(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	pushes := 0
	front := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/push") {
			pushes++
		}
		if pushes != 2 {
			return false
		}
		loki.Config.Handler.ServeHTTP(w, r)
		panic(http.ErrAbortHandler)
	})
	hold := make(chan struct{})
	logger := audit.NewChainLogger(holding(cluster, &hold), audit.NewLokiLogger(front))
	events := numbered("e", 400)
	told := 0
	for _, err := range queue(t, logger, hold, events...) {
		if err == nil {
			told++
		}
	}
	if told != 1 {
		t.Errorf("%d events count as written, and Loki confirmed the first one only", told)
	}
	pushes = 3
	slices.Reverse(events)
	hold = make(chan struct{})
	if err := errors.Join(queue(t, logger, hold, events...)...); err != nil {
		t.Error(err)
	}
	once(t, cluster, loki, events...)
}

// holding is a client whose next request waits until hold is closed.
func holding(c client.WithWatch, hold *chan struct{}) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			<-*hold
			return c.Get(ctx, key, obj, opts...)
		},
	})
}

// Whoever has an event that can't be written, or gives up, must not take the others with it.
func TestOneOfManyFails(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	goOn, second := make(chan struct{}), make(chan struct{})
	pushes := 0
	front := lokitest.Behind(t, loki, func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/push") {
			if pushes++; pushes == 2 {
				_, _ = io.Copy(io.Discard, r.Body) // only then does the server notice that the client is gone
				close(second)
				<-r.Context().Done()
				panic(http.ErrAbortHandler)
			}
		}
		return false
	})
	logger := audit.NewChainLogger(holding(cluster, &goOn), audit.NewLokiLogger(front))
	events := append(numbered("a", 3), numbered("b", 3)...)
	noTime := audit.Event{ID: "no time", Timestamp: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} // JSON has none for it.
	gone := audit.Event{ID: "gave up while it waited"}

	leads, stop := context.WithCancel(context.Background())
	waits, leave := context.WithCancel(context.Background())
	errs := map[string]error{}
	var mu sync.Mutex
	var all sync.WaitGroup
	log := func(ctx context.Context, e audit.Event) {
		n := logger.Waiting()
		all.Go(func() {
			err := logger.Log(ctx, e)
			mu.Lock()
			defer mu.Unlock()
			errs[e.ID] = err
		})
		waitFor(t, func() bool { return logger.Waiting() == n+1 })
	}
	log(context.Background(), audit.Event{ID: "first", Action: "first"})
	log(leads, audit.Event{ID: "leads", Action: "leads"}) // This one does the work for all after it.
	for i, e := range events {
		log(context.Background(), e)
		if i == 1 {
			log(context.Background(), noTime)
			log(waits, gone)
		}
	}
	leave()
	close(goOn)
	<-second
	stop()
	all.Wait()
	for id, err := range errs {
		if fails := id == "leads" || id == noTime.ID || id == gone.ID; (err != nil) != fails {
			t.Errorf("%s: got %v, want an error: %t", id, err, fails)
		}
	}
	if got := once(t, cluster, loki, events...); got != "first leads "+namesOf(events) {
		t.Errorf("got %s", got)
	}
	if !errors.Is(errs[gone.ID], context.Canceled) || !strings.Contains(fmt.Sprint(errs[noTime.ID]), "year") {
		t.Errorf("got %v and %v", errs[gone.ID], errs[noTime.ID])
	}
	mustLog(t, logger, audit.Event{ID: "leads", Action: "leads"})
	once(t, cluster, loki, audit.Event{ID: "leads"})
}

// A gateway before Loki takes each event and not all at once. They are in the chain then, and nothing may pass them.
func TestTooMuchAtOnce(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	front := lokitest.Behind(t, loki, func(w http.ResponseWriter, r *http.Request) bool {
		if r.ContentLength > 1000 {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return true
		}
		return false
	})
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(front))
	events := numbered("e", 20)
	if err := logger.LogAll(context.Background(), events...); err != nil {
		t.Fatal(err)
	}
	if got := once(t, cluster, loki, events...); got != namesOf(events) {
		t.Errorf("got %s", got)
	}
}

// The event that an application was deleted is refused, because it can't be written, and goes to the log together with others. Those are
// saved. The application stays on the list, so whoever compares that with the cluster still says that it is gone.
func TestARefusedDeletionLeavesTheApplicationOnTheList(t *testing.T) {
	ctx := context.Background()
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	shop := audit.Application{Name: "shop", Namespace: "cho-system", UID: "one"}
	var gone []string
	check := func(live ...audit.Application) {
		t.Helper()
		err := logger.CheckApplications(ctx, func(context.Context) ([]audit.Application, error) { return live, nil },
			func(a audit.Application) audit.Event {
				gone = append(gone, a.UID)
				return audit.Event{ID: "gone " + a.UID, Action: audit.ActionApplicationGone, Resource: "ChoApplication/" + a.Name, Namespace: a.Namespace, Details: map[string]string{"uid": a.UID}}
			}, func(_ []audit.Application, reason string) audit.Event {
				t.Errorf("the list is refused: %s", reason)
				return audit.Event{Action: "Refused"}
			})
		if err != nil {
			t.Fatal(err)
		}
	}
	mustLog(t, logger, audit.Event{ID: "first", Action: "first"})
	check(shop)

	deleted := audit.Event{ID: "deleted", Action: audit.ActionApplicationDeleted, Resource: "ChoApplication/shop", Namespace: "cho-system",
		Timestamp: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} // JSON has none for it.
	if err := logger.LogAll(ctx, audit.Event{ID: "with it", Action: "with it"}, deleted); err == nil {
		t.Fatal("want an error for the deletion")
	}
	check()
	if fmt.Sprint(gone) != "[one]" {
		t.Errorf("the log has no deletion, so want to hear that the application is gone, got %q", gone)
	}
	if got := once(t, cluster, loki, audit.Event{ID: "with it"}); got != "first with it ApplicationGone" {
		t.Errorf("got %s", got)
	}

	// One that is written takes it from the list, and it isn't gone a second time.
	shop.UID = "two"
	check(shop)
	deleted.Timestamp = time.Time{}
	mustLog(t, logger, deleted)
	check()
	if fmt.Sprint(gone) != "[one]" {
		t.Errorf("the log has the deletion, got %q", gone)
	}
}
