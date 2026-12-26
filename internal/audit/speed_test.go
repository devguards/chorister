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
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// asked counts what is asked of the API server and of Loki. Everybody waits for each of these.
type asked struct {
	mu     sync.Mutex
	counts map[string]int
}

func (a *asked) one(what string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counts == nil {
		a.counts = map[string]int{}
	}
	a.counts[what]++
}

// take returns the counts since the last time, as "get 1, push 1".
func (a *asked) take() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	all := make([]string, 0, len(a.counts))
	for _, what := range slices.Sorted(maps.Keys(a.counts)) {
		all = append(all, fmt.Sprintf("%s %d", what, a.counts[what]))
	}
	a.counts = nil
	return strings.Join(all, ", ")
}

func (a *asked) client(c client.WithWatch) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			a.one("get")
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			a.one("list")
			return c.List(ctx, list, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			a.one("save")
			return c.Update(ctx, obj, opts...)
		},
	})
}

func (a *asked) loki(t *testing.T, loki *lokitest.Server) string {
	return lokitest.Behind(t, loki, func(_ http.ResponseWriter, r *http.Request) bool {
		a.one(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		return false
	})
}

// inCluster sends what goes to the Loki of a ChoCluster in one of these namespaces to its address here.
func inCluster(t *testing.T, addresses map[string]string) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = roundTripper(func(r *http.Request) (*http.Response, error) {
		for namespace, address := range addresses {
			if r.URL.Host == "loki."+namespace+".svc:3100" {
				r = r.Clone(r.Context())
				r.URL.Host = strings.TrimPrefix(address, "http://")
			}
		}
		return old.RoundTrip(r)
	})
}

// All that change something wait for the event of each, so nothing may be asked twice for one.
func TestAnEventAsksForNothingTwice(t *testing.T) {
	loki, cluster, asked := lokitest.New(t), newCluster("prod"), &asked{}
	inCluster(t, map[string]string{"cho-monitoring": asked.loki(t, loki)})
	choCluster(t, cluster, func(*choristerv1alpha1.ChoCluster) {})
	logger := audit.NewAutoLogger(asked.client(cluster), "", nil)
	mustLog(t, logger, audit.Event{ID: "a", Action: "a"})
	asked.take()
	mustLog(t, logger, audit.Event{ID: "b", Action: "b"})
	if got, want := asked.take(), "get 1, list 1, metrics 1, push 1, save 2"; got != want {
		t.Errorf("one event: got %s, want %s", got, want)
	}

	// Another one, or this one after a new start, knows nothing about the disk yet.
	mustLog(t, audit.NewAutoLogger(asked.client(cluster), "", nil), audit.Event{ID: "c", Action: "c"})
	if got, want := asked.take(), "get 1, list 1, metrics 2, push 1, save 2"; got != want {
		t.Errorf("the first event after a start: got %s, want %s", got, want)
	}
}

// What was seen of the disk after the last event says nothing about a Loki that started since, or one that is full now.
func TestLokiChangesBetweenTwoEvents(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	other := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	mustLog(t, logger, audit.Event{ID: "a", Action: "a"})
	loki.Kill()
	mustLog(t, logger, audit.Event{ID: "b", Action: "b"}) // Nobody has to try again because of that.
	mustLog(t, logger, audit.Event{ID: "c", Action: "c"})

	loki.Fill(true)
	if err := other.Log(context.Background(), audit.Event{ID: "d", Action: "d"}); err == nil {
		t.Fatal("only the memory of Loki has it")
	}
	loki.Fill(false)
	sent := len(loki.Texts())
	if err := logger.Log(context.Background(), audit.Event{ID: "e", Action: "e"}); err == nil {
		t.Error("the log of Loki is torn, and what it writes now is lost with its next end")
	}
	if n := len(loki.Texts()); n != sent {
		t.Errorf("the other one put on record that it can't be trusted, so nothing may be sent, got %d lines", n-sent)
	}
	loki.Checkpoint()
	loki.Checkpoint()
	mustLog(t, logger, audit.Event{ID: "d", Action: "d"}, audit.Event{ID: "e", Action: "e"})
	loki.Kill()
	if r := verify(t, cluster, loki); len(r.Problems) != 0 || r.Verified != 5 {
		t.Errorf("want 5 events and no gap, got %+v", r)
	}
}

// Somebody moves Loki while an event is on its way. The end of the chain has to name the one that has the event. With
// the new address there, nobody would look whether the log goes on in that one.
func TestLokiMovesDuringAnEvent(t *testing.T) {
	before, after, cluster := lokitest.New(t), lokitest.New(t), newCluster("prod")
	moves := false
	inCluster(t, map[string]string{"after": after.URL, "cho-monitoring": lokitest.Behind(t, before, func(_ http.ResponseWriter, r *http.Request) bool {
		if moves && strings.HasSuffix(r.URL.Path, "/push") {
			moves = false
			choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) {
				c.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: "after"}
			})
		}
		return false
	})})
	choCluster(t, cluster, func(*choristerv1alpha1.ChoCluster) {})
	logger := audit.NewAutoLogger(cluster, "", nil)
	mustLog(t, logger, audit.Event{ID: "a", Action: "a"})
	moves = true
	mustLog(t, logger, audit.Event{ID: "b", Action: "b"})
	if head, err := audit.ReadHead(context.Background(), cluster); err != nil || !strings.Contains(head.Loki, "cho-monitoring") {
		t.Errorf("event b is in the first one, got %+v, %v", head, err)
	}
	if err := logger.Log(context.Background(), audit.Event{ID: "c", Action: "c"}); err == nil || !strings.Contains(err.Error(), "doesn't have the last audit event") {
		t.Errorf("the log must not go on in another Loki without a word, got %v", err)
	}
	if n := len(after.Texts()); n != 0 {
		t.Errorf("want nothing in the wrong one, got %d lines", n)
	}
}

// Loki is at another address, with a copy of the log and a disk that was full. That the one before was well says nothing
// about this one.
func TestLokiMovesToAFullOne(t *testing.T) {
	before, after, cluster := lokitest.New(t), lokitest.New(t), newCluster("prod")
	inCluster(t, map[string]string{"after": after.URL, "cho-monitoring": before.URL})
	choCluster(t, cluster, func(*choristerv1alpha1.ChoCluster) {})
	logger := audit.NewAutoLogger(cluster, "", nil)
	mustLog(t, logger, audit.Event{ID: "a", Action: "a"})

	before.Edit(func(lines []lokitest.Line) []lokitest.Line {
		copied := slices.Clone(lines)
		after.Edit(func([]lokitest.Line) []lokitest.Line { return copied })
		return lines
	})
	after.Fill(true)
	_ = audit.NewLokiLogger(after.URL).Log(context.Background(), audit.Event{Action: "something else"})
	sent := len(after.Texts())
	choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) {
		c.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: "after"}
	})
	if err := logger.Log(context.Background(), audit.Event{ID: "b", Action: "b"}); err == nil || len(after.Texts()) != sent {
		t.Errorf("got %v and %d lines, want an error and nothing sent", err, len(after.Texts())-sent)
	}
}
