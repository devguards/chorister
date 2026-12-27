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
	"maps"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/vouch"
)

func endOf(t *testing.T, c client.Client) *corev1.ConfigMap {
	t.Helper()
	cm := &corev1.ConfigMap{}
	if err := c.Get(t.Context(), client.ObjectKey{Namespace: "cho-system", Name: audit.HeadName}, cm); err != nil {
		t.Fatal(err)
	}
	return cm
}

// putEnd is what somebody does who may write ConfigMaps.
func putEnd(t *testing.T, c client.Client, data map[string]string) {
	t.Helper()
	cm := endOf(t, c)
	cm.Data = data
	if err := c.Update(t.Context(), cm); err != nil {
		t.Fatal(err)
	}
}

// changeEnd changes the text of it, and leaves the seal as it is.
func changeEnd(t *testing.T, c client.Client, change func(map[string]any)) {
	t.Helper()
	data := maps.Clone(endOf(t, c).Data)
	var fields map[string]any
	if err := json.Unmarshal([]byte(data["head"]), &fields); err != nil {
		t.Fatal(err)
	}
	change(fields)
	text, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	data["head"] = string(text)
	putEnd(t, c, data)
}

// compareApplications is the look at the applications. It loads and saves the end of the log without an event.
func compareApplications(t *testing.T, log audit.Logger, live ...audit.Application) error {
	t.Helper()
	return log.(audit.ApplicationRecord).CheckApplications(t.Context(), func(context.Context) ([]audit.Application, error) { return live, nil },
		func(a audit.Application) audit.Event { return audit.Event{Action: "gone " + a.Name} },
		func([]audit.Application, string) audit.Event { return audit.Event{Action: "refused"} })
}

// lossIn returns what the log says of somebody who changed its end.
func lossIn(t *testing.T, loki *lokitest.Server) (texts []string) {
	t.Helper()
	loki.Edit(func(stored []lokitest.Line) []lokitest.Line {
		for _, line := range stored {
			var e audit.Event
			if json.Unmarshal([]byte(line.Text), &e) == nil && e.Action == audit.ActionLogEndPutBack {
				texts = append(texts, e.Details["changed"])
			}
		}
		return stored
	})
	return texts
}

// While chorister runs, what somebody writes into the end of the log changes nothing in it, and is on record.
func TestTheEndInMemoryCountsWhateverSomebodyWrites(t *testing.T) {
	edit := func(change func(map[string]any)) func(*testing.T, client.Client) {
		return func(t *testing.T, c client.Client) { t.Helper(); changeEnd(t, c, change) }
	}
	put := func(data map[string]string) func(*testing.T, client.Client) {
		return func(t *testing.T, c client.Client) { t.Helper(); putEnd(t, c, data) }
	}
	const changed, damaged = "was changed, and not by chorister", "was emptied or damaged"
	for name, one := range map[string]struct {
		change func(*testing.T, client.Client)
		want   string
	}{
		"a higher number": {edit(func(h map[string]any) { h["seq"] = 7 }), changed},
		"no applications": {edit(func(h map[string]any) { delete(h, "applications") }), changed},
		"another time":    {edit(func(h map[string]any) { h["began"] = "2099-01-01T00:00:00Z" }), changed},
		"no seal":         {edit(func(h map[string]any) { delete(h, "seal") }), changed},
		"nothing at all":  {put(nil), damaged},
		"no JSON":         {put(map[string]string{"head": "{"}), damaged},
		"an empty JSON":   {put(map[string]string{"head": "{}"}), damaged},
	} {
		for next, act := range map[string]func(audit.Logger, audit.Application) error{
			"an event":                   func(audit.Logger, audit.Application) error { return nil },
			"a look at the applications": func(log audit.Logger, app audit.Application) error { return compareApplications(t, log, app) },
			"a check": func(log audit.Logger, _ audit.Application) error {
				_, err := audit.Check(t.Context(), log, 0)
				return err
			},
		} {
			t.Run(name+", then "+next, func(t *testing.T) {
				loki, cluster := lokitest.New(t), newCluster("prod")
				log := started(t, "auto", cluster, loki)
				mustLog(t, log, audit.Event{Action: "a"}, audit.Event{Action: "b"})
				shop := audit.Application{Name: "shop", Namespace: "default", UID: "1"}
				if err := compareApplications(t, log, shop); err != nil {
					t.Fatal(err)
				}
				one.change(t, cluster)
				if err := act(log, shop); err != nil {
					t.Error(err)
				}
				mustLog(t, log, audit.Event{Action: "c"})
				if texts := lossIn(t, loki); len(texts) != 1 || !strings.Contains(texts[0], one.want) || !strings.Contains(texts[0], "goes on after event 2,") {
					t.Errorf("got %q", texts)
				}
				if r := verify(t, cluster, loki); len(r.Problems) != 0 {
					t.Errorf("got %+v", r)
				}
				// The list is there too: when the application goes, the log hears of it.
				if err := compareApplications(t, log); err != nil {
					t.Error(err)
				}
				if got := actions(t, loki); got != "a b AuditLogEndPutBack c gone shop" {
					t.Errorf("got %q", got)
				}
			})
		}
	}
}

// Loki doesn't answer just then. Whoever takes out what waits for it would have an event disappear.
func TestAnEventThatWaitsCannotBeTakenOut(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	log := started(t, "auto", cluster, loki)
	mustLog(t, log, audit.Event{Action: "a"})
	loki.Refuse(503)
	if err := log.Log(t.Context(), audit.Event{Action: "b"}); err == nil {
		t.Fatal("Loki refused it")
	}
	changeEnd(t, cluster, func(h map[string]any) { delete(h, "pending") })
	loki.Refuse(0)
	mustLog(t, log, audit.Event{Action: "c"})
	if got := actions(t, loki); got != "a b AuditLogEndPutBack c" {
		t.Errorf("got %q", got)
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 {
		t.Errorf("got %+v", r)
	}
}

// It has a good seal. The first one has the same last event as the end in memory, the second one an earlier event.
func TestAnOldCopyBeforeALookAtTheApplications(t *testing.T) {
	for _, more := range [][]audit.Event{nil, {{Action: "b"}, {Action: "c"}}} {
		loki, cluster := lokitest.New(t), newCluster("prod")
		log := started(t, "auto", cluster, loki)
		mustLog(t, log, audit.Event{Action: "a"})
		old := endOf(t, cluster).Data
		want := "a AuditLogEndPutBack gone shop"
		if len(more) > 0 {
			mustLog(t, log, more...)
			want = "a b c AuditLogEndPutBack gone shop"
		}
		if err := compareApplications(t, log, audit.Application{Name: "shop", Namespace: "default", UID: "1"}); err != nil {
			t.Fatal(err)
		}
		putEnd(t, cluster, old)
		if err := compareApplications(t, log); err != nil {
			t.Fatal(err)
		}
		if got := actions(t, loki); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Another chorister led for a while and wrote on. What it saved is newer, and nobody did anything.
func TestWhatAnotherChoristerWroteCounts(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	first, second := started(t, "auto", cluster, loki), started(t, "auto", cluster, loki)
	shop := audit.Application{Name: "shop", Namespace: "default", UID: "1"}
	mustLog(t, first, audit.Event{Action: "a"})
	for _, l := range []audit.Logger{second, first, first, second} {
		mustLog(t, l, audit.Event{Action: "b"})
	}
	for _, l := range []audit.Logger{second, first, first, second} {
		if err := compareApplications(t, l, shop); err != nil {
			t.Fatal(err)
		}
		if _, err := audit.Check(t.Context(), l, 0); err != nil {
			t.Fatal(err)
		}
	}
	// One that waits when the second one ends goes to Loki through the first one, once.
	loki.Refuse(503)
	if err := second.Log(t.Context(), audit.Event{Action: "c"}); err == nil {
		t.Fatal("Loki refused it")
	}
	loki.Refuse(0)
	mustLog(t, first, audit.Event{Action: "d"})
	mustLog(t, second, audit.Event{Action: "e"})
	if got := actions(t, loki); got != "a b b b b c d e" {
		t.Errorf("got %q", got)
	}
	if r := verify(t, cluster, loki); len(r.Problems) != 0 {
		t.Errorf("got %+v", r)
	}
}

// The key of the seals was lost, so the chorister that leads next has another one. What the one before it wrote has no good seal then. That is no reason
// to lose what waits for Loki, to number again or to say that somebody changed the end of the log.
func TestALeaderWithAnotherKeyGoesOnWithTheLog(t *testing.T) {
	for _, withChoCluster := range []bool{true, false} {
		vouch.Use([]byte("the key of the tests"))
		t.Cleanup(func() { vouch.Use([]byte("the key of the tests")) })
		loki, cluster := lokitest.New(t), newCluster("prod")
		first := started(t, "auto", cluster, loki)
		mustLog(t, first, audit.Event{Action: "a"})
		if withChoCluster {
			choCluster(t, cluster, func(c *choristerv1alpha1.ChoCluster) {
				c.Status.AuditLogSince = &metav1.Time{Time: time.Now()}
				c.Status.Seal = vouch.Seal(audit.ClusterRecordParts(c))
			})
		}
		shop := audit.Application{Name: "shop", Namespace: "default", UID: "1"}
		if err := compareApplications(t, first, shop); err != nil {
			t.Fatal(err)
		}
		loki.Refuse(503)
		if err := first.Log(t.Context(), audit.Event{Action: "b"}); err == nil {
			t.Fatal("Loki refused it")
		}
		loki.Refuse(0)

		vouch.Use([]byte("another key, made up for this test"))
		second := started(t, "auto", cluster, loki)
		mustLog(t, second, audit.Event{Action: "c"})
		for range 2 { // The application went in between, and only the list that has no good seal says that there was one.
			if err := second.(audit.ApplicationRecord).CheckApplications(t.Context(), func(context.Context) ([]audit.Application, error) { return nil, nil },
				func(a audit.Application) audit.Event { return audit.Event{Action: "gone " + a.Name} },
				func(claimed []audit.Application, reason string) audit.Event {
					if len(claimed) != 1 || claimed[0].Name != "shop" || !strings.Contains(reason, "key for the seals was lost") {
						t.Errorf("claims %+v, because %s", claimed, reason)
					}
					return audit.Event{Action: "refused"}
				}); err != nil {
				t.Fatal(err)
			}
		}
		mustLog(t, second, audit.Event{Action: "d"})
		changeEnd(t, cluster, func(h map[string]any) { h["seq"] = 9 })
		mustLog(t, second, audit.Event{Action: "e"})
		if got := actions(t, loki); got != "a b c refused d AuditLogEndPutBack e" {
			t.Errorf("with a ChoCluster: %v, got %q", withChoCluster, got)
		}
		if r := verify(t, cluster, loki); len(r.Problems) != 0 {
			t.Errorf("with a ChoCluster: %v, got %+v", withChoCluster, r)
		}
	}
}
