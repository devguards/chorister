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

package controller

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// goneTest is a cluster with an audit log that has events already.
type goneTest struct {
	*testing.T
	client.Client
	loki   *lokitest.Server
	logger audit.Logger
}

func newGoneTest(t *testing.T) *goneTest {
	vouch.Use([]byte("the key of this test, long enough"))
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	g := &goneTest{T: t, loki: lokitest.New(t), Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()}
	g.restart()
	g.log(audit.Event{ID: "first", Action: "ClusterCreated"})
	return g
}

// restart forgets what the process knows.
func (g *goneTest) restart() {
	g.logger = audit.NewChainLogger(g.Client, audit.NewLokiLogger(g.loki.URL))
}

func (g *goneTest) log(e audit.Event) {
	g.Helper()
	g.must(g.logger.Log(g.Context(), e))
}

func (g *goneTest) must(err error) {
	g.Helper()
	if err != nil {
		g.Fatal(err)
	}
}

func (g *goneTest) check() {
	g.Helper()
	g.must(checkApplications(g.Context(), g.Client, g.logger))
}

func (g *goneTest) app(uid string) *choristerv1alpha1.ChoApplication {
	return &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system", UID: types.UID(uid),
		Finalizers: []string{applicationFinalizerName}, CreationTimestamp: metav1.Now()}}
}

func (g *goneTest) add(uid string) *choristerv1alpha1.ChoApplication {
	g.Helper()
	app := g.app(uid)
	g.must(g.Create(g.Context(), app))
	return app
}

// takeAway is what somebody does past chorister.
func (g *goneTest) takeAway(app *choristerv1alpha1.ChoApplication) {
	g.Helper()
	app.Finalizers = nil
	g.must(g.Update(g.Context(), app))
	g.must(g.Delete(g.Context(), app))
}

// said returns what the log has after the first event.
func (g *goneTest) said() (events []audit.Event) {
	for _, text := range g.loki.Texts() {
		if e := eventIn(text); e.Action != "" && e.ID != "first" {
			events = append(events, e)
		}
	}
	return slices.CompactFunc(events, func(a, b audit.Event) bool { return a.ID == b.ID }) // A retry can send one twice.
}

func (g *goneTest) expect(actions ...string) []audit.Event {
	g.Helper()
	events := g.said()
	got := make([]string, len(events))
	for i := range events {
		got[i] = events[i].Action
	}
	if !slices.Equal(got, actions) {
		g.Fatalf("want events %v, got %v", actions, got)
	}
	return events
}

func TestApplicationTakenAwayPastChorister(t *testing.T) {
	g := newGoneTest(t)
	app := g.add("one")
	before := time.Now().Truncate(time.Second)
	g.check()
	g.takeAway(app)
	g.restart()
	g.check()
	g.check()
	e := g.expect("ApplicationGone")[0]
	if e.Resource != "ChoApplication/shop" || e.Namespace != "cho-system" || e.Application != app.Name || e.Actor != auditActorUnknown || e.Details[actorUnknownDetail] == "" {
		t.Errorf("the event says something else: %+v", e)
	}
	after, err := time.Parse(time.RFC3339, e.Details["goneAfter"])
	if err != nil || after.Before(before) || after.After(time.Now()) {
		t.Errorf("want when it was last seen, got %v", e.Details)
	}
	if e.Details["goneBefore"] == "" || e.Details["uid"] != string(app.UID) || e.Details["state"] != missingGone {
		t.Errorf("details are missing: %v", e.Details)
	}
}

// Else the next one of the name, in whatever namespace, would look like a second one.
func TestApplicationInAnotherNamespaceTakenAway(t *testing.T) {
	g := newGoneTest(t)
	app := g.app("one")
	app.Namespace = "team-a"
	g.must(g.Create(t.Context(), app))
	g.check()
	g.takeAway(app)
	g.add("two")
	g.check()
	g.check()
	if e := g.expect("ApplicationGone")[0]; e.Namespace != "team-a" || e.Details["uid"] != "one" || e.Details["state"] != missingReplaced {
		t.Errorf("the event says something else: %+v", e)
	}
}

func TestMonitorLooksForApplicationsThatAreGone(t *testing.T) {
	g := newGoneTest(t)
	app := g.add("one")
	g.check()
	g.takeAway(app)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	g.must((&AuditMonitor{Client: g.Client, APIReader: g.Client, AuditLogger: g.logger}).Start(ctx))
	g.expect("ApplicationGone")
}

func TestApplicationDeletedByChoristerIsNotGone(t *testing.T) {
	g := newGoneTest(t)
	app := g.add("one")
	g.check()
	g.log(audit.Event{ID: "end", Action: "ApplicationDeleted", Resource: "ChoApplication/shop", Namespace: "cho-system"})
	g.takeAway(app)
	g.check()
	g.expect("ApplicationDeleted")
}

// The deletion can get on record between the look at the list and the one at the cluster.
func TestApplicationDeletedMeanwhileIsNotGone(t *testing.T) {
	g := newGoneTest(t)
	app := g.add("one")
	g.check()
	other := audit.NewChainLogger(g.Client, audit.NewLokiLogger(g.loki.URL))
	c := deletesFirst{g.Client, func() {
		g.must(other.Log(context.Background(), audit.Event{ID: "end", Action: "ApplicationDeleted", Resource: "ChoApplication/shop", Namespace: "cho-system"}))
		g.takeAway(app)
	}}
	g.must(checkApplications(g.Context(), c, g.logger))
	g.expect("ApplicationDeleted")
}

type deletesFirst struct {
	client.Reader
	remove func()
}

func (d deletesFirst) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	d.remove()
	return d.Reader.List(ctx, list, opts...)
}

func TestApplicationReplacedPastChorister(t *testing.T) {
	g := newGoneTest(t)
	app := g.add("one")
	g.check()
	g.takeAway(app)
	g.add("two")
	g.check()
	g.check()
	e := g.expect("ApplicationGone")[0]
	if e.Details["uid"] != string(app.UID) || e.Details["state"] != missingReplaced {
		t.Errorf("want the first one, got %v", e.Details)
	}
}

// Whoever has only just made an application can delete it before chorister knows of it.
func TestApplicationThatChoristerNeverHadIsNotGone(t *testing.T) {
	g := newGoneTest(t)
	app := g.app("one")
	app.Finalizers = nil
	g.must(g.Create(g.Context(), app))
	g.check()
	g.must(g.Delete(g.Context(), app))
	g.check()
	g.expect()
}

func TestApplicationGoneWhileTheLogIsDown(t *testing.T) {
	g := newGoneTest(t)
	app := g.add("one")
	g.check()
	g.takeAway(app)
	g.loki.Refuse(http.StatusServiceUnavailable)
	if err := checkApplications(t.Context(), g.Client, g.logger); err == nil {
		t.Error("want an error while the log is down")
	}
	g.restart()
	g.check() // The event waits with the end of the chain, so there is nothing new.
	g.loki.Refuse(0)
	_, err := audit.Check(t.Context(), g.logger, 0)
	g.must(err)
	g.expect("ApplicationGone")
}

// Whoever takes an application away can take it off the list too.
func TestChangedListOfApplications(t *testing.T) {
	g := newGoneTest(t)
	app := g.add("one")
	g.check()
	head := &corev1.ConfigMap{}
	g.must(g.Get(t.Context(), client.ObjectKey{Namespace: "cho-system", Name: audit.HeadName}, head))
	was := head.Data["head"]
	head.Data["head"] = strings.Replace(was, `"name":"shop"`, `"name":"blog"`, 1)
	if head.Data["head"] == was {
		t.Fatal("the list has no shop")
	}
	g.must(g.Update(t.Context(), head))
	if read, err := audit.ReadHead(t.Context(), g.Client); err != nil || read.Applications != nil || read.Seal != "" {
		t.Errorf("the list is nobody else's business, and evidence has what this returns: %+v, %v", read, err)
	}
	g.restart()                                      // One that runs has the list in memory, and goes by that.
	g.log(audit.Event{ID: "other", Action: "Other"}) // must not put a seal on it
	g.check()
	g.takeAway(app)
	g.check()
	events := g.expect("Other", "ApplicationRecordRefused", "ApplicationGone")
	if events[1].Details["claimed"] != "blog" || events[1].Details["reason"] == "" {
		t.Errorf("want what the list said and why it doesn't count, got %v", events[1].Details)
	}
}
