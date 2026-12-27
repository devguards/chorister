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
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
)

func changeBy(who, field string) choristerv1alpha1.AlteredObject {
	then := metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second))
	return choristerv1alpha1.AlteredObject{Kind: "Deployment", Name: "loki", Fields: []string{field}, By: who, Since: then, Written: then,
		Values: []choristerv1alpha1.AlteredValue{{Field: field, Was: "1", Is: "2"}}}
}

// What is on record for the audit log is known from the application, for the monitoring stack from the ChoCluster itself, and in a sandbox nobody puts it
// there. An entry that an earlier version of chorister wrote has no earlier changes, and is on record as before.
func TestEarlierChangesStayUntilTheyAreOnRecord(t *testing.T) {
	if err := choristerv1alpha1.AddToScheme(scheme.Scheme); err != nil {
		t.Fatal(err)
	}
	first, second := changeBy("mallory", "spec.a"), changeBy("eve", "spec.b")
	db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "main", UID: "db"}}
	cluster := &choristerv1alpha1.ChoCluster{Status: choristerv1alpha1.ChoClusterStatus{Monitoring: &choristerv1alpha1.MonitoringRecord{Namespace: "mon"}}}
	recordedDB, recordedCluster := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: "bank"}}, cluster.DeepCopy()
	object := alteredOf("", db, first)
	recordedDB.Status.Rules = &choristerv1alpha1.NetworkRules{Foreign: map[string]string{ruleKey(object): ruleState(object)}}
	recordedCluster.Status.Audited = &choristerv1alpha1.AuditedState{Facts: []string{compiler.StackFact + "Deployment/mon/loki " + alteredObject(first, "mon", "").Object[programsField].(string)}}
	production := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-pay", Annotations: map[string]string{ownership.Annotation: "ChoApplication/home/bank"}}}
	sandbox := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-pay", Annotations: map[string]string{ownership.Annotation: "ChoSandbox/home/dana"}}}
	nothing := &choristerv1alpha1.ChoApplication{ObjectMeta: recordedDB.ObjectMeta}
	broken := func(kind client.Object) interceptor.Funcs { // The API server doesn't answer for this one.
		return interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
			if reflect.TypeOf(o) == reflect.TypeOf(kind) {
				return errors.New("overloaded")
			}
			return c.Get(ctx, key, o, options...)
		}}
	}
	for name, c := range map[string]struct {
		component client.Object
		there     []client.Object
		stays     bool
		funcs     interceptor.Funcs
	}{
		"a database whose namespace can't be read":   {db, []client.Object{production, recordedDB}, true, broken(production)},
		"a database whose application can't be read": {db, []client.Object{production, recordedDB}, true, broken(recordedDB)},
		"a database whose namespace is gone":         {component: db},
		"a database whose application is gone":       {component: db, there: []client.Object{production}},
		"a database whose application hasn't looked": {component: db, there: []client.Object{production, nothing}, stays: true},
		"a database whose application has":           {component: db, there: []client.Object{production, recordedDB}},
		"a database in a sandbox":                    {component: db, there: []client.Object{sandbox, nothing}},
		"the stack, not on record":                   {component: cluster, stays: true},
		"the stack, on record":                       {component: recordedCluster},
	} {
		reader := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(c.there...).WithInterceptorFuncs(c.funcs).Build()
		if got := staysThere(t.Context(), reader, c.component, first); got != c.stays {
			t.Errorf("%s: it stays although it is right again for long: %t", name, got)
		}
		all := withFinding(t.Context(), reader, c.component, []choristerv1alpha1.AlteredObject{first}, second)
		if len(all) != 1 || all[0].By != "eve" || (len(all[0].Earlier) == 1) != c.stays || c.stays && (all[0].Earlier[0].By != "mallory" || !reflect.DeepEqual(all[0].Earlier[0].Values, first.Values)) {
			t.Errorf("%s: %+v", name, all)
		}
		if state := alteredObject(all[0], "bank-pay", "").Object[programsField]; (state != alteredObject(second, "bank-pay", "").Object[programsField]) != c.stays {
			t.Errorf("%s: the log doesn't get what came before, or gets the same twice", name)
		}
		same := *all[0].DeepCopy()
		same.Since, same.Earlier = metav1.Now(), nil
		if again := withFinding(t.Context(), reader, c.component, slices.Clone(all), same); !reflect.DeepEqual(again, all) {
			t.Errorf("%s: the same once more is another finding: %+v", name, again)
		}
	}
	reader := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(production, nothing).Build()
	for name, change := range map[string]func(*choristerv1alpha1.AlteredObject){
		"somebody else":              func(o *choristerv1alpha1.AlteredObject) { o.By = "eve" },
		"another field":              func(o *choristerv1alpha1.AlteredObject) { o.Fields = []string{"spec.b"} },
		"another value of the field": func(o *choristerv1alpha1.AlteredObject) { o.Values = second.Values },
	} {
		one := *first.DeepCopy()
		change(&one)
		if after := withFinding(t.Context(), reader, db, []choristerv1alpha1.AlteredObject{first}, one)[0]; len(after.Earlier) != 1 {
			t.Errorf("%s hides the change before, which isn't on record: %+v", name, after)
		}
	}
	loop := []choristerv1alpha1.AlteredObject{first}
	for range 5 {
		loop = withFinding(t.Context(), reader, db, withFinding(t.Context(), reader, db, loop, second), first)
	}
	if len(loop[0].Earlier) != 2 {
		t.Errorf("two that undo each other's changes make it longer and longer: %+v", loop[0].Earlier)
	}
	hidden := changeBy("mallory", "spec.a")
	hidden.Values[0].Was, hidden.Values[0].Is = "***", "***"+notShown
	if after := withFinding(t.Context(), reader, db, []choristerv1alpha1.AlteredObject{hidden}, first)[0]; after.Earlier != nil {
		t.Errorf("an update of chorister that shows more of a value makes two changes of one: %+v", after)
	}
	long := changeBy(strings.Repeat("x", maxBy), "spec.a")
	for range 100 {
		long.Fields, long.Values = append(long.Fields, strings.Repeat("f", 200)), append(long.Values, choristerv1alpha1.AlteredValue{Field: "f", Was: strings.Repeat("w", 9000), Is: strings.Repeat("i", 9000)})
	}
	one := withFinding(t.Context(), reader, db, []choristerv1alpha1.AlteredObject{long}, second)[0].Earlier[0]
	size := len(one.By)
	for _, field := range one.Fields {
		size += len(field)
	}
	for _, v := range one.Values {
		size += len(v.Field) + len(v.Was) + len(v.Is)
	}
	if size > 4*maxEarlierText || !strings.Contains(one.By, "cut off") || !strings.HasPrefix(one.Fields[len(one.Fields)-1], andMore) || !strings.HasPrefix(one.Values[len(one.Values)-1].Field, andMore) {
		t.Errorf("%d bytes of one change: %+v", size, one)
	}
}

// What the log says of an object is another finding when its fields or their values are. So a second person who writes the same as the first one
// would be in no event, once the first one is on record. An API server makes no note of a write that changes nothing: the second one wrote after
// chorister had put it right, or applied the same with server-side apply.
func TestWhoeverWritesTheSameAsTheOneBeforeIsOnRecordToo(t *testing.T) {
	if err := choristerv1alpha1.AddToScheme(scheme.Scheme); err != nil {
		t.Fatal(err)
	}
	found := time.Now().Add(-time.Hour).Truncate(time.Second)
	at := func(who string, after time.Duration) string {
		return who + " at " + found.Add(after).UTC().Format(time.RFC3339)
	}
	entry := func(by string) choristerv1alpha1.AlteredObject {
		one := changeBy(by, "spec.a")
		one.Since, one.Written = metav1.NewTime(found), metav1.NewTime(found)
		return one
	}
	db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "main", UID: "db"}}
	production := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-pay", Annotations: map[string]string{ownership.Annotation: "ChoApplication/home/bank"}}}
	// whenRecorded returns an API server with an application that has all of these on record.
	whenRecorded := func(one choristerv1alpha1.AlteredObject) client.Reader {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "home", Name: "bank"}}
		object := alteredOf("", db, one)
		app.Status.Rules = &choristerv1alpha1.NetworkRules{Foreign: map[string]string{ruleKey(object): ruleState(object)}}
		return fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(production, app).Build()
	}
	long := strings.Repeat("x", 2*maxBy) + "; " + at("k9s", time.Minute)
	const before = " (before chorister itself wrote this, at 2026-01-01T00:00:00Z" + notRelied
	first := at("kubectl-edit", -time.Minute)
	for name, c := range map[string]struct {
		was, by string
		isNew   bool
	}{
		"somebody else, after chorister put it right":                    {first, at("k9s", time.Minute), true},
		"the same program, which can be another person":                  {first, at("kubectl-edit", time.Minute), true},
		"somebody else, who applies the same":                            {first, first + "; " + at("argocd", time.Minute), true},
		"somebody else, whose clock was behind that of chorister":        {first, at("k9s", -10*time.Second), true},
		"somebody else, whose time is forged":                            {first, "k9s at 2001-01-01T00:00:00Z" + before, true},
		"somebody after one with a forged time":                          {"k9s at 2999-01-01T00:00:00Z (that is still to come" + notRelied, at("kubectl-edit", time.Minute), true},
		"somebody after one whom nobody knows":                           {somebodyUnknown, at("k9s", time.Minute), true},
		"the same":                                                       {first, first, false},
		"the same, whom an entry has no room for":                        {cutTo(long, maxBy), long, false},
		"the same, whose time chorister doesn't trust any more":          {first, first + before, false},
		"one whom chorister doesn't know any more":                       {first, somebodyUnknown, false},
		"one whom chorister knows only now":                              {somebodyUnknown, first, false},
		"the first of two, whose place the second one has taken by then": {at("k9s", -time.Second), first, false},
	} {
		last, one := entry(c.was), entry(c.by)
		one.Since = metav1.Now()
		// The entry of chorister's own version before this has these fields too.
		now := withFinding(t.Context(), whenRecorded(last), db, []choristerv1alpha1.AlteredObject{last}, one)[0]
		if isNew := ruleState(alteredOf("", db, now)) != ruleState(alteredOf("", db, last)); isNew != c.isNew {
			t.Errorf("%s: another event: %t", name, isNew)
			continue
		}
		if now.By != c.by || c.isNew != (len(now.Earlier) == 1 && now.Earlier[0].By == c.was) || !c.isNew && !now.Since.Equal(&last.Since) {
			t.Errorf("%s: %+v", name, now)
		}
		look := *now.DeepCopy()
		look.Since, look.Earlier = metav1.Now(), nil
		for of, reader := range map[string]client.Reader{"before": whenRecorded(last), "after": whenRecorded(now)} {
			if again := withFinding(t.Context(), reader, db, []choristerv1alpha1.AlteredObject{now}, look)[0]; !reflect.DeepEqual(again, now) {
				t.Errorf("%s: the next look, %s that is on record, says something else: %+v", name, of, again)
			}
		}
	}

	for _, action := range []string{onlyWritten.found, monitoringParts.found} {
		say := func(who string, after time.Duration) string {
			thing, content, _ := aboutThing(audit.Event{Action: action, Details: map[string]string{"found": foundSpec(alteredOf("", db, entry(at(who, after))))}})
			return thing + content
		}
		if say("k9s", 0) != say("k9s", time.Hour) || say("k9s", 0) == say("argocd", 0) {
			t.Errorf("%s: only another name says something new", action)
		}
	}

	// Two programs that write the same again and again: the log gets the first ones, and then how often it was.
	var repeated map[string]choristerv1alpha1.RepeatedChange
	last, sent := entry(first), 0
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", UID: "app"}}
	event := func() audit.Event {
		return newAuditEvent(app, onlyWritten.found, auditActorUnknown, auditResultSuccess, map[string]string{onlyWritten.detail: "Deployment bank-pay/loki", "found": foundSpec(alteredOf("", db, last))})
	}
	calm(app, &repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{event()})
	for i := range 40 {
		one := entry(at([]string{"argocd", "k9s"}[i%2], time.Duration(i+1)*time.Second))
		one.Since = metav1.NewTime(found.Add(time.Duration(i+1) * time.Second))
		last = withFinding(t.Context(), whenRecorded(last), db, []choristerv1alpha1.AlteredObject{last}, one)[0]
		sent += len(calm(app, &repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{event()}))
	}
	if sent < 2 || sent > maxRepeats+3 {
		t.Errorf("%d events for the log at once", sent)
	}
	for _, r := range repeated {
		if e := eventIn(r.Held); !strings.Contains(e.Details["found"], last.By) || e.Details[repeatedDetail] == "" {
			t.Errorf("what waits doesn't say who was the last, and how often it was: %+v", e.Details)
		}
	}
	last.By = "mallory at " + time.Now().UTC().Format(time.RFC3339)
	if now := calm(app, &repeated, func(e audit.Event) audit.Event { return e }, []audit.Event{event()}); len(now) != 2 || !strings.Contains(now[1].Details["found"], "mallory") {
		t.Errorf("a third one has to wait: %+v", now)
	}
}
