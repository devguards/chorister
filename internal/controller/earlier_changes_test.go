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
