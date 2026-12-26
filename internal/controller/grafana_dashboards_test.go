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
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// ownTitle is the title of chorister's own dashboard.
const ownTitle = "Components"

// dashboardMap is a ConfigMap as somebody makes it for Grafana, so many minutes after the first one.
func dashboardMap(name string, minute int, files map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: Namespace(), Labels: map[string]string{dashboardLabel: "true"},
		CreationTimestamp: metav1.NewTime(time.Date(2026, 1, 1, 10, minute, 0, 0, time.UTC))}, Data: files}
}

// titlesFor returns the titles of the dashboards that Grafana gets, by their uid.
func titlesFor(t *testing.T, files map[string]string) map[string]string {
	t.Helper()
	titles := map[string]string{}
	for name, text := range files {
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		var d struct{ UID, Title string }
		if err := json.Unmarshal([]byte(text), &d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if titles[d.UID] != "" {
			t.Errorf("two dashboards with the uid %q", d.UID)
		}
		titles[d.UID] = d.Title
	}
	return titles
}

// A dashboard that somebody made in the browser is gone when the pod of Grafana starts again. One in a ConfigMap isn't,
// and it comes and goes without a new start, which would end the logins of everybody.
func TestDashboardsOfPeopleComeFromConfigMaps(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	ctx := context.Background()
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
	look := func() map[string]string {
		t.Helper()
		if err := r.reconcileObservability(ctx, cluster, false); err != nil {
			t.Fatal(err)
		}
		files, _ := grafanaFiles(t, r)
		return titlesFor(t, files)
	}
	condition := func() *metav1.Condition {
		return meta.FindStatusCondition(cluster.Status.Conditions, "DashboardsLoaded")
	}
	hash := func() string { return deployment(t, r, "grafana").Spec.Template.Annotations[podHashAnnotation] }

	before := hash()
	if titles := look(); len(titles) != 1 || condition() != nil {
		t.Errorf("without a ConfigMap: %v, %v", titles, condition())
	}

	orders := dashboardMap("orders", 0, map[string]string{"orders.json": `{"uid":"orders","title":"Orders","panels":[]}`, "README.md": "ours"})
	unlabelled := dashboardMap("other", 0, map[string]string{"other.json": `{"uid":"other","title":"Other"}`})
	unlabelled.Labels = nil
	elsewhere := dashboardMap("elsewhere", 0, map[string]string{"else.json": `{"uid":"else","title":"Else"}`})
	elsewhere.Namespace = "bank-pricing" // where a member could write one
	for _, cm := range []*corev1.ConfigMap{orders, unlabelled, elsewhere} {
		if err := r.Create(ctx, cm); err != nil {
			t.Fatal(err)
		}
	}
	titles := look()
	if len(titles) != 2 || titles["orders"] != "Orders" || titles["chorister-components"] != ownTitle {
		t.Errorf("Grafana gets %v", titles)
	}
	if c := condition(); c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, dashboardLabel+": 1") {
		t.Errorf("the condition is %v", c)
	}
	if hash() != before {
		t.Error("Grafana starts again for a dashboard")
	}
	// It reads the whole ConfigMap there. A list of files would have to change with each dashboard, and the pod with it.
	pod := deployment(t, r, "grafana").Spec.Template.Spec
	at := slices.IndexFunc(pod.Volumes, func(v corev1.Volume) bool { return v.Name == "dashboards" })
	if at < 0 || pod.Volumes[at].ConfigMap.Name != "grafana-config" || len(pod.Volumes[at].ConfigMap.Items) != 0 {
		t.Errorf("the volumes are %v", pod.Volumes)
	}
	files, _ := grafanaFiles(t, r)
	if !strings.Contains(files["dashboards.yaml"], "path: "+grafanaDashboardsDir) ||
		!slices.ContainsFunc(pod.Containers[0].VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == "dashboards" && m.MountPath == grafanaDashboardsDir }) {
		t.Error("Grafana looks for dashboards where there are none")
	}

	orders.Labels = nil
	if err := r.Update(ctx, orders); err != nil {
		t.Fatal(err)
	}
	if titles := look(); len(titles) != 1 || condition() != nil {
		t.Errorf("after the label went: %v, %v", titles, condition())
	}

	orders.Labels = map[string]string{dashboardLabel: ""}
	if err := r.Update(ctx, orders); err != nil {
		t.Fatal(err)
	}
	look()
	off := false
	cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Enabled: &off}
	if err := r.reconcileObservability(ctx, cluster, false); err != nil {
		t.Fatal(err)
	}
	if condition() != nil {
		t.Error("says that Grafana gets dashboards, and there is no Grafana")
	}
}

// Whatever people put there, chorister's own dashboard and the good ones are there, also after Grafana starts with nothing.
func TestDashboardsAreThereAfterANewStartAndBesideBadOnes(t *testing.T) {
	r := deployStack(t, choristerv1alpha1.ChoClusterSpec{})
	ctx := context.Background()
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
	look := func() map[string]string {
		t.Helper()
		if err := r.reconcileObservability(ctx, cluster, false); err != nil {
			t.Fatal(err)
		}
		files, _ := grafanaFiles(t, r)
		return titlesFor(t, files)
	}
	good := dashboardMap("good", 0, map[string]string{"good.json": `{"uid":"good","title":"Good"}`})
	if err := r.Create(ctx, good); err != nil {
		t.Fatal(err)
	}
	look()
	// What Grafana starts with is all from the cluster, so it doesn't matter what its pod had.
	config := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "grafana-config", Namespace: monitoringNS}}
	for _, obj := range []client.Object{deployment(t, r, "grafana"), config} {
		if err := r.Delete(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	if titles := look(); titles["good"] != "Good" {
		t.Errorf("after a new start Grafana gets %v", titles)
	}

	bad := dashboardMap("bad", 5, map[string]string{"a.json": `{"uid":"chorister-components","title":"Mine"}`, "b.json": `{"uid":"b","title":"components"}`, "c.json": "{"})
	if err := r.Create(ctx, bad); err != nil {
		t.Fatal(err)
	}
	if titles := look(); len(titles) != 2 || titles["good"] != "Good" || titles["chorister-components"] != ownTitle {
		t.Errorf("beside bad ones, Grafana gets %v", titles)
	}
	if c := meta.FindStatusCondition(cluster.Status.Conditions, conditionDashboards); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "LeftOut" ||
		!strings.Contains(c.Message, "a.json in ConfigMap bad has the same uid") || !strings.Contains(c.Message, "b.json in ConfigMap bad has the same title") ||
		!strings.Contains(c.Message, "c.json in ConfigMap bad isn't the JSON") {
		t.Errorf("the condition is %v", c)
	}
}

// Grafana loads no dashboard at all if two have the same title, so one person could take everybody's away.
func TestDashboardThatWouldStopTheOthersIsLeftOut(t *testing.T) {
	own, err := componentsDashboard()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		maps  []corev1.ConfigMap
		want  []string // titles, besides that of chorister
		says  []string
		fresh bool // has no uid of its own
	}{
		"the same title, and the older one stays": {
			maps: []corev1.ConfigMap{*dashboardMap("a-later", 5, map[string]string{"x.json": `{"uid":"b","title":"orders "}`}), *dashboardMap("z-first", 1, map[string]string{"x.json": `{"uid":"a","title":"Orders"}`})},
			want: []string{"Orders"}, says: []string{"x.json in ConfigMap a-later has the same title (orders ) as x.json in ConfigMap z-first"}},
		"the same uid": {
			maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"uid":"a","title":"A"}`, "b.json": `{"uid":"a","title":"B"}`})},
			want: []string{"A"}, says: []string{"b.json in ConfigMap m has the same uid (a) as a.json in ConfigMap m"}},
		"the title of chorister's": {
			maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"uid":"a","title":"Components"}`})},
			says: []string{"has the same title (Components) as the one of chorister"}},
		"the uid of chorister's": {
			maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"uid":"chorister-components","title":"A"}`})},
			says: []string{"has the same uid (chorister-components) as the one of chorister"}},
		"not JSON, beside a good one": {
			maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"uid":`, "b.json": `{"uid":"b","title":"B"}`})},
			want: []string{"B"}, says: []string{"a.json in ConfigMap m isn't the JSON of a dashboard"}},
		"nothing":            {maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `null`})}, says: []string{"has no title"}},
		"no title":           {maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"uid":"a"}`})}, says: []string{"has no title"}},
		"Title isn't title":  {maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"uid":"a","Title":"A"}`})}, says: []string{"has no title"}},
		"a number for title": {maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"title":5}`})}, says: []string{"has a title that isn't a text"}},
		"a bad uid":          {maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"uid":"a b","title":"A"}`})}, says: []string{"has a uid that Grafana doesn't take"}},
		"no file": {maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.yaml": `{"uid":"a","title":"A"}`})},
			says: []string{"ConfigMap m has no file whose name ends with .json"}},
		"too much, and a small one after it": {
			maps: []corev1.ConfigMap{*dashboardMap("big", 0, map[string]string{"a.json": `{"uid":"a","title":"A"}`}), *dashboardMap("big2", 1, map[string]string{"b.json": fmt.Sprintf(`{"uid":"b","title":"B","x":%q}`, strings.Repeat("x", 1<<20-2000))}),
				*dashboardMap("small", 2, map[string]string{"c.json": `{"uid":"c","title":"C"}`})},
			want: []string{"A", "C"}, says: []string{"b.json in ConfigMap big2 doesn't fit"}},
		"no uid": {maps: []corev1.ConfigMap{*dashboardMap("m", 0, map[string]string{"a.json": `{"title":"A","id":12345678901234567890}`})}, want: []string{"A"}, fresh: true},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"components.json": own, "dashboards.yaml": grafanaDashboards}
			added, problems, err := dashboardsOfPeople(c.maps, files)
			if err != nil {
				t.Fatal(err)
			}
			titles := titlesFor(t, files)
			if titles["chorister-components"] != ownTitle {
				t.Error("chorister's own dashboard is gone")
			}
			delete(titles, "chorister-components")
			got := make([]string, 0, len(titles))
			for uid, title := range titles {
				got = append(got, title)
				if uid == "" {
					t.Errorf("%s has no uid, so Grafana makes another at each start", title)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) || added != len(c.want) {
				t.Errorf("Grafana gets %v (%d), want %v", got, added, c.want)
			}
			if len(problems) != len(c.says) {
				t.Fatalf("says %q", problems)
			}
			for i := range c.says {
				if !strings.Contains(problems[i], c.says[i]) {
					t.Errorf("says %q, want %q", problems[i], c.says[i])
				}
			}
			size := 0
			for _, text := range files {
				size += len(text)
			}
			if size > 1<<20 {
				t.Errorf("%d bytes, which Kubernetes doesn't take", size)
			}
			if c.fresh {
				again := map[string]string{"components.json": own, "dashboards.yaml": grafanaDashboards}
				if _, _, err := dashboardsOfPeople(c.maps, again); err != nil || fmt.Sprint(again) != fmt.Sprint(files) {
					t.Error("another uid at the next look")
				}
				if !strings.Contains(fmt.Sprint(files), "12345678901234567890") {
					t.Error("a large number changed")
				}
			}
		})
	}
}

// Otherwise Grafana goes on showing a dashboard whose ConfigMap lost the label, until something else changes.
func TestDashboardChangesAreSeen(t *testing.T) {
	with := dashboardMap("m", 0, nil)
	without := with.DeepCopy()
	without.Labels = nil
	elsewhere := with.DeepCopy()
	elsewhere.Namespace = "bank-pricing"
	for name, c := range map[string]struct{ got, want bool }{
		"made":            {dashboardsChanged.Create(event.CreateEvent{Object: with}), true},
		"deleted":         {dashboardsChanged.Delete(event.DeleteEvent{Object: with}), true},
		"label taken off": {dashboardsChanged.Update(event.UpdateEvent{ObjectOld: with, ObjectNew: without}), true},
		"label put on":    {dashboardsChanged.Update(event.UpdateEvent{ObjectOld: without, ObjectNew: with}), true},
		"another one":     {dashboardsChanged.Update(event.UpdateEvent{ObjectOld: without, ObjectNew: without}), false},
		"in a domain":     {dashboardsChanged.Create(event.CreateEvent{Object: elsewhere}), false},
	} {
		if c.got != c.want {
			t.Errorf("%s: %v", name, c.got)
		}
	}
}
