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

package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/report"
)

// The database is archived, and its SGCluster is gone. The condition, the check and the line about the problem have to say the same.
func TestArchivedDatabaseWithoutBackupsIsNotOver(t *testing.T) {
	const state = "Its last backup is of noon. It is archived, and chorister can't make another one: it has no SGCluster"
	for status, over := range map[metav1.ConditionStatus]bool{metav1.ConditionFalse: false, metav1.ConditionTrue: true} {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: web}}}}
		app.Status.DomainNamespaces = map[string]string{web: shop + "-" + web}
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: shop + "-" + web}}
		db.Status.ArchivedAt = &metav1.Time{Time: firstDay}
		db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{StartedAt: metav1.NewTime(firstDay), Path: "s3://safe/x"}
		db.Status.Conditions = []metav1.Condition{{Type: "BackedUp", Status: status, Message: state},
			{Type: "ChangesSaved", Status: metav1.ConditionUnknown, Reason: "NoLastBackup", Message: "It gets no last backup"}}
		mine := ownership.ForDomain(app, web)
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: mine.Namespace, Labels: mine.Labels, Annotations: map[string]string{ownership.Annotation: mine.Owner}}}
		cluster := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(app, db, ns).Build()
		compliance, err := report.ComplianceReport(context.Background(), query.NewQuerier(cluster), nil, app)
		if err != nil {
			t.Fatal(err)
		}
		f := foundIn(chainOf(t, 200, logged(ada, actionApplicationCreated, appShop), logged("chorister", "DatabaseNotBackedUp", appShop, ofDatabase, web+"/main", "state", state)),
			&content{compliance: compliance})
		all := slices.Concat(f.holds, f.ended)
		at := slices.IndexFunc(all, func(f finding) bool { return strings.HasPrefix(f.title, "A database in production had no backups") })
		if at < 0 {
			t.Fatalf("got %v", all)
		}
		text := all[at].markdown()
		if is := strings.Contains(text, "It was over when this was collected"); is != over || !strings.Contains(text, state) {
			t.Errorf("BackedUp is %s: got %s", status, text)
		}
	}
}

// An earlier version made these, so chorister has no record with which it could compare them, and an event about a change of one never comes.
func TestWhatNobodyComparedIsNamed(t *testing.T) {
	log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop))
	ago := func(d time.Duration) metav1.Time { return metav1.NewTime(log.Read.Add(-d)) }
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop, Namespace: "default"}}
	mine := ownership.ForDomain(app, web)
	sandbox := ownership.SandboxNamespace(shop, web, "anna")
	database := func(namespace, name string, status metav1.ConditionStatus, reason string, since, archived time.Duration) *choristerv1alpha1.ChoDatabase {
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, CreationTimestamp: ago(100 * time.Hour)}}
		db.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Message: name + " is left alone."}}
		if status != "" {
			db.Status.Conditions = append(db.Status.Conditions, metav1.Condition{Type: "AsWritten", Status: status, Reason: reason, LastTransitionTime: ago(since)})
		}
		if archived > 0 {
			at := ago(archived)
			db.Status.ArchivedAt = &at
		}
		return db
	}
	compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: mine.Namespace}}
	compute.Status.Conditions = []metav1.Condition{{Type: "AsWritten", Status: metav1.ConditionUnknown, Reason: "NotCompared", LastTransitionTime: ago(time.Hour)}}
	const unknown, notCompared = metav1.ConditionUnknown, "NotCompared"
	young := database(mine.Namespace, "new", "", "", 0, 0)
	young.CreationTimestamp = ago(4 * time.Minute)
	cluster := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(app, compute,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: mine.Namespace, Labels: mine.Labels, Annotations: map[string]string{ownership.Annotation: mine.Owner}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sandbox, Labels: map[string]string{ownership.LabelApplication: shop, ownership.LabelDomain: web, ownership.LabelSandbox: "anna"},
			Annotations: map[string]string{ownership.Annotation: "ChoSandbox/default/anna"}}},
		database(mine.Namespace, "main", unknown, notCompared, 24*time.Hour, 48*time.Hour),
		database(mine.Namespace, "silent", "", "", 0, 48*time.Hour),
		database(mine.Namespace, "just-made", unknown, notCompared, time.Minute, 48*time.Hour),
		database(mine.Namespace, "right", metav1.ConditionTrue, "AsLeft", time.Hour, 48*time.Hour),
		young,
		database(mine.Namespace, "held", "", "", 0, 0),                                // An earlier version made it, and this one changes nothing of it.
		database(mine.Namespace, "to-come", unknown, notCompared, -1000*time.Hour, 0), // Somebody wrote that into its status.
		database(sandbox, "trial", unknown, notCompared, time.Hour, 48*time.Hour),
	).Build()
	doubts := func(cluster client.Client) (lines []string) {
		declared, err := collectDeclared(context.Background(), cluster, app)
		if err != nil {
			t.Fatal(err)
		}
		// As it is in the file.
		data, err := json.Marshal(declared)
		if err != nil {
			t.Fatal(err)
		}
		declared = nil
		if err := json.Unmarshal(data, &declared); err != nil {
			t.Fatal(err)
		}
		for _, one := range foundIn(log, &content{declared: declared}).unknown {
			if strings.HasPrefix(one.title, "Whether somebody changed what chorister made for") {
				lines = append(lines, one.detail)
			}
		}
		return lines
	}
	const so = ". So a change of it can be missing in the audit log and in this summary"
	want := []string{
		"ChoCompute shop-web/api: since " + at(ago(time.Hour).Time) + " chorister can't compare it. It has no complete record of what it made for it, or can't read what is there" + so,
		"ChoDatabase shop-web/held: nothing says that chorister ever compared it" + so + ". What the component says about itself: held is left alone",
		"ChoDatabase shop-web/main, archived since " + at(ago(48*time.Hour).Time) + ": since " + at(ago(24*time.Hour).Time) +
			" chorister can't compare it. It has no complete record of what it made for it, or can't read what is there" + so + ". What the component says about itself: main is left alone",
		"ChoDatabase shop-web/silent, archived since " + at(ago(48*time.Hour).Time) + ": nothing says that chorister ever compared it" + so + ". What the component says about itself: silent is left alone",
		"ChoDatabase shop-web/to-come: chorister can't compare it, and nobody knows since when: its status names " + at(ago(-1000*time.Hour).Time) +
			", which was still to come. It has no complete record of what it made for it, or can't read what is there" + so + ". What the component says about itself: to-come is left alone",
	}
	if got := doubts(cluster); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	cannotRead := interceptor.NewClient(cluster, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, is := list.(*choristerv1alpha1.ChoDatabaseList); is {
			return errors.New("no answer")
		}
		return c.List(ctx, list, opts...)
	}})
	if got := doubts(cannotRead); len(got) != 1 || !strings.HasPrefix(got[0], "namespace shop-web: nobody could read here which components are in it") || !strings.Contains(got[0], "no answer") {
		t.Errorf("got %q", got)
	}
	if f := foundIn(log, &content{declared: &declared{}}); slices.ContainsFunc(f.unknown, func(one finding) bool { return strings.Contains(one.title, "what chorister made for") }) {
		t.Errorf("a bundle of an older version can't say it: %+v", f.unknown)
	}
}
