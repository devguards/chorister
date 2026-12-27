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

package lastbackup

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// A deletion waits for a backup that began after somebody asked for it, and may only be asked for
// if chorister can make one.
func TestOf(t *testing.T) {
	asked := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
	at := func(d time.Duration) *choristerv1alpha1.DatabaseBackup {
		return &choristerv1alpha1.DatabaseBackup{StartedAt: metav1.NewTime(asked.Add(d)), Path: "s3://safe/folder"}
	}
	left := func(app *choristerv1alpha1.ChoApplication) { app.Spec.Domains = nil }
	deleted := func(app *choristerv1alpha1.ChoApplication) {
		app.DeletionTimestamp, app.Finalizers = &metav1.Time{Time: asked}, []string{"x/y"}
	}
	for name, tt := range map[string]struct {
		change            func(app *choristerv1alpha1.ChoApplication)
		backup            *choristerv1alpha1.DatabaseBackup
		noBucket, noDB    bool
		goes, mayBeAsked  bool
		says, neverClaims string
	}{
		"nobody asked, and there is a new one":        {backup: at(time.Minute), mayBeAsked: true, says: "chorister makes it"},
		"nobody asked, without a bucket":              {backup: at(time.Minute), noBucket: true, says: "chorister can't make one", neverClaims: "chorister makes it"},
		"nobody asked, and the ChoDatabase is gone":   {noDB: true, says: "chorister can't make one"},
		"the application is deleted, with an old one": {change: deleted, backup: at(-time.Second), mayBeAsked: true, says: "pay/main: how it is"},
		"the application is deleted, with a new one":  {change: deleted, backup: at(0), goes: true, mayBeAsked: true},
		"without a bucket by now, with a new one":     {change: deleted, backup: at(0), noBucket: true, goes: true, mayBeAsked: true},
		"the domain left, and nobody noted when":      {change: left, backup: at(0), goes: true, mayBeAsked: true},
		"the same, with one older than an hour":       {change: left, backup: at(-31 * time.Minute), mayBeAsked: true, says: "chorister makes it"},
	} {
		t.Run(name, func(t *testing.T) {
			scheme := clientgoscheme.Scheme
			if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "x"},
				Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}}}}
			claim := ownership.ForDomain(app, "pay")
			if tt.change != nil {
				tt.change(app)
			}
			cluster := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "stackgres.io/v1", "kind": "SGCluster", "spec": map[string]any{}}}
			cluster.SetNamespace("shop-pay")
			cluster.SetName("pay-main")
			if !tt.noBucket {
				_ = unstructured.SetNestedSlice(cluster.Object, []any{map[string]any{"sgObjectStorage": "pay-main"}}, "spec", "configurations", "backups")
			}
			objects := []client.Object{cluster, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", Labels: claim.Labels,
				Annotations: map[string]string{ownership.Annotation: claim.Owner}}}}
			if !tt.noDB {
				objects = append(objects, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "shop-pay"},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "shop", Domain: "pay"}, Status: choristerv1alpha1.ChoDatabaseStatus{LastBackup: tt.backup,
						Conditions: []metav1.Condition{{Type: "BackedUp", Message: "how it is"}}}})
			}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
			all, err := Of(context.Background(), c, app, "pay")
			if len(all) != 1 || (err == nil) != tt.goes || (Refusal(err) == nil) != tt.mayBeAsked {
				t.Fatalf("%+v, %v", all, err)
			}
			if err != nil && (!strings.Contains(err.Error(), tt.says) || tt.neverClaims != "" && strings.Contains(err.Error(), tt.neverClaims)) {
				t.Errorf("says %q", err)
			}
			details := map[string]string{}
			Note(details, app, all...)
			if (details["withoutBackup"] == "") != tt.goes || (details["lastBackup"] != "") != (all[0].Backup != nil) {
				t.Errorf("the event says %v", details)
			}
			app.Annotations = map[string]string{choristerv1alpha1.WithoutBackupAnnotation: "pay/main",
				edits.Annotation: edits.Encode(app, []edits.Edit{{User: "dana", What: edits.WithoutBackup + "pay/main", UIDs: []string{string(all[0].UID)}}})}
			details = map[string]string{}
			Note(details, app, all...)
			if older := all[0].Backup != nil; !tt.goes && (!strings.Contains(details["withoutBackup"], "allowed by dana") || strings.Contains(details["withoutBackup"], "lastBackup") != older) {
				t.Errorf("the event with a permission says %v", details)
			}
		})
	}
}

// Somebody deletes the ChoDatabase, and with it goes the status that says of when its last backup is. The SGBackups are there still.
func TestTheBackupsOutliveTheDatabase(t *testing.T) {
	scheme := clientgoscheme.Scheme
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	backup := func(name, uid, cluster, status, start string) client.Object {
		b := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "stackgres.io/v1", "kind": "SGBackup", "spec": map[string]any{"sgCluster": cluster},
			"status": map[string]any{"backupPath": "folder/" + name, "process": map[string]any{"status": status, "timing": map[string]any{"start": start}},
				"sgBackupConfig": map[string]any{"storage": map[string]any{"s3Compatible": map[string]any{"bucket": "safe"}}}}}}
		b.SetNamespace("shop-pay")
		b.SetName(name)
		b.SetLabels(map[string]string{LabelDatabaseUID: uid})
		return b
	}
	promoted := func(status *choristerv1alpha1.ChoApplicationStatus) {
		component := choristerv1alpha1.PromotedComponent{UID: "mine"}
		component.Kind, component.Name = "ChoDatabase", "main"
		// A cache can have the name of the database, and another database has data of its own.
		cache, second := component, component
		cache.Kind, cache.UID, second.Name, second.UID = "ChoCache", "another", "other", "another"
		status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{component, cache, second}}}
	}
	gone := func(status *choristerv1alpha1.ChoApplicationStatus) {
		status.GoneDatabases = []choristerv1alpha1.GoneDatabase{{Database: "ChoDatabase/shop-pay/main", UIDs: []types.UID{"last", "mine"}}}
	}
	// Two more had this name before. Their backups are there too, and as Kubernetes keeps no order in what it lists, neither does the test.
	before := func(at time.Time, uid types.UID) choristerv1alpha1.GoneDatabase {
		return choristerv1alpha1.GoneDatabase{Database: "ChoDatabase/shop-pay/main", At: metav1.NewTime(at), UIDs: []types.UID{uid, "of-" + uid}}
	}
	long, now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	other := choristerv1alpha1.GoneDatabase{Database: "ChoDatabase/shop-pay/other", At: metav1.NewTime(now.Add(time.Hour)), UIDs: []types.UID{"another"}}
	for name, tt := range map[string]struct {
		change func(status *choristerv1alpha1.ChoApplicationStatus)
		of     string // the time of the backup that it names
	}{
		"missing in production": {promoted, "2026-01-02T00:00:00Z"},
		"gone after its time":   {gone, "2026-01-02T00:00:00Z"},
		"missing in production after an earlier one": {func(status *choristerv1alpha1.ChoApplicationStatus) {
			promoted(status)
			status.GoneDatabases = []choristerv1alpha1.GoneDatabase{before(long, "another"), before(now, "mine")}
		}, "2026-01-02T00:00:00Z"},
		"gone after an earlier one": {func(status *choristerv1alpha1.ChoApplicationStatus) {
			status.GoneDatabases = []choristerv1alpha1.GoneDatabase{before(now, "mine"), before(long, "another"), other}
		}, "2026-01-02T00:00:00Z"},
		"without a backup, while an earlier one has some": {func(status *choristerv1alpha1.ChoApplicationStatus) {
			promoted(status)
			status.Promoted["pay"].Resources[0].UID = "without"
			status.GoneDatabases = []choristerv1alpha1.GoneDatabase{before(long, "mine"), before(now, "without")}
		}, ""},
		"gone without a backup, while an earlier one has some": {func(status *choristerv1alpha1.ChoApplicationStatus) {
			status.GoneDatabases = []choristerv1alpha1.GoneDatabase{before(long, "mine"), before(now, "without")}
		}, ""},
		"not on record, as nobody knows it": {func(*choristerv1alpha1.ChoApplicationStatus) {}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "x", DeletionTimestamp: &metav1.Time{Time: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}},
				Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}}}}
			tt.change(&app.Status)
			claim := ownership.ForDomain(app, "pay")
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", Labels: claim.Labels, Annotations: map[string]string{ownership.Annotation: claim.Owner}}},
				&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "shop-pay", UID: "claim", Labels: map[string]string{clusterLabel: "pay-main"}}},
				backup("first", "mine", "pay-main", "Completed", "2026-01-01T00:00:00Z"),
				backup("last", "mine", "pay-main", "Completed", "2026-01-02T00:00:00.5Z"),
				backup("later-in-the-list", "mine", "pay-main", "Completed", "2026-01-01T12:00:00Z"),
				backup("failed", "mine", "pay-main", "Failed", "2026-01-03T00:00:00Z"),
				backup("before", "another", "pay-main", "Completed", "2026-01-04T00:00:00Z"),
				backup("other", "mine", "pay-other", "Completed", "2026-01-05T00:00:00Z"),
			).Build()
			all, err := Of(context.Background(), c, app, "pay")
			if err == nil || len(all) != 1 || all[0].Saved || Refusal(err) == nil {
				t.Fatalf("%+v, %v", all, err)
			}
			details := map[string]string{}
			Note(details, app, all...)
			if tt.of == "" {
				if strings.Contains(err.Error(), "The last complete backup") || details["lastBackup"] != "" {
					t.Errorf("says %q and %v", err, details)
				}
				return
			}
			if !strings.Contains(err.Error(), "The last complete backup of pay/main is of "+tt.of+", in s3://safe/folder/last. What somebody wrote after that is in none. ") ||
				details["lastBackup"] != "pay/main of "+tt.of+" in s3://safe/folder/last" {
				t.Errorf("says %q and %v", err, details)
			}
		})
	}
}
