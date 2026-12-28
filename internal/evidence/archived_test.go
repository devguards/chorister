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
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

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
