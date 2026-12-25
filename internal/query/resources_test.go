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

package query

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestListDomainResources(t *testing.T) {
	s := newScheme()
	ns := "myproduct-payments"

	compute1 := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: ns},
		Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments", Image: "api:v1"},
	}
	compute2 := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: ns},
		Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments", Image: "worker:v1"},
	}
	db1 := &choristerv1alpha1.ChoDatabase{
		ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: ns},
		Spec:       choristerv1alpha1.ChoDatabaseSpec{Application: "myproduct", Domain: "payments", Engine: "postgres"},
	}

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(compute1, compute2, db1).Build()
	q := NewQuerier(fc)

	resources, err := q.ListDomainResources(context.Background(), ns)
	if err != nil {
		t.Fatalf("ListDomainResources error: %v", err)
	}
	if len(resources.Computes) != 2 {
		t.Fatalf("Expected 2 computes, got %d", len(resources.Computes))
	}
	if len(resources.Databases) != 1 {
		t.Fatalf("Expected 1 database, got %d", len(resources.Databases))
	}
	if resources.TotalCount() != 3 {
		t.Fatalf("Expected total count 3, got %d", resources.TotalCount())
	}
}

func TestListDomainResources_Empty(t *testing.T) {
	s := newScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()
	q := NewQuerier(fc)

	resources, err := q.ListDomainResources(context.Background(), "nonexistent-ns")
	if err != nil {
		t.Fatalf("ListDomainResources error: %v", err)
	}
	if resources.TotalCount() != 0 {
		t.Fatalf("Expected 0 resources, got %d", resources.TotalCount())
	}
}

func TestWaitForCondition(t *testing.T) {
	promotion := func(name, phase string) *choristerv1alpha1.ChoPromotionRequest {
		return &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ControlPlaneNamespace},
			Status: choristerv1alpha1.ChoPromotionRequestStatus{Phase: phase}}
	}
	because := func(name, phase, condition string, status metav1.ConditionStatus, message string) *choristerv1alpha1.ChoPromotionRequest {
		pr := promotion(name, phase)
		pr.Status.Conditions = []metav1.Condition{{Type: "Executing", Status: metav1.ConditionTrue, Message: "Started copying"},
			{Type: condition, Status: status, Message: message}}
		return pr
	}
	awaits := func(name, condition, message string) *choristerv1alpha1.ChoPromotionRequest {
		pr := because(name, "Pending", condition, metav1.ConditionFalse, message)
		pr.Status.Conditions = append(pr.Status.Conditions, metav1.Condition{Type: "Pending", Status: metav1.ConditionTrue, Message: "awaiting required approvals"})
		return pr
	}
	cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "hot", Namespace: "ns"}}
	cache.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Message: "no pod yet"}}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(newScheme()).WithObjects(cache, promotion("done", "Completed"),
		because("failed", "Failed", "Failed", metav1.ConditionTrue, "The sandbox changed after the request, ask again"), promotion("open", "Pending"),
		promotion("new", ""), awaits("asked", "ImagesResolved", "it is known now"),
		awaits("away", "ClusterConnected", "the cluster doesn't answer"), awaits("unlogged", "ChangesRecorded", "the audit log doesn't have it"),
		because("tag", "", "ImagesResolved", metav1.ConditionFalse, "the registry doesn't answer"),
		because("slow", "Executing", choristerv1alpha1.PromotionRolledOut, metav1.ConditionFalse, "ChoCompute/api doesn't run"), &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "x"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Name: "dana"}, Status: choristerv1alpha1.ChoSandboxStatus{Phase: "Ready"}}).Build(), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Name == "secret" {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "choqueues"}, key.Name, errors.New("no access"))
			}
			return c.Get(ctx, key, obj, opts...)
		}})
	for _, tt := range []struct{ kind, name, namespace, condition, want string }{
		{"sandbox", "dana", "", "Ready", ""},
		{"promotion", "done", "", "Completed", ""},
		{"promotion", "done", "", "approved", ""}, // it was, or it would not be there
		{"promotion", "failed", "", "Failed", ""},
		{"promotion", "failed", "", "Completed", "will not be Completed any more: it is Failed: The sandbox changed after the request, ask again"},
		{"promotion", "slow", "", "Completed", "timeout: it is Executing: ChoCompute/api doesn't run"},
		{"promotion", "done", "", "Failed", "it is Completed"},
		{"queue", "secret", "ns", "Ready", "no access"},
		{"compute", "api", "", "Ready", "which namespace"},
		{"wardrobe", "api", "ns", "Ready", "unknown resource type"},
		{"promotion", "open", "", "Completed", "timeout: it is Pending"},
		{"promotion", "asked", "", "Completed", "timeout: it is Pending: awaiting required approvals"},
		{"promotion", "away", "", "Completed", "timeout: it is Pending: the cluster doesn't answer"},
		{"promotion", "unlogged", "", "Completed", "timeout: it is Pending: the audit log doesn't have it"},
		{"promotion", "new", "", "Completed", "timeout: it is new, and chorister hasn't looked at it yet"},
		{"promotion", "tag", "", "Completed", "timeout: nobody can approve it yet: the registry doesn't answer"},
		{"cache", "hot", "ns", "Ready", "timeout: Ready is False: no pod yet"},
		{"cache", "cold", "ns", "Ready", `timeout: chocaches.chorister.dev "cold" not found`},
		{"sandbox", "erin", "", "Ready", `timeout: chosandboxes.chorister.dev "erin" not found`},
	} {
		want, late := strings.CutPrefix(tt.want, "timeout: ")
		limit := time.Minute
		if late {
			limit = 300 * time.Millisecond
		}
		began := time.Now()
		err := NewQuerier(c).WaitForCondition(t.Context(), tt.kind, tt.name, tt.namespace, tt.condition, limit)
		if (err == nil) != (want == "") || err != nil && (!strings.Contains(err.Error(), want) || strings.HasPrefix(err.Error(), "timeout") != late) || time.Since(began) > 10*time.Second {
			t.Errorf("%s %s %s: want %q, got %v after %s", tt.kind, tt.name, tt.condition, tt.want, err, time.Since(began))
		}
	}
}
