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
	"strings"
	"testing"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestListSandboxesByDomain(t *testing.T) {
	s := newScheme()
	sb1 := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "default", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice", Owner: "alice@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Phase: "Active", Namespace: "myproduct-payments-sbx-alice"},
	}
	sb2 := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-bob", Namespace: "default", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "bob", Owner: "bob@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Phase: "Active", Namespace: "myproduct-payments-sbx-bob"},
	}
	sb3 := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-auth-carol", Namespace: "default", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "auth", Name: "carol", Owner: "carol@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Phase: "Active"},
	}

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(sb1, sb2, sb3).Build()
	q := NewQuerier(fc)

	results, err := q.ListSandboxesByDomain(context.Background(), "myproduct", "payments")
	if err != nil {
		t.Fatalf("ListSandboxesByDomain error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("Expected 2 sandboxes for payments, got %d", len(results))
	}
}

func TestListSandboxesByDomain_IdleWarning(t *testing.T) {
	s := newScheme()
	sb := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-stale", Namespace: "default", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "stale", Owner: "dev@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Phase: "Active", Conditions: []metav1.Condition{{Type: "IdleWarning", Status: metav1.ConditionTrue}}},
	}

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(sb).Build()
	q := NewQuerier(fc)

	results, err := q.ListSandboxesByDomain(context.Background(), "myproduct", "payments")
	if err != nil {
		t.Fatalf("ListSandboxesByDomain error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("Expected 1 sandbox, got %d", len(results))
	}
	if !results[0].IdleWarning {
		t.Error("Expected idle warning for stale sandbox")
	}
}

func TestGetSandbox(t *testing.T) {
	s := newScheme()
	sb := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "default", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice", Owner: "alice@co.com"},
		Status: choristerv1alpha1.ChoSandboxStatus{
			Phase:                "Active",
			Namespace:            "myproduct-payments-sbx-alice",
			EstimatedMonthlyCost: "12.50",
			Conditions: []metav1.Condition{
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "AllResourcesReady"},
			},
		},
	}

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(sb).Build()
	q := NewQuerier(fc)

	detail, err := q.GetSandbox(context.Background(), "myproduct", "payments", "alice")
	if err != nil {
		t.Fatalf("GetSandbox error: %v", err)
	}
	if detail.Name != "alice" {
		t.Errorf("Expected name 'alice', got %q", detail.Name)
	}
	if detail.EstimatedMonthlyCost != "12.50" {
		t.Errorf("Expected cost '12.50', got %q", detail.EstimatedMonthlyCost)
	}
	if len(detail.Conditions) != 1 {
		t.Errorf("Expected 1 condition, got %d", len(detail.Conditions))
	}
}

func TestGetSandbox_NotFound(t *testing.T) {
	s := newScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()
	q := NewQuerier(fc)

	_, err := q.GetSandbox(context.Background(), "myproduct", "payments", "nonexistent")
	if err == nil {
		t.Fatal("Expected error for nonexistent sandbox")
	}
}

// A member may read their own sandboxes one by one, and list none.
func TestSandboxesOfAMember(t *testing.T) {
	named := func(name string) *choristerv1alpha1.ChoSandbox {
		return &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ControlPlaneNamespace},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "a", Domain: "d", Name: name}}
	}
	may, comesAfter := []string{"mine", "gone"}, 0 // so many questions
	c := fake.NewClientBuilder().WithScheme(newScheme()).WithObjects(named("mine"), named("theirs")).WithInterceptorFuncs(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "chosandboxes"}, "", nil)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			if _, ok := obj.(*authorizationv1.SelfSubjectRulesReview); !ok {
				return c.Create(ctx, obj)
			}
			if comesAfter--; comesAfter == 0 {
				may = []string{"mine"}
			}
			obj.(*authorizationv1.SelfSubjectRulesReview).Status.ResourceRules = []authorizationv1.ResourceRule{
				{Verbs: []string{"get"}, Resources: []string{"chodomainmemberships"}, ResourceNames: []string{"theirs"}},
				{Verbs: []string{"get"}, Resources: []string{"chosandboxes"}, ResourceNames: may},
			}
			return nil
		},
	}).Build()
	got, err := NewQuerier(c).ListAllSandboxes(context.Background(), "")
	if err != nil || len(got) != 1 || got[0].Name != "mine" {
		t.Errorf("got %v, %v", got, err)
	}
	// Also where the application isn't in the namespace of chorister, if they say which one it is.
	theirs := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "team"}, Status: choristerv1alpha1.ChoSandboxStatus{Phase: "Active"}}
	if err := c.Create(context.Background(), theirs); err != nil {
		t.Fatal(err)
	}
	if err := NewQuerier(c).WaitForCondition(context.Background(), "sandbox", "mine", "team", "Active", time.Second); err != nil {
		t.Errorf("waiting for the own sandbox: %v", err)
	}
	// Right after it was made, the rights to it aren't there yet.
	defer func(before time.Duration) { rightsCome = before }(rightsCome)
	may, comesAfter = nil, 3
	if err := NewQuerier(c).WaitForCondition(context.Background(), "sandbox", "mine", "team", "Active", time.Minute); err != nil {
		t.Errorf("waiting for a sandbox right after it was made: %v", err)
	}
	if one, err := NewQuerier(c).FindSandbox(context.Background(), "a", "", "mine"); err != nil || one.Name != "mine" {
		t.Errorf("found %v, %v", one, err)
	}
	if _, err := NewQuerier(c).FindSandbox(context.Background(), "b", "", "mine"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("the sandbox of another application: %v", err)
	}
	rightsCome = 0
	if err := NewQuerier(c).WaitForCondition(context.Background(), "sandbox", "mien", "", "Active", time.Minute); err == nil ||
		!strings.Contains(err.Error(), `"mien" not found`) || strings.Contains(err.Error(), "timeout") {
		t.Errorf("a name that is wrong should end the wait: %v", err)
	}
	may = nil
	if err := NewQuerier(c).WaitForCondition(context.Background(), "sandbox", "mine", "", "Active", time.Minute); err == nil ||
		!strings.Contains(err.Error(), "name the namespace") {
		t.Errorf("a refusal says what may help: %v", err)
	}
	if _, err := NewQuerier(c).ListAllSandboxes(context.Background(), ""); !apierrors.IsForbidden(err) {
		t.Errorf("no sandbox to read isn't the same as none: %v", err)
	}
}
