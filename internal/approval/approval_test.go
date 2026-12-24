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

package approval

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

const ns = "cho-system"

func membership(name, app, domain, identity, role string, mutate func(*choristerv1alpha1.ChoDomainMembership)) *choristerv1alpha1.ChoDomainMembership {
	m := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: app,
			Domain:      domain,
			Identity:    identity,
			Role:        role,
		},
	}
	if mutate != nil {
		mutate(m)
	}
	return m
}

func newClient(t *testing.T, objs ...*choristerv1alpha1.ChoDomainMembership) *fake.ClientBuilder {
	t.Helper()
	s := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	b := fake.NewClientBuilder().WithScheme(s)
	for _, o := range objs {
		b = b.WithObjects(o)
	}
	return b
}

func TestMembershipRoles(t *testing.T) {
	now := time.Now()
	expired := metav1.NewTime(now.Add(-time.Hour))
	future := metav1.NewTime(now.Add(time.Hour))

	c := newClient(t,
		membership("m1", "app", "payments", "alice", "domain-admin", nil),
		membership("m2", "app", "orders", "alice", "developer", nil),
		membership("m3", "app", "orders", "alice", "org-admin", nil),
		membership("m4", "app", "payments", "bob", "viewer", nil),
		membership("m5", "app", "payments", "carol", "domain-admin", func(m *choristerv1alpha1.ChoDomainMembership) {
			m.Spec.ExpiresAt = &expired
		}),
		membership("m6", "app", "payments", "dave", "domain-admin", func(m *choristerv1alpha1.ChoDomainMembership) {
			m.Status.Phase = "Deprovisioned"
		}),
		membership("m7", "app", "payments", "erin", "domain-admin", func(m *choristerv1alpha1.ChoDomainMembership) {
			m.Spec.ExpiresAt = &future
		}),
		membership("m8", "app", "payments", "frank", "domain-admin", func(m *choristerv1alpha1.ChoDomainMembership) {
			m.DeletionTimestamp, m.Finalizers = &expired, []string{"chorister.dev/membership-access"}
		}),
		membership("m9", "app", "payments", "grace", "domain-admin", func(m *choristerv1alpha1.ChoDomainMembership) {
			m.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "ExpiryRequired"}}
		}),
	).Build()

	cases := []struct {
		identity string
		want     []string
	}{
		// direct domain membership plus org-admin from another domain of the same app
		{"alice", []string{"domain-admin", "org-admin"}},
		{"bob", []string{"viewer"}},
		{"carol", nil}, // expired by timestamp
		{"dave", nil},  // deprovisioned by status
		{"erin", []string{"domain-admin"}},
		{"frank", nil},   // being removed
		{"grace", nil},   // invalid since the domain turned restricted
		{"mallory", nil}, // no membership at all
	}
	for _, tc := range cases {
		roles, err := MembershipRoles(context.Background(), c, ns, "app", "payments", tc.identity, now)
		if err != nil {
			t.Fatalf("%s: %v", tc.identity, err)
		}
		if len(roles) != len(tc.want) {
			t.Errorf("%s: got roles %v, want %v", tc.identity, roles, tc.want)
			continue
		}
		for _, w := range tc.want {
			if !HasRole(roles, w) {
				t.Errorf("%s: missing role %q in %v", tc.identity, w, roles)
			}
		}
	}
}

func TestPickRolePrefersMostPrivileged(t *testing.T) {
	if got := PickRole([]string{"viewer", "org-admin", "developer"}); got != "org-admin" {
		t.Errorf("PickRole = %q, want org-admin", got)
	}
	if got := PickRole([]string{"developer"}); got != "developer" {
		t.Errorf("PickRole = %q, want developer", got)
	}
	if got := PickRole(nil); got != "" {
		t.Errorf("PickRole(nil) = %q, want empty", got)
	}
}

func TestCanApprove(t *testing.T) {
	pr := func(phase, requestedBy string, approvers ...string) *choristerv1alpha1.ChoPromotionRequest {
		p := &choristerv1alpha1.ChoPromotionRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "pr", Namespace: ns},
			Spec:       choristerv1alpha1.ChoPromotionRequestSpec{RequestedBy: requestedBy},
			Status:     choristerv1alpha1.ChoPromotionRequestStatus{Phase: phase, Content: &choristerv1alpha1.PromotionContent{}},
		}
		for _, a := range approvers {
			p.Status.Approvals = append(p.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: a})
		}
		return p
	}

	if err := CanApprove(pr("Pending", "alice"), "bob"); err != nil {
		t.Errorf("pending, distinct approver: unexpected error %v", err)
	}
	if err := CanApprove(pr("", "alice"), "bob"); err != nil {
		t.Errorf("empty phase counts as pending: unexpected error %v", err)
	}
	if err := CanApprove(pr("Completed", "alice"), "bob"); err == nil {
		t.Error("completed request must not accept approvals")
	}
	if err := CanApprove(pr("Pending", "alice"), "alice"); err == nil {
		t.Error("requester must not approve their own request")
	}
	if err := CanApprove(pr("Pending", "alice", "bob"), "bob"); err == nil {
		t.Error("duplicate approver must be rejected")
	}
}
