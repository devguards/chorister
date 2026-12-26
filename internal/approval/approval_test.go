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
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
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
	m.Status.Audited = &choristerv1alpha1.AuditedState{}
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
		membership("m10", "app", "payments", "heidi", "domain-admin", func(m *choristerv1alpha1.ChoDomainMembership) {
			m.Status.Audited.Pending = []string{"{}"}
			m.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "AuditWriteFailed"}}
		}),
		membership("m11", "app", "payments", "ivan", "viewer", nil),
		membership("m12", "app", "payments", "ivan", "domain-admin", func(m *choristerv1alpha1.ChoDomainMembership) { m.Generation = 2 }),
	).Build()

	cases := []struct {
		identity string
		want     []string
		rejects  []string // instead of want, for a rejection
	}{
		// direct domain membership plus org-admin from another domain of the same app
		{"alice", []string{"domain-admin", "org-admin"}, nil},
		{"bob", []string{"viewer"}, nil},
		{"carol", nil, nil}, // expired by timestamp
		{"dave", nil, nil},  // deprovisioned by status
		{"erin", []string{"domain-admin"}, nil},
		{"frank", nil, nil},                                              // being removed
		{"grace", nil, nil},                                              // invalid since the domain turned restricted
		{"heidi", nil, []string{"domain-admin"}},                         // the audit log can't be written
		{"ivan", []string{"viewer"}, []string{"domain-admin", "viewer"}}, // promoted, and not on record yet
		{"mallory", nil, nil},                                            // no membership at all
	}
	pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Namespace: ns},
		Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "app", Domain: "payments"}}
	for _, tc := range cases {
		for _, approves := range []bool{true, false} {
			want := tc.want
			if !approves && tc.rejects != nil {
				want = tc.rejects
			}
			roles, _, err := MembershipRoles(context.Background(), c, pr, tc.identity, approves, now)
			if err != nil {
				t.Fatalf("%s: %v", tc.identity, err)
			}
			slices.Sort(roles)
			if !slices.Equal(roles, want) {
				t.Errorf("%s, approves=%v: got roles %v, want %v", tc.identity, approves, roles, want)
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
	approved := pr("Pending", "alice", "bob")
	vouch.Use([]byte("the key of the tests"))
	approved.Annotations = map[string]string{AskedAnnotation: AskedNote(approved, "alice")}
	approved.Status.Approvals[0].Seal = vouch.Seal(approvalParts(approved, approved.Status.Approvals[0]))
	for _, name := range []string{"Alice", " alice ", "BOB"} {
		if err := CanApprove(approved, name); err == nil {
			t.Errorf("%q is alice, who asked, or bob, who has approved", name)
		}
	}
	if err := CanApprove(approved, "bob"); err == nil {
		t.Error("duplicate approver must be rejected")
	}

	// Somebody can write one in bob's name while the webhooks are off.
	vouch.Use(nil)
	forged := pr("Pending", "alice", "bob")
	if err := CanApprove(forged, "bob"); err == nil {
		t.Error("without the key, nobody can tell whether bob did")
	}
	vouch.Use([]byte("the key of the tests"))
	forged.Annotations = map[string]string{AskedAnnotation: AskedNote(forged, "alice")}
	if err := CanApprove(forged, "bob"); err != nil {
		t.Errorf("an approval without a good seal keeps the real one away: %v", err)
	}
}
