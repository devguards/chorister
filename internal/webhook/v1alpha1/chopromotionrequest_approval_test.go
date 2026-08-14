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

package v1alpha1

import (
	"context"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// These are plain go tests (not part of the envtest ginkgo suite): they
// exercise the approval-integrity rules of the ChoPromotionRequest validator
// directly, with the authenticated admission user injected via context.

const approvalTestNS = "cho-system"

func approvalCtx(username string) context.Context {
	return admission.NewContextWithRequest(context.Background(), admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			UserInfo: authenticationv1.UserInfo{Username: username},
		},
	})
}

func approvalValidator(t *testing.T, memberships ...*choristerv1alpha1.ChoDomainMembership) *ChoPromotionRequestCustomValidator {
	t.Helper()
	s := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	b := fake.NewClientBuilder().WithScheme(s)
	for _, m := range memberships {
		b = b.WithObjects(m)
	}
	return &ChoPromotionRequestCustomValidator{Client: b.Build()}
}

func approvalPR(approvals ...choristerv1alpha1.PromotionApproval) *choristerv1alpha1.ChoPromotionRequest {
	return &choristerv1alpha1.ChoPromotionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-1", Namespace: approvalTestNS},
		Spec: choristerv1alpha1.ChoPromotionRequestSpec{
			Application: "myproduct",
			Domain:      "payments",
			Sandbox:     "alice",
			RequestedBy: "requester@chorister.dev",
		},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{
			Phase:     "Pending",
			Approvals: approvals,
		},
	}
}

func approverMembership(identity, role string) *choristerv1alpha1.ChoDomainMembership {
	return &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m-" + identity, Namespace: approvalTestNS},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct",
			Domain:      "payments",
			Identity:    identity,
			Role:        role,
		},
	}
}

func TestApprovalWebhook_AcceptsSelfRecordedApprovalWithMembership(t *testing.T) {
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "domain-admin"))
	oldPR := approvalPR()
	newPR := approvalPR(choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), oldPR, newPR); err != nil {
		t.Fatalf("expected approval to be accepted, got: %v", err)
	}
}

func TestApprovalWebhook_RejectsApprovalNamingAnotherUser(t *testing.T) {
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "domain-admin"))
	oldPR := approvalPR()
	newPR := approvalPR(choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("mallory@chorister.dev"), oldPR, newPR); err == nil {
		t.Fatal("an approval naming a different user than the authenticated caller must be rejected")
	}
}

func TestApprovalWebhook_RejectsRoleWithoutMembership(t *testing.T) {
	// bob holds only developer; the approval claims org-admin.
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "developer"))
	oldPR := approvalPR()
	newPR := approvalPR(choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "org-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), oldPR, newPR); err == nil {
		t.Fatal("a claimed role not granted by any membership must be rejected")
	}
}

func TestApprovalWebhook_RejectsRemovalAndMutation(t *testing.T) {
	existing := choristerv1alpha1.PromotionApproval{
		Approver: "alice@chorister.dev", Role: "org-admin", ApprovedAt: metav1.Now(),
	}
	v := approvalValidator(t)

	// Removal.
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), approvalPR()); err == nil {
		t.Fatal("removing an approval must be rejected")
	}

	// Mutation.
	mutated := existing
	mutated.Role = "viewer"
	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), approvalPR(mutated)); err == nil {
		t.Fatal("mutating an existing approval must be rejected")
	}
}

func TestApprovalWebhook_RejectsDuplicateApprover(t *testing.T) {
	existing := choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	}
	v := approvalValidator(t, approverMembership("bob@chorister.dev", "domain-admin"))
	newPR := approvalPR(existing, choristerv1alpha1.PromotionApproval{
		Approver: "bob@chorister.dev", Role: "domain-admin", ApprovedAt: metav1.Now(),
	})

	if _, err := v.ValidateUpdate(approvalCtx("bob@chorister.dev"), approvalPR(existing), newPR); err == nil {
		t.Fatal("a second approval by the same identity must be rejected")
	}
}

func TestApprovalWebhook_AllowsStatusUpdatesWithoutApprovalChanges(t *testing.T) {
	// The controller updates phase and conditions without touching approvals;
	// those writes must pass without admission-user checks.
	v := approvalValidator(t)
	oldPR := approvalPR()
	newPR := approvalPR()
	newPR.Status.Phase = "Approved"

	if _, err := v.ValidateUpdate(context.Background(), oldPR, newPR); err != nil {
		t.Fatalf("status update without approval changes must be allowed, got: %v", err)
	}
}
