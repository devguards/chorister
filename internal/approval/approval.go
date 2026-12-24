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

// Package approval centralizes the rules for who may approve a
// ChoPromotionRequest. Identity is never taken from user input: callers pass
// the authenticated username (SelfSubjectReview in the CLI and web, admission
// UserInfo in the webhook), and the approver's role is derived from their own
// ChoDomainMembership resources rather than a claimed value.
package approval

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// rolePreference orders membership roles from most to least privileged.
var rolePreference = []string{"org-admin", "domain-admin", "developer", "viewer"}

// MembershipRoles returns the roles that identity actively holds for the given
// application and domain, based on ChoDomainMembership resources in namespace.
// An org-admin membership counts for every domain of its application. Expired,
// deprovisioned, invalid or deleted memberships never grant a role.
func MembershipRoles(ctx context.Context, c client.Client, namespace, application, domain, identity string, now time.Time) ([]string, error) {
	list := &choristerv1alpha1.ChoDomainMembershipList{}
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list ChoDomainMemberships: %w", err)
	}

	var roles []string
	for _, m := range list.Items {
		if m.Spec.Application != application || m.Spec.Identity != identity {
			continue
		}
		if m.Spec.Domain != domain && m.Spec.Role != "org-admin" {
			continue
		}
		if !m.DeletionTimestamp.IsZero() || meta.IsStatusConditionFalse(m.Status.Conditions, "Ready") {
			continue
		}
		if m.Status.Phase == "Expired" || m.Status.Phase == "Deprovisioned" {
			continue
		}
		if m.Spec.ExpiresAt != nil && m.Spec.ExpiresAt.Time.Before(now) {
			continue
		}
		roles = append(roles, m.Spec.Role)
	}
	return roles, nil
}

// PickRole returns the most privileged role in roles, or "" when roles is empty.
func PickRole(roles []string) string {
	for _, preferred := range rolePreference {
		for _, r := range roles {
			if r == preferred {
				return preferred
			}
		}
	}
	if len(roles) > 0 {
		return roles[0]
	}
	return ""
}

// HasRole reports whether role is present in roles.
func HasRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// CanApprove checks the identity-independent approval rules: the request must
// be pending, the approver must not be the requester (separation of duties),
// and each identity may approve at most once.
func CanApprove(pr *choristerv1alpha1.ChoPromotionRequest, approver string) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	if pr.Spec.RequestedBy == approver {
		return fmt.Errorf("requester %q cannot approve their own promotion request", approver)
	}
	for _, a := range pr.Status.Approvals {
		if a.Approver == approver {
			return fmt.Errorf("%q has already approved this promotion request", approver)
		}
	}
	return nil
}

// Reject marks pr as rejected by identity, for the caller to save. It asks for
// the same membership as an approval, except from requesters, who may withdraw
// their own request. via says which tool was used.
func Reject(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity, via string, now time.Time) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	roles, err := MembershipRoles(ctx, c, pr.Namespace, pr.Spec.Application, pr.Spec.Domain, identity, now)
	if err != nil {
		return err
	}
	rejection := &choristerv1alpha1.PromotionRejection{RejectedBy: identity, RejectedAt: metav1.NewTime(now)}
	message := fmt.Sprintf("Withdrawn by the requester %s via %s", identity, via)
	if identity != pr.Spec.RequestedBy {
		rejection.Role = PickRole(roles)
		message = fmt.Sprintf("Rejected by %s via %s", identity, via)
	}
	if err := CheckRejection(pr, rejection, roles); err != nil {
		return err
	}
	pr.Status.Phase = choristerv1alpha1.PromotionRejected
	pr.Status.Rejection = rejection
	meta.SetStatusCondition(&pr.Status.Conditions, metav1.Condition{
		Type:               choristerv1alpha1.PromotionRejected,
		Status:             metav1.ConditionTrue,
		Reason:             "ManuallyRejected",
		Message:            message,
		ObservedGeneration: pr.Generation,
	})
	return nil
}

// CheckRejection checks that rejection may be recorded on the pending request
// pr by someone who holds roles.
func CheckRejection(pr *choristerv1alpha1.ChoPromotionRequest, rejection *choristerv1alpha1.PromotionRejection, roles []string) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	if rejection.Role == "" && rejection.RejectedBy == pr.Spec.RequestedBy {
		return nil
	}
	if !HasRole(roles, rejection.Role) {
		return fmt.Errorf("rejecting needs an active ChoDomainMembership, and %q has none for application %q domain %q (claimed role %q)",
			rejection.RejectedBy, pr.Spec.Application, pr.Spec.Domain, rejection.Role)
	}
	return nil
}

func checkPending(pr *choristerv1alpha1.ChoPromotionRequest) error {
	if pr.Status.Phase != "" && pr.Status.Phase != choristerv1alpha1.PromotionPending {
		return fmt.Errorf("promotion request %q is in phase %q, not Pending", pr.Name, pr.Status.Phase)
	}
	return nil
}
