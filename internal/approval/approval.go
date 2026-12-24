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
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// rolePreference orders membership roles from most to least privileged.
var rolePreference = []string{"org-admin", "domain-admin", "developer", "viewer"}

// StrictCompliance tells whether the policy of an application is standard or
// regulated. Both ask for images with a digest that are scanned, also later.
func StrictCompliance(app *choristerv1alpha1.ChoApplication) bool {
	return app.Spec.Policy.Compliance == "standard" || app.Spec.Policy.Compliance == "regulated"
}

// NeedsSecurityScan tells whether a promotion has to wait for a scan of its images.
func NeedsSecurityScan(app *choristerv1alpha1.ChoApplication) bool {
	return app.Spec.Policy.Promotion.RequireSecurityScan || StrictCompliance(app)
}

// ConditionImagesResolved says whether a request is for images with a digest.
const ConditionImagesResolved = "ImagesResolved"

// ImagesProblem says why it isn't known which images pr is for, or returns "".
func ImagesProblem(pr *choristerv1alpha1.ChoPromotionRequest) string {
	if c := meta.FindStatusCondition(pr.Status.Conditions, ConditionImagesResolved); c != nil && c.Status == metav1.ConditionFalse {
		return c.Message
	}
	return ""
}

// MembershipRoles returns the roles that identity actively holds for the
// application and domain of pr, based on ChoDomainMembership resources in its namespace.
// An org-admin membership counts for every domain of its application. Expired,
// deprovisioned, invalid or deleted memberships never grant a role.
// For an approval the audit log must have the latest change of the membership. A rejection
// opens nothing, so it doesn't wait for that.
func MembershipRoles(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity string, approves bool, now time.Time) ([]string, error) {
	memberships, err := readableMemberships(ctx, c, pr.Namespace)
	if err != nil {
		return nil, fmt.Errorf("list ChoDomainMemberships: %w", err)
	}

	var roles []string
	for _, m := range memberships {
		if m.Spec.Application != pr.Spec.Application || m.Spec.Identity != identity {
			continue
		}
		if m.Spec.Domain != pr.Spec.Domain && m.Spec.Role != "org-admin" {
			continue
		}
		if !m.DeletionTimestamp.IsZero() || approves && !m.Status.Audited.Covers(m.Generation) {
			continue
		}
		if ready := meta.FindStatusCondition(m.Status.Conditions, "Ready"); ready != nil && ready.Status == metav1.ConditionFalse {
			waits := ready.Reason == choristerv1alpha1.ReasonAuditWriteFailed || ready.Reason == choristerv1alpha1.ReasonWaitingForAuditLog
			if approves || !waits {
				continue
			}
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

// readableMemberships returns the memberships in namespace. A member may only read
// their own ones, by name, and not list them. So who may not list asks Kubernetes for
// the names.
func readableMemberships(ctx context.Context, c client.Client, namespace string) ([]choristerv1alpha1.ChoDomainMembership, error) {
	list := &choristerv1alpha1.ChoDomainMembershipList{}
	err := c.List(ctx, list, client.InNamespace(namespace))
	if !apierrors.IsForbidden(err) {
		return list.Items, err
	}
	review := &authorizationv1.SelfSubjectRulesReview{Spec: authorizationv1.SelfSubjectRulesReviewSpec{Namespace: namespace}}
	if reviewErr := c.Create(ctx, review); reviewErr != nil {
		return nil, errors.Join(err, reviewErr)
	}
	var own []choristerv1alpha1.ChoDomainMembership
	for _, rule := range review.Status.ResourceRules {
		if !slices.Contains(rule.Resources, "chodomainmemberships") || !slices.Contains(rule.Verbs, "get") {
			continue
		}
		for _, name := range rule.ResourceNames {
			m := choristerv1alpha1.ChoDomainMembership{}
			if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &m); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return nil, err
			}
			own = append(own, m)
		}
	}
	return own, nil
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
// be pending and say what it covers, the approver must not be the requester
// (separation of duties), and each identity may approve at most once.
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
	if problem := ImagesProblem(pr); pr.Status.Content == nil && problem != "" {
		return fmt.Errorf("promotion request %q: %s", pr.Name, problem)
	}
	if pr.Status.Content == nil {
		return fmt.Errorf("the controller has not recorded yet what promotion request %q covers, try again in a moment", pr.Name)
	}
	return nil
}

// Approve adds the approval of identity to pr, for the caller to save, and
// returns the role it was given in: of those that identity holds, the most
// privileged one that counts. Approvers needn't be able to read the application.
// If this one can't, the webhook, which can, has to judge the role.
func Approve(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity string, now time.Time) (string, error) {
	if err := CanApprove(pr, identity); err != nil {
		return "", err
	}
	roles, err := MembershipRoles(ctx, c, pr, identity, true, now)
	if err != nil {
		return "", err
	}
	if len(roles) == 0 {
		return "", fmt.Errorf("%q has no active ChoDomainMembership for application %q domain %q that the audit log knows, and approval rights come from memberships",
			identity, pr.Spec.Application, pr.Spec.Domain)
	}
	role, err := countedRole(ctx, c, pr, identity, roles)
	if err != nil {
		return "", err
	}
	pr.Status.Approvals = append(pr.Status.Approvals, choristerv1alpha1.PromotionApproval{
		Approver: identity, Role: role, ApprovedAt: metav1.NewTime(now),
	})
	return role, nil
}

// countedRole returns the most privileged of roles that counts for pr, as far as the
// caller may know that.
func countedRole(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity string, roles []string) (string, error) {
	allowed, err := AllowedRoles(ctx, c, pr)
	if apierrors.IsForbidden(err) {
		allowed = roles
	} else if err != nil {
		return "", err
	}
	role := PickRole(slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return !HasRole(allowed, r) }))
	if role == "" {
		return "", NotCounted(pr, identity, roles, allowed)
	}
	return role, nil
}

// AllowedRoles returns the roles whose approvals and rejections count for pr, from the
// promotion policy of its application.
func AllowedRoles(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest) ([]string, error) {
	app, err := applicationOf(ctx, c, pr)
	if err != nil {
		return nil, err
	}
	return app.Spec.Policy.Promotion.AllowedRoles, nil
}

func applicationOf(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest) (*choristerv1alpha1.ChoApplication, error) {
	app := &choristerv1alpha1.ChoApplication{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); err != nil {
		return nil, fmt.Errorf("read which roles may approve from ChoApplication %q: %w", pr.Spec.Application, err)
	}
	return app, nil
}

// NotCounted is the error for a decision on pr by somebody whose roles the policy
// doesn't count.
func NotCounted(pr *choristerv1alpha1.ChoPromotionRequest, identity string, roles, allowed []string) error {
	return fmt.Errorf("a decision by %q (%s) does not count: application %q only counts approvals and rejections by %s",
		identity, strings.Join(roles, ", "), pr.Spec.Application, strings.Join(allowed, ", "))
}

// Reject marks pr as rejected by identity, for the caller to save. It asks for
// the same membership and role as an approval, except from requesters, who may
// withdraw their own request. via says which tool was used.
func Reject(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, identity, via string, now time.Time) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	rejection := &choristerv1alpha1.PromotionRejection{RejectedBy: identity, RejectedAt: metav1.NewTime(now)}
	message := fmt.Sprintf("Withdrawn by the requester %s via %s", identity, via)
	if identity != pr.Spec.RequestedBy {
		roles, err := MembershipRoles(ctx, c, pr, identity, false, now)
		if err != nil {
			return err
		}
		if len(roles) == 0 {
			return noMembership(pr, rejection)
		}
		if rejection.Role, err = countedRole(ctx, c, pr, identity, roles); err != nil {
			return err
		}
		message = fmt.Sprintf("Rejected by %s via %s", identity, via)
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

// CheckRejection checks, with everything it needs from c, that the pending request pr
// may be rejected like this.
func CheckRejection(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, rejection *choristerv1alpha1.PromotionRejection, now time.Time) error {
	if err := checkPending(pr); err != nil {
		return err
	}
	if rejection.Role == "" && rejection.RejectedBy == pr.Spec.RequestedBy {
		return nil
	}
	roles, err := MembershipRoles(ctx, c, pr, rejection.RejectedBy, false, now)
	if err != nil {
		return err
	}
	if !HasRole(roles, rejection.Role) {
		return noMembership(pr, rejection)
	}
	allowed, err := AllowedRoles(ctx, c, pr)
	if err != nil {
		return err
	}
	if !HasRole(allowed, rejection.Role) {
		return NotCounted(pr, rejection.RejectedBy, []string{rejection.Role}, allowed)
	}
	return nil
}

func noMembership(pr *choristerv1alpha1.ChoPromotionRequest, rejection *choristerv1alpha1.PromotionRejection) error {
	return fmt.Errorf("rejecting needs an active ChoDomainMembership, and %q has none for application %q domain %q (claimed role %q)",
		rejection.RejectedBy, pr.Spec.Application, pr.Spec.Domain, rejection.Role)
}

func checkPending(pr *choristerv1alpha1.ChoPromotionRequest) error {
	if pr.Status.Phase != "" && pr.Status.Phase != choristerv1alpha1.PromotionPending {
		return fmt.Errorf("promotion request %q is in phase %q, not Pending", pr.Name, pr.Status.Phase)
	}
	return nil
}
