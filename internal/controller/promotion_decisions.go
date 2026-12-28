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

package controller

import (
	"context"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

const (
	factRejected = "rejected"
	// conditionDecisionsAdmitted is there, and False, once a decision was in a request
	// that the webhooks had not admitted.
	conditionDecisionsAdmitted = "DecisionsAdmitted"
	reasonNotAdmitted          = "NotAdmitted"
	// conditionDecisionsOfThisVersion is there, and False, while a decision is in a request that names a later
	// version of chorister. It stays there for that one, and doesn't count.
	conditionDecisionsOfThisVersion = "DecisionsOfThisVersion"
	reasonOfLaterVersion            = "OfLaterVersion"
	// conditionApprovalsStand is there, and False, once an approval ended because the approver
	// lost the role, until there are enough others.
	conditionApprovalsStand = "ApprovalsStand"
	reasonApproverLostRole  = "ApproverLostRole"
	// factEnded marks an approval that ended, with the time it was given at. Its seal stays
	// good, so without this somebody could put it back.
	factEnded = "ended="
	putBack   = "it had ended before, and chorister does not bring back one that ended"
)

// refuseUnsealed takes out of the status of pr what looks like a decision of a person but was
// never admitted by the webhook, and returns events about it for the caller to record with
// that. The person named may know nothing of it, and could not decide themselves while it is
// there. It leaves alone what the log had before the promotion was over: nothing depends on
// it anymore, and the key may have been replaced since.
func refuseUnsealed(pr *choristerv1alpha1.ChoPromotionRequest, known []string) []audit.Event {
	over := isTerminalPromotion(pr) || isCopied(pr)
	var events []audit.Event
	var refused []string
	refuse := func(action, what, who, role string, at metav1.Time, reason string) {
		when := at.UTC().Format(time.RFC3339)
		events = append(events, newAuditEvent(pr, action, auditActorUnknown, auditResultFailure, contentDetails(pr, map[string]string{
			"named": who, "role": role, "at": when, "reason": reason, actorUnknownDetail: actorNotSeenReason,
		}), who, role, when))
		refused = append(refused, redact.Sprintf("%s in the name of %s (%s) at %s, because %s", what, who, role, when, reason))
	}
	var later []string
	pr.Status.Approvals = slices.DeleteFunc(pr.Status.Approvals, func(a choristerv1alpha1.PromotionApproval) bool {
		if !over && approval.OfLater(pr, a) {
			later = append(later, redact.Sprintf("an approval in the name of %s (%s), because %s", a.Approver, a.Role, approval.WhyUnsealed(pr, a)))
			return false
		}
		reason := approval.WhyUnsealed(pr, a)
		if slices.Contains(known, endedFact(a)) {
			reason = putBack
		} else if approval.Sealed(pr, a) || over && slices.Contains(known, "approval="+a.Approver) {
			return false
		}
		refuse("PromotionApprovalRefused", "an approval", a.Approver, a.Role, a.ApprovedAt, reason)
		return true
	})
	rejected, forged := pr.Status.Phase == choristerv1alpha1.PromotionRejected, false
	if rejected && !slices.Contains(known, factRejected) && approval.RejectionOfLater(pr) {
		later = append(later, redact.Sprintf("a rejection in the name of %s, because %s", pr.Status.Rejection.RejectedBy, approval.WhyRejectionUnsealed(pr)))
	} else if r := pr.Status.Rejection; !slices.Contains(known, factRejected) && (r != nil && !approval.RejectionSealed(pr) || r == nil && rejected) {
		notAdmitted := approval.WhyRejectionUnsealed(pr)
		if r == nil {
			r = &choristerv1alpha1.PromotionRejection{RejectedBy: "nobody", RejectedAt: metav1.Now()}
		}
		forged = true
		refuse("PromotionRejectionRefused", "a rejection", r.RejectedBy, r.Role, r.RejectedAt, notAdmitted)
		pr.Status.Rejection = nil
		meta.RemoveStatusCondition(&pr.Status.Conditions, choristerv1alpha1.PromotionRejected)
	}
	if len(later) > 0 {
		setCondition(&pr.Status.Conditions, metav1.Condition{Type: conditionDecisionsOfThisVersion, Status: metav1.ConditionFalse, Reason: reasonOfLaterVersion, ObservedGeneration: pr.Generation,
			Message: "Not counted here, and still in the request: " + redact.Join(later, "; ") + ". " + approval.Later})
	} else {
		meta.RemoveStatusCondition(&pr.Status.Conditions, conditionDecisionsOfThisVersion)
	}
	if len(refused) == 0 {
		return nil
	}
	message := "Not counted and taken out: " + redact.Join(refused, "; ")
	setCondition(&pr.Status.Conditions, metav1.Condition{
		Type: conditionDecisionsAdmitted, Status: metav1.ConditionFalse, Reason: reasonNotAdmitted, Message: message, ObservedGeneration: pr.Generation,
	})
	if rejected && forged {
		// What state it was in before isn't known.
		message := "The rejection in the request is none, see condition " + conditionDecisionsAdmitted + ", ask again"
		pr.Status.Phase = choristerv1alpha1.PromotionFailed
		setCondition(&pr.Status.Conditions, metav1.Condition{
			Type: choristerv1alpha1.PromotionFailed, Status: metav1.ConditionTrue, Reason: "RejectionRefused", Message: message, ObservedGeneration: pr.Generation,
		})
		events = append(events, newAuditEvent(pr, "PromotionFailed", auditActorController, auditResultFailure,
			contentDetails(pr, map[string]string{"sandbox": pr.Spec.Sandbox, "reason": "RejectionRefused", "message": message})))
	}
	return events
}

func endedFact(a choristerv1alpha1.PromotionApproval) string {
	return factEnded + a.Approver + " " + a.ApprovedAt.UTC().Format(time.RFC3339)
}

// endLostApprovals takes out the approvals of pr whose approver doesn't have the role
// anymore, and returns events about them. They can approve again once they have it again.
// What was carried out was approved then, so nothing ends after that.
func endLostApprovals(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest) (facts []string, events []audit.Event, err error) {
	if isTerminalPromotion(pr) || isCopied(pr) || !pr.DeletionTimestamp.IsZero() {
		return nil, nil, nil
	}
	var left []choristerv1alpha1.PromotionApproval
	var lost []string
	for _, a := range pr.Status.Approvals {
		if approval.OfLater(pr, a) {
			left = append(left, a)
			continue
		}
		standing, err := approval.StandingOf(ctx, c, pr, a, time.Now())
		if err != nil {
			return nil, nil, err
		}
		if standing.Lost != "" { // The cache can be older than the approval, and what ended doesn't come back.
			if standing, err = approval.StandingOf(ctx, liveReader{c}, pr, a, time.Now()); err != nil {
				return nil, nil, err
			}
		}
		if standing.Lost == "" {
			left = append(left, a)
			continue
		}
		at := a.ApprovedAt.UTC().Format(time.RFC3339)
		facts = append(facts, endedFact(a))
		events = append(events, newAuditEvent(pr, "PromotionApprovalEnded", auditActorController, auditResultSuccess, contentDetails(pr, map[string]string{
			"named": a.Approver, "role": a.Role, "approvedAt": at, "reason": standing.Lost,
		}), a.Approver, at))
		lost = append(lost, redact.Sprintf("the approval that %s gave as %s at %s, because %s", a.Approver, a.Role, at, standing.LostTold))
	}
	if len(lost) == 0 {
		return nil, nil, nil
	}
	pr.Status.Approvals = left
	message := "Doesn't count anymore: " + redact.Join(lost, "; ")
	if before := meta.FindStatusCondition(pr.Status.Conditions, conditionApprovalsStand); before != nil {
		message = before.Message + "; " + redact.Join(lost, "; ")
	}
	setCondition(&pr.Status.Conditions, metav1.Condition{
		Type: conditionApprovalsStand, Status: metav1.ConditionFalse, Reason: reasonApproverLostRole, Message: message, ObservedGeneration: pr.Generation,
	})
	return facts, events, nil
}

// requestsOfMember returns the requests that a membership may have an approval for.
func (r *ChoPromotionRequestReconciler) requestsOfMember(ctx context.Context, obj client.Object) []reconcile.Request {
	m := obj.(*choristerv1alpha1.ChoDomainMembership)
	return r.openRequests(ctx, func(pr *choristerv1alpha1.ChoPromotionRequest) bool {
		return pr.Namespace == m.Namespace && pr.Spec.Application == m.Spec.Application &&
			slices.ContainsFunc(pr.Status.Approvals, func(a choristerv1alpha1.PromotionApproval) bool { return a.Approver == m.Spec.Identity })
	})
}

// requestsOfApplication returns those that a change of any application can put an end to: it can open a way
// for a domain of another one. Nobody should approve a request in vain.
func (r *ChoPromotionRequestReconciler) requestsOfApplication(ctx context.Context, _ client.Object) []reconcile.Request {
	return r.openRequests(ctx, func(*choristerv1alpha1.ChoPromotionRequest) bool { return true })
}

// requestsOfSandbox returns those that a change of o puts an end to, because o is in their sandbox: what somebody approves
// then can't be promoted. One that has begun isn't among them.
func (r *ChoPromotionRequestReconciler) requestsOfSandbox(ctx context.Context, o client.Object) []reconcile.Request {
	return r.openRequests(ctx, func(pr *choristerv1alpha1.ChoPromotionRequest) bool {
		return pr.Status.Phase != choristerv1alpha1.PromotionExecuting &&
			o.GetNamespace() == SandboxNamespace(pr.Spec.Application, pr.Spec.Domain, pr.Spec.Sandbox)
	})
}

// openRequests returns those that aren't decided yet, and that concern somebody.
func (r *ChoPromotionRequestReconciler) openRequests(ctx context.Context, concerns func(*choristerv1alpha1.ChoPromotionRequest) bool) []reconcile.Request {
	list := &choristerv1alpha1.ChoPromotionRequestList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list promotion requests")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if pr := &list.Items[i]; !isTerminalPromotion(pr) && !isCopied(pr) && concerns(pr) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		}
	}
	return requests
}
