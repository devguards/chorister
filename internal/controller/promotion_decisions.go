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
	"fmt"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
)

const (
	factRejected = "rejected"
	// conditionDecisionsAdmitted is there, and False, once somebody wrote a decision into a
	// request past the webhooks.
	conditionDecisionsAdmitted = "DecisionsAdmitted"
	reasonNotAdmitted          = "NotAdmitted"
	notAdmitted                = "chorister's webhook did not admit it for this request and its content, so somebody wrote it past the webhook"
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
	refuse := func(action, what, who, role string, at metav1.Time) {
		when := at.UTC().Format(time.RFC3339)
		events = append(events, newAuditEvent(pr, action, auditActorUnknown, auditResultFailure, contentDetails(pr, map[string]string{
			"named": who, "role": role, "at": when, "reason": notAdmitted, actorUnknownDetail: actorNotSeenReason,
		}), who, role, when))
		refused = append(refused, fmt.Sprintf("%s in the name of %s (%s) at %s", what, who, role, when))
	}
	pr.Status.Approvals = slices.DeleteFunc(pr.Status.Approvals, func(a choristerv1alpha1.PromotionApproval) bool {
		if approval.Sealed(pr, a) || over && slices.Contains(known, "approval="+a.Approver) {
			return false
		}
		refuse("PromotionApprovalRefused", "an approval", a.Approver, a.Role, a.ApprovedAt)
		return true
	})
	rejected, forged := pr.Status.Phase == choristerv1alpha1.PromotionRejected, false
	if r := pr.Status.Rejection; !slices.Contains(known, factRejected) && (r != nil && !approval.RejectionSealed(pr) || r == nil && rejected) {
		if r == nil {
			r = &choristerv1alpha1.PromotionRejection{RejectedBy: "nobody", RejectedAt: metav1.Now()}
		}
		forged = true
		refuse("PromotionRejectionRefused", "a rejection", r.RejectedBy, r.Role, r.RejectedAt)
		pr.Status.Rejection = nil
		meta.RemoveStatusCondition(&pr.Status.Conditions, choristerv1alpha1.PromotionRejected)
	}
	if len(refused) == 0 {
		return nil
	}
	message := "Not counted and taken out: " + strings.Join(refused, ", ") + ". The reason: " + notAdmitted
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
