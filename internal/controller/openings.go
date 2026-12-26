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
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// +kubebuilder:rbac:groups=chorister.dev,resources=choopeningrequests,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=choopeningrequests/status,verbs=get;update;patch

// What an application opens in production waits for a second person. These are the events about it.
const (
	actionOpeningAsked     = "OpeningRequested"
	actionOpeningApproved  = "OpeningApproved"
	actionOpeningIgnored   = "OpeningApprovalIgnored"
	actionOpeningInForce   = "OpeningInForce"
	actionOpeningRejected  = "OpeningRejected"
	actionRejectionIgnored = "OpeningRejectionIgnored"
	actionOpeningReplaced  = "OpeningReplaced"
	actionOpeningDeleted   = "OpeningRequestDeleted"
	actionInForceRefused   = "InForceRefused"
	actionInForceAgain     = "InForceAgain"
	actionOtherReplaced    = "LinkedApplicationReplaced"
)

// settleOpenings brings what is in force up to date, and asks for what is missing. Nothing here
// opens or closes a way by itself: everything that does goes by opening.InForce. The audit log has
// the spec of app already.
func (r *ChoApplicationReconciler) settleOpenings(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	if before := opening.Again(app); before != nil {
		if err := r.countsAgain(ctx, app, before); err != nil {
			return err
		}
	} else if opening.Broken(app) {
		if err := r.refuseInForce(ctx, app); err != nil {
			return err
		}
	}
	if err := r.lookAtOthers(ctx, app); err != nil {
		return err
	}
	var err error
	counts, missing := opening.Counts(app)
	in := app.Status.InForce.DeepCopy()
	if len(missing) == 0 {
		if counts.Left, err = r.stillThere(ctx, app, counts.Left); err != nil {
			return err
		}
		in.Spec, in.Generation = counts.Text(), app.Generation
	}
	if err := opening.Seal(app, in); err != nil {
		return err
	}
	stale := app.Status.InForceOfLater != nil && in.Refused != app.Generation // Somebody approved since, or changed the spec.
	if stale || !equality.Semantic.DeepEqual(app.Status.InForce, in) {
		if stale {
			app.Status.InForceOfLater = nil
		}
		app.Status.InForce = in
		if err := r.Status().Update(ctx, app); err != nil {
			return err
		}
	}

	wanted := opening.Request(app)
	name := fmt.Sprintf("%s-opens-%.10s", app.Name, vouch.Checksum("request",
		string(app.UID), wanted.Checksum, uids(in.Others), openingTexts(missing), in.Spec, in.Request, strconv.FormatInt(in.Generation, 10)))
	list := &choristerv1alpha1.ChoOpeningRequestList{}
	if err := r.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		return err
	}
	var current *choristerv1alpha1.ChoOpeningRequest
	for i := range list.Items {
		req := &list.Items[i]
		if req.Spec.Application != app.Name {
			continue
		}
		if !req.DeletionTimestamp.IsZero() {
			if err := r.recordDeletion(ctx, app, req); err != nil {
				return err
			}
			continue // If something waits, there is a new one below.
		}
		if err := r.recordDecisions(ctx, app, req); err != nil {
			return err
		}
		if len(missing) > 0 && req.Name == name && equality.Semantic.DeepEqual(req.Spec, wanted) && metav1.IsControlledBy(req, app) &&
			!slices.Contains([]string{choristerv1alpha1.OpeningReplaced, choristerv1alpha1.OpeningInForce, choristerv1alpha1.OpeningPartlyInForce, choristerv1alpha1.OpeningClosed}, req.Status.Phase) {
			current = req
			continue
		}
		if err := r.endOpening(ctx, app, req); err != nil {
			return err
		}
		if req.Name == name { // Its approvals were for another time, so it doesn't come back to life.
			if err := r.Delete(ctx, req, client.Preconditions{UID: ptr.To(req.UID)}); client.IgnoreNotFound(err) != nil {
				return err
			}
			if len(missing) > 0 {
				return nil // It wakes this when it goes, and then there is room for the new one.
			}
		}
	}
	if len(missing) == 0 {
		setCondition(&app.Status.Conditions, metav1.Condition{
			Type: opening.Condition, Status: metav1.ConditionTrue, Reason: "Approved", ObservedGeneration: app.Generation,
			Message: "Nothing that the application wants to open waits for approval",
		})
		return nil
	}
	if current == nil {
		// Before anything that can fail: until now the condition is about what was declared before.
		waiting := metav1.Condition{Type: opening.Condition, Status: metav1.ConditionFalse, Reason: "NotAskedYet", ObservedGeneration: app.Generation,
			Message: shortened("Closed until somebody else approves, and chorister hasn't asked for that yet: " + openingTexts(missing))}
		problem := opening.TooBig(wanted) // The webhook refuses that, but it can be off.
		if problem != nil {
			waiting.Reason, waiting.Message = "TooMuchAtOnce", "Closed, and nobody can approve it: "+problem.Error()
		}
		setCondition(&app.Status.Conditions, waiting)
		if problem != nil {
			return nil // Trying again doesn't help, and the rest of the application needn't wait.
		}
		if current, err = r.askForOpening(ctx, app, name, wanted); err != nil {
			return err
		}
	}
	return r.decideOpening(ctx, app, current)
}

// lateSealClosed is what a request says for as long as this chorister can't check what a later one sealed.
const lateSealClosed = "everything, because a later version of chorister may have sealed it, and this one can't check that. It holds again once that one is back"

// closeRequests says in the requests that were approved what of them doesn't hold any more. Whoever reads InForce there
// believes that a way is open. Ways close before the change is on record, so this doesn't wait for that either.
func (r *ChoApplicationReconciler) closeRequests(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	list := &choristerv1alpha1.ChoOpeningRequestList{}
	if err := r.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		return err
	}
	later := app.Status.InForceOfLater != nil || opening.Broken(app) && opening.OfLater(app)
	counts, _ := opening.Counts(app)
	for i := range list.Items {
		req := &list.Items[i]
		if req.Spec.Application != app.Name || !req.DeletionTimestamp.IsZero() {
			continue
		}
		before := req.Status.DeepCopy()
		if before.Closed == lateSealClosed && !later {
			req.Status.Phase, req.Status.Closed = choristerv1alpha1.OpeningInForce, ""
		}
		if req.Status.Phase != choristerv1alpha1.OpeningInForce && req.Status.Phase != choristerv1alpha1.OpeningPartlyInForce {
			continue // One that is closed stays that: if the same is open again, another request opened it.
		}
		closed, all, err := opening.ClosedSince(&req.Spec, counts)
		if err != nil {
			logf.FromContext(ctx).Error(err, "Could not read what ChoOpeningRequest wanted", "name", req.Name)
			continue
		}
		switch {
		case all && later:
			req.Status.Phase, req.Status.Closed = choristerv1alpha1.OpeningClosed, lateSealClosed
		case all:
			req.Status.Phase, req.Status.Closed = choristerv1alpha1.OpeningClosed, opening.Some(closed, "; ")
		case len(closed) > 0:
			req.Status.Phase, req.Status.Closed = choristerv1alpha1.OpeningPartlyInForce, opening.Some(closed, "; ")
		}
		if equality.Semantic.DeepEqual(before, &req.Status) {
			continue
		}
		if err := r.Status().Update(ctx, req); client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	return nil
}

// lookAtOthers notes which applications are at the other end of what app declares. If one has the name of
// another, for which something was approved, that is closed again, and the audit log has it.
func (r *ChoApplicationReconciler) lookAtOthers(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		return err
	}
	in := app.Status.InForce.DeepCopy()
	if in == nil {
		counts, _ := opening.Counts(app)
		in = &choristerv1alpha1.InForce{Spec: counts.Text()} // The rules that it begins with.
	}
	before := opening.Replaced(app)
	in.Others = opening.Others(app, list.Items)
	if app.Status.InForce != nil && equality.Semantic.DeepEqual(app.Status.InForce.Others, in.Others) {
		return nil
	}
	if err := opening.Seal(app, in); err != nil {
		return err
	}
	app.Status.InForce = in
	var events []audit.Event
	for _, other := range opening.Replaced(app) {
		if slices.ContainsFunc(before, func(b opening.Stranger) bool { return b.UID == other.UID }) {
			continue
		}
		events = append(events, newAuditEvent(app, actionOtherReplaced, edits.Controller, auditResultSuccess, map[string]string{
			"otherApplication": other.Name,
			"uid":              other.UID,
			"writtenBy":        other.Writers(),
			"reason":           other.Reason(),
			"effect":           "all links with it are closed until somebody approves them for this one",
		}, other.UID))
	}
	if len(events) > 0 {
		return r.recordOpening(ctx, app, events...)
	}
	return r.Status().Update(ctx, app)
}

func uids(others []choristerv1alpha1.OtherApplication) string {
	all := make([]string, 0, len(others))
	for _, other := range others {
		all = append(all, other.Name+"="+other.UID)
	}
	return strings.Join(all, ",")
}

// stillThere returns those of the domains that somebody took out of app whose namespaces are there.
// What is in one can come back with its domain, and then it is as sensitive as it was. It asks the
// API server: the cache could be behind.
func (r *ChoApplicationReconciler) stillThere(ctx context.Context, app *choristerv1alpha1.ChoApplication, left []choristerv1alpha1.DomainSpec) ([]choristerv1alpha1.DomainSpec, error) {
	var there []choristerv1alpha1.DomainSpec
	for _, domain := range left {
		err := r.live().Get(ctx, client.ObjectKey{Name: app.Name + "-" + domain.Name}, &corev1.Namespace{})
		if client.IgnoreNotFound(err) != nil {
			return nil, err
		}
		if err == nil {
			there = append(there, domain)
		}
	}
	return there, nil
}

// refuseInForce takes back what is in force of app, because nothing trustworthy says what was. Nobody
// knows then who wrote the application since the last approval, and the strictest rules hold.
func (r *ChoApplicationReconciler) refuseInForce(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	claims := app.Status.InForce.DeepCopy()
	if claims == nil {
		claims = &choristerv1alpha1.InForce{Spec: "nothing, although this isn't the first version of the application"}
	}
	counts, _ := opening.Counts(app) // The rules only, and the stricter ones.
	forgotten, err := r.forgottenDomains(ctx, app, counts)
	if err != nil {
		return err
	}
	counts.Left = append(counts.Left, forgotten...)
	in := &choristerv1alpha1.InForce{Spec: counts.Text(), Refused: app.Generation}
	if err := opening.Seal(app, in); err != nil {
		return err
	}
	reason := opening.WhyBroken(app)
	// If this chorister refused something already, that is what a later version has to see again.
	if opening.OfLater(app) && (app.Status.InForceOfLater == nil || claims.Refused == 0) {
		app.Status.InForceOfLater = app.Status.InForce
	}
	app.Status.InForce = in
	return r.recordOpening(ctx, app, newAuditEvent(app, actionInForceRefused, auditActorUnknown, auditResultFailure, map[string]string{
		"reason":  "chorister didn't write what its status says is in force, or the application was changed while chorister's webhooks were off. " + reason,
		"claims":  redact.Text(claims.Spec),
		"request": claims.Request,
		"effect": "all ways of the application are closed until somebody approves them again. Until then the rules in inForce hold: " +
			"those from before if chorister knows them, or else the strictest",
		"inForce": counts.Text(),
	}))
}

// countsAgain takes back that chorister refused what a later version had sealed, because this one can check it. Nobody
// changed or approved anything since, so there is nothing that somebody would have to look at again.
func (r *ChoApplicationReconciler) countsAgain(ctx context.Context, app *choristerv1alpha1.ChoApplication, before *choristerv1alpha1.InForce) error {
	app.Status.InForce, app.Status.InForceOfLater = before, nil
	counts, _ := opening.Counts(app)
	return r.recordOpening(ctx, app, newAuditEvent(app, actionInForceAgain, edits.Controller, auditResultSuccess, map[string]string{
		"reason":     "an older version of chorister couldn't check what this one or a later one had sealed, and closed it. This one can: it is unchanged, and so is the application",
		"request":    before.Request,
		"approvedBy": redact.Join(before.ApprovedBy, ", "),
		"inForce":    counts.Text(),
	}))
}

// forgottenDomains returns the domains of app that have a namespace and that content doesn't know. Whoever
// took them out can have taken that out of the status, too. How sensitive they were, nothing says.
func (r *ChoApplicationReconciler) forgottenDomains(ctx context.Context, app *choristerv1alpha1.ChoApplication, content opening.Content) ([]choristerv1alpha1.DomainSpec, error) {
	list := &corev1.NamespaceList{}
	if err := r.live().List(ctx, list, client.MatchingLabels{labelApplication: app.Name}); err != nil {
		return nil, err
	}
	var forgotten []choristerv1alpha1.DomainSpec
	for i := range list.Items {
		domain := list.Items[i].Labels[labelDomain]
		is := func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain }
		if list.Items[i].Name == app.Name+"-"+domain && !slices.ContainsFunc(content.Domains, is) && !slices.ContainsFunc(content.Left, is) {
			forgotten = append(forgotten, opening.Restricted(domain))
		}
	}
	return forgotten, nil
}

// recordOpening saves the status of app together with the events about what is in it.
func (r *ChoApplicationReconciler) recordOpening(ctx context.Context, app *choristerv1alpha1.ChoApplication, events ...audit.Event) error {
	return recordChange(ctx, r.Client, r.AuditLogger, app, choristerv1alpha1.AuditedState{
		Generation: app.Status.Audited.Generation, Facts: auditedFacts(app.Status.Audited)}, events...)
}

func openingTexts(opens []choristerv1alpha1.Opening) string {
	all := make([]string, 0, len(opens))
	for _, o := range opens {
		all = append(all, o.Text)
	}
	return redact.Join(all, "; ")
}

func openingDetails(req *choristerv1alpha1.ChoOpeningRequest) map[string]string {
	return map[string]string{"request": req.Name, "opens": openingTexts(req.Spec.Opens), "checksum": req.Spec.Checksum}
}

func (r *ChoApplicationReconciler) askForOpening(ctx context.Context, app *choristerv1alpha1.ChoApplication, name string, spec choristerv1alpha1.ChoOpeningRequestSpec) (*choristerv1alpha1.ChoOpeningRequest, error) {
	req := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: app.Namespace, Labels: map[string]string{labelApplication: app.Name},
		Finalizers: []string{choristerv1alpha1.OpeningFinalizer}}, Spec: spec}
	if err := controllerutil.SetControllerReference(app, req, r.Scheme); err != nil {
		return nil, err
	}
	if err := r.Create(ctx, req); err != nil {
		return nil, err
	}
	logf.FromContext(ctx).Info("Created ChoOpeningRequest", "name", req.Name)
	return req, r.recordAsked(ctx, app, req)
}

// recordAsked puts it on record that chorister asks for what req opens, and for whom.
func (r *ChoApplicationReconciler) recordAsked(ctx context.Context, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) error {
	authors, known := opening.Authors(app)
	if !known {
		authors = append(authors, "unknown")
	}
	details := openingDetails(req)
	if remarks := opening.Remarks(app); remarks != "" {
		details["remarks"] = remarks
	}
	return writeAudit(ctx, r.Client, r.AuditLogger, app,
		newAuditEvent(app, actionOpeningAsked, redact.Join(authors, ", "), auditResultSuccess, details, string(req.UID)))
}

const rejectedText = "Rejected"

// recordDecisions puts what people decided about req into the audit log. Before that, it doesn't count.
// While req waits, it takes out what has no good seal: it would keep the person named from deciding. What a later
// version of chorister may have sealed stays for that one, and doesn't count.
func (r *ChoApplicationReconciler) recordDecisions(ctx context.Context, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) error {
	if req.Status.Phase == "" {
		// chorister ended after it made the request, or the log took no event. If it did, this is the same one again.
		if err := r.recordAsked(ctx, app, req); err != nil {
			return err
		}
	}
	before := req.DeepCopy()
	waits := req.Status.Phase == "" || req.Status.Phase == choristerv1alpha1.OpeningPending
	// The webhook never let these in. The person named may know nothing of it, and can still decide.
	ignore := func(action, who, role string, at metav1.Time, seal, reason string) error {
		details := openingDetails(req)
		details["named"], details["role"], details["at"] = who, role, at.UTC().Format(time.RFC3339)
		details["reason"], details[actorUnknownDetail] = reason, actorNotSeenReason
		return writeAudit(ctx, r.Client, r.AuditLogger, app, newAuditEvent(app, action, auditActorUnknown, auditResultFailure, details,
			string(req.UID), who, details["at"], seal, req.ResourceVersion)) // the last one, because somebody can write the same again
	}
	if req.Status.Phase == choristerv1alpha1.OpeningRejected && approval.OpeningRejectionOfLater(req) {
		// Nothing opens until then, because somebody may have said no.
		req.Status.WaitsFor = fmt.Sprintf("Closed, because there is a rejection that this chorister can't check: %s. %s. To ask for the same again, delete this request",
			approval.WhyOpeningRejectionUnsealed(req), approval.Later)
		if equality.Semantic.DeepEqual(before.Status, req.Status) {
			return nil
		}
		return r.Status().Update(ctx, req)
	}
	if (req.Status.Phase == choristerv1alpha1.OpeningRejected || waits && req.Status.Rejection != nil) && !approval.OpeningRejectionSealed(req) {
		rejection := cmp.Or(req.Status.Rejection, &choristerv1alpha1.PromotionRejection{RejectedBy: "nobody"})
		if err := ignore(actionRejectionIgnored, rejection.RejectedBy, rejection.Role, rejection.RejectedAt, rejection.Seal, approval.WhyOpeningRejectionUnsealed(req)); err != nil {
			return err
		}
		req.Status.Phase, req.Status.Rejection, waits = choristerv1alpha1.OpeningPending, nil, true
	}
	var approvals, later []choristerv1alpha1.PromotionApproval
	for i, a := range req.Status.Approvals {
		if waits && approval.OpeningOfLater(req, a) {
			later = append(later, a)
			continue
		}
		isNew := i >= req.Status.Recorded // Whoever writes an approval past the webhook can say that it isn't.
		if !approval.OpeningSealed(req, a) {
			if isNew || waits {
				if err := ignore(actionOpeningIgnored, a.Approver, a.Role, a.ApprovedAt, a.Seal, approval.WhyOpeningUnsealed(req, a)); err != nil {
					return err
				}
			}
			if waits {
				continue
			}
		} else if isNew {
			details := openingDetails(req)
			details["role"], details["approvedAt"] = a.Role, a.ApprovedAt.UTC().Format(time.RFC3339)
			if a.Remark != "" {
				details["remarks"] = a.Remark
				if _, full, err := approval.RemarkOn(ctx, r.Client, app, req, a.Approver); err != nil {
					return err
				} else if full != "" { // It is empty if the membership or the application changed since.
					details["remarks"] = full
				}
			}
			if err := writeAudit(ctx, r.Client, r.AuditLogger, app, newAuditEvent(app, actionOpeningApproved, a.Approver, auditResultSuccess, details,
				string(req.UID), a.Approver, details["approvedAt"], a.Seal)); err != nil {
				return err
			}
		}
		approvals = append(approvals, a)
	}
	// Those that aren't on record come last, see Recorded.
	req.Status.Approvals, req.Status.Recorded = slices.Concat(approvals, later), len(approvals)
	if rejection := req.Status.Rejection; rejection != nil && !strings.HasPrefix(req.Status.WaitsFor, rejectedText) {
		details := openingDetails(req)
		details["role"] = rejection.Role
		if err := writeAudit(ctx, r.Client, r.AuditLogger, app, newAuditEvent(app, actionOpeningRejected, rejection.RejectedBy, auditResultSuccess, details, string(req.UID))); err != nil {
			return err
		}
		req.Status.WaitsFor = redact.Sprintf(rejectedText+" by %s. Change the application, and chorister asks for that. To ask for the same again, delete this request", rejection.RejectedBy)
	}
	if equality.Semantic.DeepEqual(before.Status, req.Status) {
		return nil
	}
	return r.Status().Update(ctx, req)
}

// recordDeletion puts it on record that somebody deleted req, and lets it go. Its approvals go with it.
func (r *ChoApplicationReconciler) recordDeletion(ctx context.Context, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) error {
	if !controllerutil.ContainsFinalizer(req, choristerv1alpha1.OpeningFinalizer) {
		return nil
	}
	if err := r.recordDecisions(ctx, app, req); err != nil {
		return client.IgnoreNotFound(err)
	}
	details := openingDetails(req)
	details["phase"] = req.Status.Phase
	var approvers []string
	for _, a := range req.Status.Approvals[:min(req.Status.Recorded, len(req.Status.Approvals))] {
		approvers = append(approvers, a.Approver)
	}
	if len(approvers) > 0 {
		details["approvedBy"] = redact.Join(approvers, ", ")
	}
	actor := deleter(req, details)
	if !app.DeletionTimestamp.IsZero() && (actor == auditActorController || actor == auditActorUnknown) {
		details["reason"] = reasonOfApplication
		delete(details, actorUnknownDetail)
		actor = deleter(app, details)
	}
	if err := writeAudit(ctx, r.Client, r.AuditLogger, app, newAuditEvent(app, actionOpeningDeleted, actor, auditResultSuccess, details, string(req.UID))); err != nil {
		return err
	}
	return client.IgnoreNotFound(patchFinalizer(ctx, r.Client, req, choristerv1alpha1.OpeningFinalizer, controllerutil.RemoveFinalizer))
}

// recordDeletions does it for all requests of an application that is gone, or about to go.
func (r *ChoApplicationReconciler) recordDeletions(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	list := &choristerv1alpha1.ChoOpeningRequestList{}
	if err := r.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		return err
	}
	for i := range list.Items {
		if req := &list.Items[i]; req.Spec.Application == app.Name && !req.DeletionTimestamp.IsZero() {
			if err := r.recordDeletion(ctx, app, req); err != nil {
				return err
			}
		}
	}
	return nil
}

// endOpening ends a request that isn't about what app wants now.
func (r *ChoApplicationReconciler) endOpening(ctx context.Context, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) error {
	if req.Status.Phase != "" && req.Status.Phase != choristerv1alpha1.OpeningPending {
		return nil
	}
	req.Status.Phase, req.Status.WaitsFor = choristerv1alpha1.OpeningReplaced, ""
	if app.Status.InForce.Request == req.Name {
		req.Status.Phase = choristerv1alpha1.OpeningInForce // chorister ended before it could say so.
	} else if err := writeAudit(ctx, r.Client, r.AuditLogger, app, newAuditEvent(app, actionOpeningReplaced, edits.Controller, auditResultSuccess,
		openingDetails(req), string(req.UID))); err != nil {
		return err
	}
	return client.IgnoreNotFound(r.Status().Update(ctx, req))
}

// decideOpening puts what req asks for in force if enough people approved it, and says what it waits for.
func (r *ChoApplicationReconciler) decideOpening(ctx context.Context, app *choristerv1alpha1.ChoApplication, req *choristerv1alpha1.ChoOpeningRequest) error {
	before := req.DeepCopy()
	waiting := metav1.Condition{Type: opening.Condition, Status: metav1.ConditionFalse, Reason: "WaitsForApproval", ObservedGeneration: app.Generation}
	if req.Status.Phase == choristerv1alpha1.OpeningRejected {
		waiting.Reason = rejectedText
		waiting.Message = shortened(redact.Sprintf("Request %s: %s. Closed: %s", req.Name, req.Status.WaitsFor, openingTexts(req.Spec.Opens)))
		setCondition(&app.Status.Conditions, waiting)
		return nil
	}
	state, err := approval.StateOf(ctx, r.Client, app, req, time.Now())
	if err != nil {
		return err
	}
	authors, known := opening.Authors(app)
	req.Status.WrittenBy = opening.ChangedBy(app)
	opensNothing, err := r.opensNothing(ctx, app)
	if err != nil {
		return err
	}
	remarks := func(onApprovals []string) string {
		all := []string{opening.Remarks(app), opensNothing, opening.Some(onApprovals, " ")}
		return redact.Join(slices.DeleteFunc(all, func(remark string) bool { return remark == "" }), " ")
	}
	// Both before anything is put in force: after that nothing waits, and there is nothing to remark.
	inLog := remarks(state.FullRemarks) // Fewer people read the audit log than the request.
	req.Status.Remarks = remarks(state.Remarks)
	if state.WaitsFor == "" {
		rules, needed := opening.InForce(app).Spec.Policy.Promotion, opening.Approvers(app)
		in := &choristerv1alpha1.InForce{Spec: opening.Approved(app).Text(), Generation: app.Generation, Request: req.Name, ApprovedBy: state.By, Since: ptr.To(metav1.Now().Rfc3339Copy()),
			Others: app.Status.InForce.Others}
		if err := opening.Seal(app, in); err != nil {
			return err
		}
		app.Status.InForce, app.Status.InForceOfLater = in, nil
		setCondition(&app.Status.Conditions, metav1.Condition{
			Type: opening.Condition, Status: metav1.ConditionTrue, Reason: "Approved", ObservedGeneration: app.Generation,
			Message: redact.Sprintf("Approved by %s with request %s", redact.Join(state.By, ", "), req.Name),
		})
		details := openingDetails(req)
		details["approvedBy"], details["writtenBy"] = redact.Join(state.By, ", "), redact.Join(authors, ", ")
		if inLog != "" {
			details["remarks"] = inLog
		}
		details["rules"] = redact.Sprintf("%d of %s, for each domain", needed, redact.Join(rules.AllowedRoles, ", "))
		if err := r.recordOpening(ctx, app, newAuditEvent(app, actionOpeningInForce, edits.Controller, auditResultSuccess, details)); err != nil {
			return err
		}
		logf.FromContext(ctx).Info("Put ChoOpeningRequest in force", "name", req.Name)
		req.Status.Phase, req.Status.WaitsFor = choristerv1alpha1.OpeningInForce, ""
	} else {
		req.Status.Phase, req.Status.WaitsFor = choristerv1alpha1.OpeningPending, state.WaitsFor
		message := "Closed until somebody else approves"
		if known { // Otherwise nobody can.
			message += ": chorister approve " + req.Name
			if req.Namespace != Namespace() { // where the command looks for it
				message += " --namespace " + req.Namespace
			}
		}
		// What it opens can be longer than a condition holds, and stands in the request too. So it comes last.
		waiting.Message = shortened(redact.Sprintf("%s. What is missing: %s. What it opens: %s", message, state.WaitsFor, openingTexts(req.Spec.Opens)))
		setCondition(&app.Status.Conditions, waiting)
	}
	if equality.Semantic.DeepEqual(before.Status, req.Status) {
		return nil
	}
	return r.Status().Update(ctx, req)
}

// opensNothing tells an approver which of the ways that wait can't open as they are, because what is there has another
// port. The webhook refuses such a consumes, but what it names can have come later, and only warns about a link.
// What app itself declares comes first: how many links others have to it, they decide.
func (r *ChoApplicationReconciler) opensNothing(ctx context.Context, app *choristerv1alpha1.ChoApplication) (string, error) {
	databases, err := compiler.ReadSupplied(ctx, r.Client)
	if err != nil {
		return "", err
	}
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		return "", err
	}
	databases = databases.WithSandboxes()
	problems := func(app *choristerv1alpha1.ChoApplication) (own, ofOthers []string) {
		own = compiler.WrongPorts(app, databases)
		check := func(from, to *choristerv1alpha1.ChoApplication) (all []string) {
			for _, link := range from.Spec.Links {
				// What others want and app doesn't let in is not what is approved here.
				if link.Target != to.Name || to == app && !slices.ContainsFunc(link.Consumers, func(consumer string) bool {
					return agreed(app, link.TargetDomain, from.Name, consumer)
				}) {
					continue
				}
				if problem := compiler.WrongLinkPort(from, link, to, databases); problem != "" {
					all = append(all, fmt.Sprintf("link %q of application %s: %s", link.Name, from.Name, problem))
				}
			}
			return all
		}
		for i := range list.Items {
			if other := &list.Items[i]; other.Name != app.Name {
				own, ofOthers = append(own, check(app, other)...), append(ofOthers, check(other, app)...)
			}
		}
		slices.Sort(own) // The cache has no order.
		slices.Sort(ofOthers)
		return own, ofOthers
	}
	knownOwn, knownOfOthers := problems(opening.InForce(app))
	own, ofOthers := problems(app)
	remarks := func(problems, known []string) string {
		var all []string
		for _, problem := range problems {
			if _, found := slices.BinarySearch(known, problem); !found {
				all = append(all, "This opens nothing as it is, also once it is approved: "+problem+".")
			}
		}
		return opening.Some(all, " ")
	}
	return strings.TrimSpace(remarks(own, knownOwn) + " " + remarks(ofOthers, knownOfOthers)), nil
}

// shortened fits a message into a condition.
func shortened(message string) string {
	const most = 8 << 10
	if len(message) <= most {
		return message
	}
	return strings.ToValidUTF8(message[:most], "") + "..."
}

// applicationOfOpening maps an opening request to its application.
func applicationOfOpening(_ context.Context, object client.Object) []reconcile.Request {
	req, ok := object.(*choristerv1alpha1.ChoOpeningRequest)
	if !ok {
		return nil
	}
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: req.Namespace, Name: req.Spec.Application}}}
}

// waitsForApprovers maps a membership to its application if something waits for approval there: what is missing
// names those who have the role and can't approve.
func (r *ChoApplicationReconciler) waitsForApprovers(ctx context.Context, object client.Object) []reconcile.Request {
	m, ok := object.(*choristerv1alpha1.ChoDomainMembership)
	if !ok {
		return nil
	}
	app := &choristerv1alpha1.ChoApplication{}
	key := client.ObjectKey{Namespace: m.Namespace, Name: m.Spec.Application}
	if err := r.Get(ctx, key, app); err != nil || !meta.IsStatusConditionFalse(app.Status.Conditions, opening.Condition) {
		return nil
	}
	return []reconcile.Request{{NamespacedName: key}}
}

// comesInForce lets through that more or less of an application is in force. It wakes what goes by that.
var comesInForce = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		before, ok := e.ObjectOld.(*choristerv1alpha1.ChoApplication)
		after, ok2 := e.ObjectNew.(*choristerv1alpha1.ChoApplication)
		return ok && ok2 && !equality.Semantic.DeepEqual(before.Status.InForce, after.Status.InForce)
	},
}
