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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	goerrors "errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// How audit events work here:
//   - One event per real change. What was already recorded is kept in
//     status.audited (or, for promotions, follows from the phase).
//   - The event is written before the status that marks the change as done, so
//     a crash in between repeats an event, with the same ID, and never loses one.
//   - A failed write stops the change, and Ready is False while it waits. The
//     exception is taking access away from people and closing network paths: that
//     happens first, and only its status waits for the event.
//   - The actor is a person only where the webhook verified the name.

const (
	auditActorController = "system:chorister-controller"
	auditActorUnknown    = "unknown"

	// auditResultStarted is for events written before the change is carried out.
	auditResultStarted = "started"
	auditResultSuccess = "success"
	auditResultFailure = "failure"

	conditionAuditReady    = "AuditReady"
	reasonAuditWriteFailed = "AuditWriteFailed"
)

// errNoAuditLogger stops a reconciler that would work without leaving a trace.
var errNoAuditLogger = goerrors.New("audit write failed, blocking reconciliation: AuditLogger not configured")

// auditWriteError says that a change waits because it can't be recorded.
type auditWriteError struct{ cause error }

func (e *auditWriteError) Error() string {
	return "audit write failed, blocking reconciliation: " + e.cause.Error()
}

func (e *auditWriteError) Unwrap() error { return e.cause }

// auditSubject is the part of an object that audit events need.
type auditSubject struct {
	kind, application, domain string
	conditions                *[]metav1.Condition
	audited                   **choristerv1alpha1.AuditedState
}

func auditSubjectOf(obj client.Object) auditSubject {
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoCluster:
		return auditSubject{"ChoCluster", "", "", &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoApplication:
		return auditSubject{"ChoApplication", o.Name, "", &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoDomainMembership:
		return auditSubject{"ChoDomainMembership", o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoPromotionRequest:
		return auditSubject{"ChoPromotionRequest", o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoSandbox:
		return auditSubject{"ChoSandbox", o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, &o.Status.Audited}
	}
	panic(fmt.Sprintf("no audit events for %T", obj))
}

// newAuditEvent builds an event about obj. idParts tell apart events with the
// same action on the same object; a retry has to pass the same ones.
func newAuditEvent(obj client.Object, action, actor, result string, details map[string]string, idParts ...string) audit.Event {
	s := auditSubjectOf(obj)
	id := sha256.Sum256([]byte(strings.Join(append([]string{string(obj.GetUID()), action}, idParts...), "\x00")))
	return audit.Event{
		ID:          hex.EncodeToString(id[:]),
		Timestamp:   time.Now(),
		Actor:       actor,
		Action:      action,
		Resource:    s.kind + "/" + obj.GetName(),
		Namespace:   obj.GetNamespace(),
		Application: s.application,
		Domain:      s.domain,
		Result:      result,
		Details:     details,
	}
}

// writeAudit writes the events in order. When one fails it says so in the
// AuditReady condition and returns an error; the caller must not go on.
func writeAudit(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, events ...audit.Event) error {
	if logger == nil {
		return errNoAuditLogger
	}
	for _, event := range events {
		if err := logger.Log(ctx, event); err != nil {
			reportAuditFailure(ctx, c, obj, err)
			return &auditWriteError{err}
		}
	}
	conditions := auditSubjectOf(obj).conditions
	for _, kind := range []string{conditionAuditReady, "Ready"} {
		if cond := meta.FindStatusCondition(*conditions, kind); cond != nil && cond.Reason == reasonAuditWriteFailed {
			meta.RemoveStatusCondition(conditions, kind)
		}
	}
	return nil
}

// reportAuditFailure sets AuditReady and Ready to False on a fresh copy, so that
// nothing the caller has already changed in memory is saved along with it.
func reportAuditFailure(ctx context.Context, c client.Client, obj client.Object, cause error) {
	log := logf.FromContext(ctx)
	log.Error(cause, "Audit write failed, blocking reconciliation")

	fresh := obj.DeepCopyObject().(client.Object)
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), fresh); err != nil {
		log.Error(err, "Failed to read object to report the audit failure")
		return
	}
	conditions := auditSubjectOf(fresh).conditions
	// Error texts can differ on every try; updating each time would wake the
	// controller again at once.
	ready := meta.FindStatusCondition(*conditions, "Ready")
	waiting := ready != nil && ready.Status == metav1.ConditionFalse && ready.ObservedGeneration == fresh.GetGeneration()
	if cond := meta.FindStatusCondition(*conditions, conditionAuditReady); cond != nil && cond.Reason == reasonAuditWriteFailed && waiting {
		return
	}
	setCondition(conditions, metav1.Condition{
		Type:    conditionAuditReady,
		Status:  metav1.ConditionFalse,
		Reason:  reasonAuditWriteFailed,
		Message: fmt.Sprintf("Audit sink write failed: %s", stableText(cause)),
	})
	setCondition(conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reasonAuditWriteFailed,
		Message:            "The latest change waits until the audit log can be written, see condition AuditReady",
		ObservedGeneration: fresh.GetGeneration(),
	})
	if err := c.Status().Update(ctx, fresh); err != nil {
		log.Error(err, "Failed to report the audit failure")
	}
}

// saveAudited stores in the status of obj that the log now covers facts.
func saveAudited(ctx context.Context, c client.Client, obj client.Object, facts []string) error {
	markAudited(obj, facts)
	return c.Status().Update(ctx, obj)
}

func markAudited(obj client.Object, facts []string) {
	audited := auditSubjectOf(obj).audited
	next := &choristerv1alpha1.AuditedState{Revision: 1, Generation: obj.GetGeneration(), Facts: facts}
	if *audited != nil {
		next.Revision = (*audited).Revision + 1
	}
	*audited = next
}

func auditedRevision(audited *choristerv1alpha1.AuditedState) string {
	if audited == nil {
		return "0"
	}
	return strconv.FormatInt(audited.Revision, 10)
}

// retryKey identifies the change from what is on record to facts. The revision
// alone isn't enough: if the object is edited again before the first edit is
// marked as recorded, the second one would pass for a retry and be left out.
func retryKey(audited *choristerv1alpha1.AuditedState, facts []string) []string {
	return append([]string{auditedRevision(audited)}, facts...)
}

func auditedFacts(audited *choristerv1alpha1.AuditedState) []string {
	if audited == nil {
		return nil
	}
	return audited.Facts
}

// factDetails turns "key=value" facts into event details, with the old value of
// those that changed.
func factDetails(audited *choristerv1alpha1.AuditedState, facts []string) map[string]string {
	details := map[string]string{}
	for _, fact := range facts {
		key, value, _ := strings.Cut(fact, "=")
		details[key] = value
	}
	for _, fact := range auditedFacts(audited) {
		key, value, _ := strings.Cut(fact, "=")
		if details[key] != value {
			details["previous."+key] = value
		}
	}
	return details
}

// auditSpec records that the spec of an application or a cluster was created or
// changed, with the new spec. existed says that the object was already in use
// before the controller recorded such events.
func auditSpec(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, spec any, existed bool) error {
	s := auditSubjectOf(obj)
	audited := *s.audited
	kind := strings.TrimPrefix(s.kind, "Cho")
	action := kind + "Changed"
	switch {
	case audited != nil && audited.Generation == obj.GetGeneration():
		return nil
	case audited == nil && existed:
		action = kind + "Baseline"
	case audited == nil:
		action = kind + "Created"
	}

	specJSON, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	generation := strconv.FormatInt(obj.GetGeneration(), 10)
	details := map[string]string{"generation": generation, "spec": string(specJSON)}
	if audited != nil {
		// More than one apart means that edits in between were never seen.
		details["previous.generation"] = strconv.FormatInt(audited.Generation, 10)
	}
	if err := writeAudit(ctx, c, logger, obj,
		newAuditEvent(obj, action, auditActorUnknown, auditResultSuccess, details, generation)); err != nil {
		return err
	}
	return saveAudited(ctx, c, obj, auditedFacts(audited))
}

// refusedFact marks the domains in status.audited whose namespace was refused. The
// other facts of an application are the names of isolated domains.
const refusedFact = "refused="

// auditRefusedDomains records, once, that a domain can't have its namespace because
// it belongs to somebody else.
func auditRefusedDomains(ctx context.Context, c client.Client, logger audit.Logger, app *choristerv1alpha1.ChoApplication, refused map[string]error) error {
	known := auditedFacts(app.Status.Audited)
	facts := slices.DeleteFunc(slices.Clone(known), func(fact string) bool {
		domain, ok := strings.CutPrefix(fact, refusedFact)
		return ok && refused[domain] == nil
	})
	var events []audit.Event
	for _, domain := range slices.Sorted(maps.Keys(refused)) {
		if fact := refusedFact + domain; !slices.Contains(known, fact) {
			event := newAuditEvent(app, "NamespaceRefused", auditActorController, auditResultFailure,
				map[string]string{"reason": refused[domain].Error()}, domain, auditedRevision(app.Status.Audited))
			event.Domain = domain
			facts, events = append(facts, fact), append(events, event)
		}
	}
	if slices.Equal(facts, known) {
		return nil
	}
	if err := writeAudit(ctx, c, logger, app, events...); err != nil {
		return err
	}
	return saveAudited(ctx, c, app, facts)
}

const isolationAnnotationPrefix = "chorister.dev/isolate-"

// auditIsolation records which domains were isolated or restored.
func auditIsolation(ctx context.Context, c client.Client, logger audit.Logger, app *choristerv1alpha1.ChoApplication) error {
	var isolated []string
	for key, value := range app.Annotations {
		if domain, ok := strings.CutPrefix(key, isolationAnnotationPrefix); ok && value == "true" {
			isolated = append(isolated, domain)
		}
	}
	slices.Sort(isolated)

	// One at a time, so that a failure halfway leaves the record right.
	record := func(action, domain string, facts []string) error {
		event := newAuditEvent(app, action, auditActorUnknown, auditResultSuccess, nil, domain, auditedRevision(app.Status.Audited))
		event.Domain = domain
		if err := writeAudit(ctx, c, logger, app, event); err != nil {
			return err
		}
		return saveAudited(ctx, c, app, facts)
	}
	for _, domain := range auditedFacts(app.Status.Audited) {
		if !slices.Contains(isolated, domain) && !strings.HasPrefix(domain, refusedFact) {
			rest := slices.DeleteFunc(slices.Clone(app.Status.Audited.Facts), func(d string) bool { return d == domain })
			if err := record("DomainRestored", domain, rest); err != nil {
				return err
			}
		}
	}
	for _, domain := range isolated {
		if known := auditedFacts(app.Status.Audited); !slices.Contains(known, domain) {
			if err := record("DomainIsolated", domain, append(slices.Clone(known), domain)); err != nil {
				return err
			}
		}
	}
	return nil
}

const membershipStateInvalid = "Invalid"

// auditMembership records that a membership was granted, changed, expired,
// deprovisioned or found invalid. Nothing is written when that is already on
// record. The caller saves the status.
func auditMembership(ctx context.Context, c client.Client, logger audit.Logger, m *choristerv1alpha1.ChoDomainMembership, state, reason string) error {
	audited := m.Status.Audited
	facts := append(membershipFacts(m), "state="+state)
	if audited != nil && slices.Equal(audited.Facts, facts) {
		return nil
	}

	action, actor, result := "Membership"+state, auditActorController, auditResultSuccess
	sameState := slices.Contains(auditedFacts(audited), "state="+state)
	switch {
	case audited == nil && m.Status.Phase == state:
		action = "MembershipBaseline"
	case sameState:
		action, actor = "MembershipChanged", auditActorUnknown
	case state == membershipActive:
		action, actor = "MembershipGranted", auditActorUnknown
	}
	if state == membershipActive {
		result = auditResultStarted
	}

	details := factDetails(audited, facts)
	if reason != "" {
		details["reason"] = reason
	}
	if err := writeAudit(ctx, c, logger, m,
		newAuditEvent(m, action, actor, result, details, retryKey(audited, facts)...)); err != nil {
		return err
	}
	markAudited(m, facts)
	return nil
}

func membershipFacts(m *choristerv1alpha1.ChoDomainMembership) []string {
	facts := []string{
		"application=" + m.Spec.Application,
		"domain=" + m.Spec.Domain,
		"identity=" + m.Spec.Identity,
		"role=" + m.Spec.Role,
	}
	if m.Spec.OIDCGroup != "" {
		facts = append(facts, "oidcGroup="+m.Spec.OIDCGroup)
	}
	if m.Spec.ExpiresAt != nil {
		facts = append(facts, "expiresAt="+m.Spec.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return facts
}

const sandboxRefusedFact = "state=refused"

// auditSandbox records that a sandbox was created or changed, or that it can't have
// its namespace.
func auditSandbox(ctx context.Context, c client.Client, logger audit.Logger, sb *choristerv1alpha1.ChoSandbox, refused error) error {
	audited := sb.Status.Audited
	facts := []string{"name=" + sb.Spec.Name, "owner=" + sb.Spec.Owner,
		"application=" + sb.Spec.Application, "domain=" + sb.Spec.Domain}
	if refused != nil {
		facts = append(facts, sandboxRefusedFact)
	}
	action, actor, result := "SandboxChanged", auditActorUnknown, auditResultStarted
	switch {
	case audited != nil && slices.Equal(audited.Facts, facts):
		return nil
	case refused != nil:
		action, actor, result = "SandboxRefused", auditActorController, auditResultFailure
	case audited == nil && sb.Status.Namespace != "":
		action = "SandboxBaseline"
	case audited == nil || sb.Status.Namespace == "" && slices.Contains(audited.Facts, sandboxRefusedFact):
		action = "SandboxCreated"
	}
	details := factDetails(audited, facts)
	if refused != nil {
		details["reason"] = refused.Error()
	}
	if err := writeAudit(ctx, c, logger, sb, newAuditEvent(sb, action, actor, result, details, retryKey(audited, facts)...)); err != nil {
		return err
	}
	return saveAudited(ctx, c, sb, facts)
}

// auditSandboxEnd records that a sandbox goes, before its namespace does.
func auditSandboxEnd(ctx context.Context, c client.Client, logger audit.Logger, sb *choristerv1alpha1.ChoSandbox) error {
	if sb.Status.Namespace == "" && (sb.Status.Audited == nil || slices.Contains(sb.Status.Audited.Facts, sandboxRefusedFact)) {
		return nil // over budget or refused from the start: there never was a namespace
	}
	action, actor := "SandboxDestroyed", auditActorUnknown
	details := map[string]string{"name": sb.Spec.Name, "owner": sb.Spec.Owner}
	if idle := meta.FindStatusCondition(sb.Status.Conditions, "IdleAutoDestroy"); idle != nil {
		action, actor = "SandboxAutoDestroyed", auditActorController
		details["reason"] = idle.Message
	}
	return writeAudit(ctx, c, logger, sb, newAuditEvent(sb, action, actor, auditResultStarted, details))
}

// auditPromotionDecisions records what people did to a promotion request: who
// asked, approved or rejected. It looks at every phase, because a rejection is
// final before the controller sees it.
func auditPromotionDecisions(ctx context.Context, c client.Client, logger audit.Logger, pr *choristerv1alpha1.ChoPromotionRequest) error {
	audited := pr.Status.Audited
	// A phase without a record means that an earlier version set it.
	legacy := audited == nil && pr.Status.Phase != "" && pr.Status.Rejection == nil
	if legacy && isTerminalPromotion(pr) {
		return nil
	}

	known := auditedFacts(audited)
	facts := slices.Clone(known)
	var events []audit.Event
	record := func(fact string, event audit.Event) {
		if !slices.Contains(known, fact) {
			facts = append(facts, fact)
			events = append(events, event)
		}
	}

	requested := contentDetails(pr, map[string]string{
		"sandbox":     pr.Spec.Sandbox,
		"requestedBy": pr.Spec.RequestedBy,
		"requestedAt": pr.CreationTimestamp.UTC().Format(time.RFC3339),
	})
	if pr.Spec.ExternalRef != "" {
		requested["externalRef"] = pr.Spec.ExternalRef
	}
	requester := pr.Spec.RequestedBy
	if legacy {
		requester = auditActorUnknown // nobody checked the name at the time
	}
	record("requested", newAuditEvent(pr, "PromotionRequested", requester, auditResultSuccess, requested))

	for _, a := range pr.Status.Approvals {
		record("approval="+a.Approver, newAuditEvent(pr, "PromotionApprovalGiven", a.Approver, auditResultSuccess,
			contentDetails(pr, map[string]string{"role": a.Role, "approvedAt": a.ApprovedAt.UTC().Format(time.RFC3339)}), a.Approver))
	}
	if rej := pr.Status.Rejection; rej != nil {
		record("rejected", newAuditEvent(pr, "PromotionRejected", rej.RejectedBy, auditResultSuccess,
			map[string]string{"role": rej.Role, "rejectedAt": rej.RejectedAt.UTC().Format(time.RFC3339)}, rej.RejectedBy))
	}
	if len(events) == 0 {
		return nil
	}
	if err := writeAudit(ctx, c, logger, pr, events...); err != nil {
		return err
	}
	return saveAudited(ctx, c, pr, facts)
}
