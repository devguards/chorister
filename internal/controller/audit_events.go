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
	"crypto/rand"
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

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// How audit events work here:
//   - One event per real change. What is on record is kept in status.audited.
//   - recordChange saves the events there first, writes them to the log, and then
//     marks them as written. A crash or a lost answer in between repeats an event,
//     with the same ID, and never loses one. What was saved counts as on record
//     from then on, so undoing the change is a change too, and gets its own event.
//   - What can't be saved isn't written, because the next try would find it again and
//     write it under another ID. The exception is what others did to the network rules
//     and in production: a moment later nobody may see it any more. See unsaved.go.
//   - A failed write stops the change, and Ready is False while it waits. The
//     exception is taking access away from people and closing network paths: that
//     happens first, and only its status waits for the event.
//   - The actor is a person only where the webhook verified the name. If several
//     people changed an object before the controller looked, each gets an event;
//     see audit_actor.go.

const (
	kindApplication = "ChoApplication"
	kindNetwork     = "ChoNetwork"
)

const (
	auditActorController = edits.Controller
	auditActorUnknown    = "unknown"

	// auditResultStarted is for events written before the change is carried out.
	auditResultStarted = "started"
	auditResultSuccess = "success"
	auditResultFailure = "failure"

	conditionAuditReady    = "AuditReady"
	reasonAuditWriteFailed = choristerv1alpha1.ReasonAuditWriteFailed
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
		return auditSubject{kindApplication, o.Name, "", &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoDomainMembership:
		return auditSubject{"ChoDomainMembership", o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoPromotionRequest:
		return auditSubject{"ChoPromotionRequest", o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoOpeningRequest: // Its events are about the application.
		return auditSubject{kindOpeningRequest, o.Spec.Application, "", new([]metav1.Condition), new(*choristerv1alpha1.AuditedState)}
	case *choristerv1alpha1.ChoVulnerabilityReport: // Only its end is an event of its own.
		return auditSubject{"ChoVulnerabilityReport", o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, new(*choristerv1alpha1.AuditedState)}
	case *choristerv1alpha1.ChoNetwork:
		return auditSubject{kindNetwork, o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, &o.Status.Audited}
	case *choristerv1alpha1.ChoSandbox:
		return auditSubject{"ChoSandbox", o.Spec.Application, o.Spec.Domain, &o.Status.Conditions, &o.Status.Audited}
	}
	panic(fmt.Sprintf("no audit events for %T", obj))
}

// newAuditEvent builds an event about obj. One that is saved first gets another ID then, see
// addPending. For the others, which go to the log at once, the ID has to be the same at a
// retry, whatever else is recorded in between. So idParts have to tell apart all events
// with the same action that obj can ever have. An object ends once and needs none.
func newAuditEvent(obj client.Object, action, actor, result string, details map[string]string, idParts ...string) audit.Event {
	s := auditSubjectOf(obj)
	return audit.Event{
		ID:          eventID(append([]string{string(obj.GetUID()), action}, idParts...)...),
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

// placeEvents puts events about a ChoNetwork under the application and domain of its namespace. Its spec
// can name others, and then the event would be in the evidence of those, and missing in that of its own.
func placeEvents(ctx context.Context, c client.Reader, obj client.Object, events []audit.Event) error {
	network, ok := obj.(*choristerv1alpha1.ChoNetwork)
	if !ok || len(events) == 0 {
		return nil
	}
	place, err := ownership.PlaceOf(ctx, c, network.Namespace)
	if err != nil && !ownership.IsRefused(err) {
		return err
	}
	for i := range events {
		e := &events[i]
		if e.Resource != kindNetwork+"/"+network.Name || e.Namespace != network.Namespace ||
			e.Application == place.Application && e.Domain == place.Domain {
			continue
		}
		e.Details = maps.Clone(e.Details)
		if e.Details == nil {
			e.Details = map[string]string{}
		}
		e.Details["named"] = fmt.Sprintf("domain %q of application %q, which isn't that of its namespace", e.Domain, e.Application)
		e.Application, e.Domain = place.Application, place.Domain
	}
	return nil
}

func eventID(parts ...string) string {
	id := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(id[:])
}

// writeAudit writes the events in order. When one fails it says so in the
// AuditReady condition and returns an error; the caller must not go on.
func writeAudit(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, events ...audit.Event) error {
	if logger == nil {
		return errNoAuditLogger
	}
	if err := placeEvents(ctx, c, obj, events); err != nil {
		return err
	}
	if err := audit.LogAll(ctx, logger, events...); err != nil {
		reportAuditFailure(ctx, c, obj, err)
		return &auditWriteError{err}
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
	message := "The latest change waits until the audit log can be written, see condition AuditReady"
	if sandbox, ok := fresh.(*choristerv1alpha1.ChoSandbox); ok && sandbox.Status.Namespace != "" {
		message = "What is in the sandbox goes on working, and changes of its components are recorded once the audit log can be " +
			"written, see condition AuditReady. Changes of the sandbox itself wait until then"
	}
	setCondition(conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reasonAuditWriteFailed,
		Message:            message,
		ObservedGeneration: fresh.GetGeneration(),
	})
	switch fresh := fresh.(type) {
	case *choristerv1alpha1.ChoNetwork:
		fresh.Status.Ready = false
	case *choristerv1alpha1.ChoDomainMembership:
		if rightsWait(fresh) { // Beside the new role, Active would say that they have it.
			fresh.Status.Phase = membershipWaits
		}
	}
	if err := c.Status().Update(ctx, fresh); err != nil {
		log.Error(err, "Failed to report the audit failure")
	}
}

// recordChange puts a change of obj on record: next is what the log says about
// obj after events. It also saves what the caller changed in the status, so that
// this and the events come together or not at all.
func recordChange(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, next choristerv1alpha1.AuditedState, events ...audit.Event) error {
	if err := saveChange(ctx, c, obj, next, events...); leavesNoRoom(obj, err) {
		return writeUnsaved(ctx, c, logger, obj, 0)
	} else if err != nil {
		return err
	}
	return writePending(ctx, c, logger, obj)
}

// leavesNoRoom says that obj is being deleted, and that err is because it takes more than the API server
// stores. The deletion must not wait for that: nobody could make obj smaller but by an edit, and it goes anyway.
func leavesNoRoom(obj client.Object, err error) bool {
	if err == nil || obj.GetDeletionTimestamp().IsZero() || errors.IsConflict(err) || errors.IsNotFound(err) {
		return false
	}
	_, tooBig := tooBigToStore(obj)
	return tooBig
}

// writeUnsaved writes the waiting events of an object that is being deleted into the log, although they have no room in
// its status. The first ones are saved there, and have their ID from that. An ID of the others is a hash of what they
// say: the next try finds the same ones, and the log has them once.
func writeUnsaved(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, saved int) error {
	audited := *auditSubjectOf(obj).audited
	events := make([]audit.Event, len(audited.Pending))
	for i, line := range audited.Pending {
		e, err := audit.Unpack(line)
		if err != nil {
			return fmt.Errorf("read status.audited.pending: %w", err)
		}
		if i >= saved && !isIncident(e) {
			is := e
			is.ID, is.Timestamp = "", time.Time{}
			data, _ := json.Marshal(is) // plain values can't fail
			e.ID = eventID(string(obj.GetUID()), "last", string(data))
		}
		events[i] = e
	}
	if err := writeAudit(ctx, c, logger, obj, events...); err != nil {
		return err
	}
	audited.Pending, audited.PendingSeals = nil, nil
	sealRecord(obj)
	return saveLast(ctx, c, obj)
}

// saveLast saves the status of obj. If it is being deleted and there is no room for that, it goes on
// without: chorister finds out again what it needs, and the log leaves out what it has.
func saveLast(ctx context.Context, c client.Client, obj client.Object) error {
	err := c.Status().Update(ctx, obj)
	if leavesNoRoom(obj, err) {
		logf.FromContext(ctx).Info("Could not save the status, which is too big, of an object that is being deleted", "problem", err.Error())
		return nil
	}
	return err
}

// saveChange is recordChange without writing to the log yet. Events that still wait
// there come first.
func saveChange(ctx context.Context, c client.Client, obj client.Object, next choristerv1alpha1.AuditedState, events ...audit.Event) error {
	if !isOurRecord(obj) {
		return errNotOurRecord
	}
	if err := refusePending(obj); err != nil {
		return err
	}
	if err := placeEvents(ctx, c, obj, events); err != nil {
		return err
	}
	if network, ok := obj.(*choristerv1alpha1.ChoNetwork); ok {
		list := unrecordedEdits(network)
		if err := noteNetworkEditors(ctx, c, network, networkRecord(network, next), editorsIn(list, unnamedEdits(network, list))); err != nil {
			return err
		}
	}
	audited := auditSubjectOf(obj).audited
	next.Revision = 1
	next.Pending, next.PendingSeals = nil, nil
	if *audited != nil {
		next.Revision = (*audited).Revision + 1
		next.Pending, next.PendingSeals = slices.Clone((*audited).Pending), slices.Clone((*audited).PendingSeals)
	}
	if next.SpecParts == nil && *audited != nil {
		// Unchanged, as only specEvents sets them.
		next.SpecParts, next.SpecKind, next.Unedited = (*audited).SpecParts, (*audited).SpecKind, (*audited).Unedited
		next.Written = (*audited).Written
	} else if cluster, ok := obj.(*choristerv1alpha1.ChoCluster); ok {
		next.Written = cluster.WrittenParts()
		for part := range next.Unedited {
			if _, kept := next.Written[part]; kept {
				next.Written[part] = (*audited).Written[part]
			}
		}
	}
	if next.Repeated == nil && *audited != nil {
		next.Repeated = (*audited).Repeated
	}
	if next.Objects == nil && *audited != nil {
		next.Objects = (*audited).Objects
	}
	if next.Edits == 0 && *audited != nil {
		next.Edits = (*audited).Edits
	}
	*audited = &next
	for _, event := range events {
		if err := addPending(obj, event); err != nil {
			return err
		}
	}
	sealRecord(obj)
	err := c.Status().Update(ctx, obj)
	if leavesNoRoom(obj, err) {
		if next.SpecParts == nil || next.Generation != editedGeneration(obj) {
			return err
		}
		// Its last edit is among the events, so nothing will be compared with these any more.
		next.SpecParts, next.SpecKind, next.Unedited = nil, "", nil
		sealRecord(obj)
		return c.Status().Update(ctx, obj)
	}
	if size, tooBig := tooBigToStore(obj); err != nil && tooBig {
		// Nothing of the change happens then. Without this nobody would see why.
		err = fmt.Errorf("%s with what the audit log has to say about it would take %.1f MiB, and the API server stores 1.5 MiB at most. "+
			"Make it smaller. Until then its latest change isn't in force: %w", objectName(obj), float64(size)/(1<<20), err)
		reportAuditFailure(ctx, c, obj, err)
		return &auditWriteError{err}
	}
	return err
}

// tooBigToStore says how big obj is, and whether that is about what etcd refuses.
func tooBigToStore(obj client.Object) (int, bool) {
	data, _ := json.Marshal(obj) // it came from JSON
	return len(data), len(data) > 1400<<10
}

// addPending adds an event to those that wait in the status of obj, sealed. A retry sends
// what was saved, so the ID can be random. It has to be: the log leaves out an event with the
// ID of an earlier one, and if the ID came from what is on record, somebody who puts an old
// status back would have the next event about a real change left out. One that may go to the
// log before it is saved has an ID already, see asIncident.
func addPending(obj client.Object, e audit.Event) error {
	audited := *auditSubjectOf(obj).audited
	if !isIncident(e) {
		e.ID = rand.Text()
	} else if slices.ContainsFunc(audited.Pending, func(line string) bool { return eventIn(line).ID == e.ID }) {
		return nil // The last try could not save it, and this one found it again.
	}
	line := audit.Pack(e)
	audited.Pending = append(audited.Pending, line)
	audited.PendingSeals = append(audited.PendingSeals, vouch.Seal(pendingParts(obj, line)))
	return nil
}

// eventIn reads an event that waits in a status. What can't be read is an empty one.
func eventIn(line string) audit.Event {
	e, _ := audit.Unpack(line)
	return e
}

func pendingParts(obj client.Object, line string) vouch.Parts {
	return vouch.Parts{{"pending event", auditSubjectOf(obj).kind, string(obj.GetUID()), line}}
}

// refusePending takes out the waiting events without a good seal, and adds one that
// says so. Whoever switches the webhooks off can write there what others are said to have
// done, and the log would have it as an event like any other.
func refusePending(obj client.Object) error {
	audited := *auditSubjectOf(obj).audited
	if audited == nil {
		return nil
	}
	pending, seals := audited.Pending, audited.PendingSeals
	audited.Pending, audited.PendingSeals = nil, nil
	var refused []string
	reason := vouch.NoSeal(time.Now(), "", nil)
	for i, line := range pending {
		if i < len(seals) && vouch.Good(seals[i], pendingParts(obj, line)) {
			audited.Pending, audited.PendingSeals = append(audited.Pending, line), append(audited.PendingSeals, seals[i])
			continue
		}
		if i < len(seals) && vouch.NamesLater(seals[i], pendingParts(obj, line)) {
			reason = vouch.NoSeal(time.Now(), seals[i], pendingParts(obj, line))
		}
		claimed := eventIn(line)
		refused = append(refused, redact.Sprintf("%s by %s", claimed.Action, claimed.Actor))
	}
	if len(refused) == 0 {
		return nil
	}
	return addPending(obj, eventsRefused(obj, redact.Join(refused, "; "), reason))
}

func eventsRefused(obj client.Object, claims, reason string) audit.Event {
	return newAuditEvent(obj, "AuditEventsRefused", auditActorUnknown, auditResultFailure, map[string]string{
		"claimed":          claims,
		"reason":           reason,
		actorUnknownDetail: actorNotSeenReason,
	}, claims)
}

// deliverAudit writes the events that recordChange saved, if they are not marked
// as written yet. It has to come before anything new about obj is recorded.
//
// The caller may have gone on after it failed to save them, because closing doesn't wait. So
// this saves them first, which changes nothing if they are saved. If it fails, only
// incidents go to the log.
func deliverAudit(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object) error {
	if !isOurRecord(obj) {
		return errNotOurRecord
	}
	if err := refusePending(obj); err != nil {
		return err
	}
	audited, saved := *auditSubjectOf(obj).audited, 0
	if audited != nil {
		saved = len(audited.Pending)
	}
	if audited != nil && !obj.GetDeletionTimestamp().IsZero() {
		for _, held := range released(obj) {
			if err := addPending(obj, held); err != nil {
				return err
			}
		}
	}
	if audited == nil || len(audited.Pending) == 0 {
		return nil
	}
	sealRecord(obj)
	err := c.Status().Update(ctx, obj)
	if err == nil {
		unsaved.Delete(obj.GetUID())
		return writePending(ctx, c, logger, obj)
	}
	if errors.IsConflict(err) {
		return err // This is an old version, and its events may be in the log.
	}
	if leavesNoRoom(obj, err) {
		return writeUnsaved(ctx, c, logger, obj, saved)
	}
	var incidents []audit.Event
	for _, line := range audited.Pending {
		if e := eventIn(line); isIncident(e) {
			incidents = append(incidents, e)
		}
	}
	return goerrors.Join(err, writeAudit(ctx, c, logger, obj, incidents...))
}

// writePending writes the events that are saved in the status of obj, and marks them as written.
func writePending(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object) error {
	audited := *auditSubjectOf(obj).audited
	events := make([]audit.Event, len(audited.Pending))
	for i, data := range audited.Pending {
		var err error
		if events[i], err = audit.Unpack(data); err != nil {
			return fmt.Errorf("read status.audited.pending: %w", err)
		}
	}
	if err := writeAudit(ctx, c, logger, obj, events...); err != nil {
		return err
	}
	audited.Pending, audited.PendingSeals = nil, nil
	sealRecord(obj)
	return c.Status().Update(ctx, obj)
}

func auditedFacts(audited *choristerv1alpha1.AuditedState) []string {
	if audited == nil {
		return nil
	}
	return audited.Facts
}

// factDetails turns "key=value" facts into event details, with the old value of
// those that changed.
func factDetails(known, facts []string) map[string]string {
	details := map[string]string{}
	for _, fact := range facts {
		key, value, _ := strings.Cut(fact, "=")
		details[key] = value
	}
	for _, fact := range known {
		key, value, _ := strings.Cut(fact, "=")
		if details[key] != value {
			details["previous."+key] = value
		}
	}
	return details
}

// auditSpec records that the spec of an application or a cluster was created or
// changed, with the new spec, and which domains were isolated or restored.
func auditSpec(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, spec any) error {
	if err := deliverAudit(ctx, c, logger, obj); err != nil {
		return err
	}
	next := choristerv1alpha1.AuditedState{Generation: editedGeneration(obj), Facts: auditedFacts(*auditSubjectOf(obj).audited), Edits: edits.Last(edits.Of(obj))}
	events, err := specEvents(obj, spec, &next)
	if err != nil {
		return err
	}
	if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok {
		var changes []audit.Event
		next.Facts, changes = isolationChanges(app)
		events = append(append(events, changes...), passwordRequests(app)...)
	}
	if len(events) == 0 && next.SpecParts == nil {
		return nil
	}
	return recordChange(ctx, c, logger, obj, next, events...)
}

// recordRefused is the generation on record when chorister doesn't go by its record, see
// cluster_record.go. What the spec was is then in earlier events only.
const recordRefused int64 = -1

// specEvents returns the event about a spec that isn't the one on record, after those of
// people whose edits it replaced. It puts the hashes of the new one in next; if there is no
// event then, they still have to be saved.
func specEvents(obj client.Object, spec any, next *choristerv1alpha1.AuditedState) ([]audit.Event, error) {
	s := auditSubjectOf(obj)
	audited := *s.audited
	if audited != nil && audited.Generation == editedGeneration(obj) {
		return uneditedEvents(obj, next)
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	// Without a generation only something else is on record, such as a rule by others.
	isNew := audited == nil || audited.Generation == 0
	var known map[string]string
	anew := !isNew && readsAnew(obj)
	if !isNew && !anew { // Hashes of another version can differ without an edit, and nobody may be named for that.
		known = audited.SpecParts
	}
	var details map[string]string
	next.SpecKind, next.SpecParts = kindOf(obj).version, specHashes(obj)
	if details, err = specDetails(specJSON, next.SpecParts, known); err != nil {
		return nil, err
	}
	keepUnedited(obj, next, details)
	action := strings.TrimPrefix(s.kind, "Cho") + "Created"
	details["generation"] = strconv.FormatInt(editedGeneration(obj), 10)
	if !isNew {
		action = strings.TrimPrefix(s.kind, "Cho") + "Changed"
		// More than one apart means that others edited it in between.
		if audited.Generation == recordRefused {
			details["note"] = "the record of the controller could not be relied on, so nobody knows whether the spec changed"
		} else {
			details["previous.generation"] = strconv.FormatInt(audited.Generation, 10)
			if anew {
				details["note"] = "another version of chorister read the object before this change, and it can read parts differently. So this doesn't say which parts changed"
			}
		}
	}
	// What is declared now doesn't say what somebody took back and declared again in between. If nothing says
	// what is in force, the event about that is the next one.
	if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok && !opening.Broken(app) &&
		(isNew && editedGeneration(app) > 1 || !isNew && editedGeneration(app) > audited.Generation+1) {
		counts, _ := opening.Counts(app)
		details["inForce"] = counts.Text()
	}
	actor, others := editor(obj, details)
	events := append(others, newAuditEvent(obj, action, actor, auditResultSuccess, details))
	return append(events, editedSince(obj, next, actor)...), nil
}

// auditRefusedDomains records, once, that a domain can't have its namespace because
// it belongs to somebody else.
func auditRefusedDomains(ctx context.Context, c client.Client, logger audit.Logger, app *choristerv1alpha1.ChoApplication, refused map[string]error, mine map[string]string) error {
	known := auditedFacts(app.Status.Audited)
	facts := slices.DeleteFunc(slices.Clone(known), func(fact string) bool {
		domain, _, ok := ownership.RefusedDomain(fact)
		return ok && refused[domain] == nil
	})
	var events []audit.Event
	for _, fact := range known {
		if domain, since, ok := ownership.RefusedDomain(fact); ok && since != "" && mine[domain] != "" {
			again := newAuditEvent(app, actionSeenAgain, auditActorController, auditResultSuccess,
				map[string]string{"namespace": mine[domain], "from": since, "why": "chorister looked at nothing in this namespace since then, because it didn't say that it belonged to the application. " +
					"Whoever changed something in it and changed it back in that time has no event"}, domain, since)
			again.Domain = domain
			events = append(events, again)
		}
	}
	for _, domain := range slices.Sorted(maps.Keys(refused)) {
		if !slices.ContainsFunc(known, func(fact string) bool { one, _, ok := ownership.RefusedDomain(fact); return ok && one == domain }) {
			fact := ownership.RefusedFact + domain
			if app.Status.NamespaceUIDs[domain] != "" {
				fact += "@" + time.Now().UTC().Format(time.RFC3339)
			}
			event := newAuditEvent(app, reasonNamespaceRefused, auditActorController, auditResultFailure,
				map[string]string{"reason": refused[domain].Error()}, domain)
			event.Domain = domain
			facts, events = append(facts, fact), append(events, event)
		}
	}
	if slices.Equal(facts, known) {
		return nil
	}
	return recordChange(ctx, c, logger, app, choristerv1alpha1.AuditedState{Generation: editedGeneration(app), Facts: facts}, events...)
}

// isolatedDomains returns the domains that are isolated now, sorted.
func isolatedDomains(app *choristerv1alpha1.ChoApplication) []string {
	var domains []string
	for key, value := range app.Annotations {
		if domain, ok := strings.CutPrefix(key, choristerv1alpha1.IsolateAnnotationPrefix); ok && value == "true" {
			domains = append(domains, domain)
		}
	}
	slices.Sort(domains)
	return domains
}

// recordedIsolations returns the domains that are isolated according to the last event,
// sorted, and the other facts on record.
func recordedIsolations(app *choristerv1alpha1.ChoApplication) (domains, others []string) {
	for _, fact := range auditedFacts(app.Status.Audited) {
		if strings.HasPrefix(fact, ownership.RefusedFact) {
			others = append(others, fact)
		} else {
			domains = append(domains, fact)
		}
	}
	return domains, others
}

// unrecordedIsolations returns the notes about domains that were isolated or restored
// and that no event tells of yet.
func unrecordedIsolations(app *choristerv1alpha1.ChoApplication) []edits.Edit {
	return slices.DeleteFunc(unrecordedEdits(app), func(e edits.Edit) bool { return !isIsolation(e) })
}

func isIsolation(e edits.Edit) bool {
	return strings.HasPrefix(e.What, edits.Isolated) || strings.HasPrefix(e.What, edits.Restored)
}

// onRecord tells whether the audit log has all that is known about obj, and whether it is as
// somebody made it. Whatever opens a
// path, gives rights or starts something in production because of what obj says asks this
// first. The isolation of a domain is an annotation of the application, so the generation
// doesn't tell of it. One that was lifted before the controller looked is only in the notes.
func onRecord(obj client.Object) bool {
	audited := *auditSubjectOf(obj).audited
	if !audited.Covers(obj.GetGeneration()) || readsAnew(obj) || len(unedited(obj)) > 0 {
		return false
	}
	app, ok := obj.(*choristerv1alpha1.ChoApplication)
	if !ok {
		return true
	}
	recorded, _ := recordedIsolations(app)
	return slices.Equal(recorded, isolatedDomains(app)) && len(unrecordedIsolations(app)) == 0
}

// getsOnRecord lets through the moment when the audit log has taken the latest change of an
// object. It wakes what waits for that.
var getsOnRecord = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc:  func(e event.UpdateEvent) bool { return !onRecord(e.ObjectOld) && onRecord(e.ObjectNew) },
}

const reasonWaitingForAuditLog = choristerv1alpha1.ReasonWaitingForAuditLog

// isolationChanges returns the facts that are true now and an event for each domain
// that was isolated or restored. Whoever did the opposite of what is true now, or
// the same before somebody else, gets an event too.
func isolationChanges(app *choristerv1alpha1.ChoApplication) (facts []string, events []audit.Event) {
	known, others := recordedIsolations(app)
	isolated := isolatedDomains(app)

	noted := map[string]bool{} // by domain: whether the last note says isolated
	for _, e := range unrecordedIsolations(app) {
		domain, isolate := strings.CutPrefix(e.What, edits.Isolated)
		action := "DomainIsolated"
		if !isolate {
			domain, action = strings.TrimPrefix(e.What, edits.Restored), "DomainRestored"
		}
		details := editDetails(e)
		byOwnAccount(app, e.User, details)
		isolation := newAuditEvent(app, action, e.User, auditResultSuccess, details, domain, strconv.FormatInt(e.Seq, 10))
		isolation.Domain = domain
		events = append(events, isolation)
		noted[domain] = isolate
	}
	unnoted := func(action string, domains, unless []string) {
		for _, domain := range domains {
			isolate, ok := noted[domain]
			if !slices.Contains(unless, domain) && (!ok || isolate != (action == "DomainIsolated")) {
				event := newAuditEvent(app, action, auditActorUnknown, auditResultSuccess, map[string]string{actorUnknownDetail: actorUnknownReason}, domain)
				event.Domain = domain
				events = append(events, event)
			}
		}
	}
	unnoted("DomainRestored", known, isolated)
	unnoted("DomainIsolated", isolated, known)
	return append(isolated, others...), events
}

// passwordRequests returns an event for each new password of a database that somebody asked for.
func passwordRequests(app *choristerv1alpha1.ChoApplication) (events []audit.Event) {
	for _, e := range unrecordedEdits(app) {
		name, ok := strings.CutPrefix(e.What, edits.NewPassword)
		if !ok {
			continue
		}
		details := editDetails(e)
		details["database"] = name
		byOwnAccount(app, e.User, details)
		asked := newAuditEvent(app, "DatabasePasswordRequested", e.User, auditResultSuccess, details, name, strconv.FormatInt(e.Seq, 10))
		asked.Domain, _, _ = strings.Cut(name, "/")
		events = append(events, asked)
	}
	return events
}

// reasonNamespaceRefused says that a namespace belongs to somebody else.
const reasonNamespaceRefused = "NamespaceRefused"

const (
	membershipStateInvalid = "Invalid"
	membershipStateRefused = "Refused"
	// membershipStateReplaced is one of the log only: what it gave is gone, and what somebody made of
	// it waits until the log has that.
	membershipStateReplaced = "Replaced"
)

const waitsReason = "somebody changed it, and what it is now waits until the audit log has that. " +
	"Somebody who has another role now kept what both allow in production, and in the sandboxes if that is the same there"

// auditMembership records that a membership was granted, changed, expired,
// deprovisioned or found invalid. Nothing is written when that is already on
// record.
//
// Access goes at once, also while earlier events still wait for the log. Then its end is noted
// behind them, once: what somebody gives back before the log has room would hide it. That
// doesn't grow without limit, because what comes next has to wait.
func auditMembership(ctx context.Context, c client.Client, logger audit.Logger, m *choristerv1alpha1.ChoDomainMembership, state, reason string) error {
	if state == membershipActive && eventsWait(m) {
		if err := auditReplaced(ctx, c, logger, m); err != nil {
			return err
		}
	}
	if state == membershipActive || !eventsWait(m) || !givesAccess(m) {
		if err := deliverAudit(ctx, c, logger, m); err != nil {
			return err
		}
	}
	audited := m.Status.Audited
	facts := append(membershipFacts(m), "state="+state)
	// An edit that was undone before this looks is not in the facts.
	same := audited != nil && slices.Equal(withoutAsker(m), facts)
	next := choristerv1alpha1.AuditedState{Generation: editedGeneration(m), Edits: edits.Last(edits.Of(m))}
	details := factDetails(withoutAsker(m), facts)
	var changed []audit.Event // without an edit
	if audited != nil && audited.Generation == editedGeneration(m) {
		var err error
		if changed, err = uneditedEvents(m, &next); err != nil {
			return err
		}
	} else {
		next.SpecKind, next.SpecParts = kindOf(m).version, specHashes(m)
		keepUnedited(m, &next, details)
	}
	if same && audited.Generation == editedGeneration(m) {
		if next.SpecParts == nil {
			return nil
		}
		next.Facts = audited.Facts
		return recordChange(ctx, c, logger, m, next, changed...)
	}
	if same {
		details[undoneDetail] = undoneReason
	}
	if reason != "" {
		details["reason"] = reason
	}
	action, actor, result := "Membership"+state, auditActorController, auditResultSuccess
	var others []audit.Event
	sameState := slices.Contains(auditedFacts(audited), "state="+state)
	switch {
	case sameState:
		action = "MembershipChanged"
		actor, others = editor(m, details)
	case state == membershipActive:
		action = "MembershipGranted"
		actor, others = giver(m, details)
	default:
		others = editEvents(m, unrecordedEdits(m))
	}
	if state == membershipActive {
		result = auditResultStarted
	}
	if state != membershipActive {
		// The access is gone, and that shows at once, not only when the log has it.
		m.Status.Phase, m.Status.RoleBindingRef = phaseOf(state), ""
	}
	next.Facts = append(facts, askedBy(m))
	events := append(append(changed, others...), newAuditEvent(m, action, actor, result, details))
	if len(changed) == 0 {
		events = append(events, editedSince(m, &next, actor)...)
	}
	return recordChange(ctx, c, logger, m, next, events...)
}

// phaseOf returns the phase of a membership that gives nothing: none if it is refused or invalid.
func phaseOf(state string) string {
	if state == membershipStateInvalid || state == membershipStateRefused {
		return ""
	}
	return state
}

// eventsWait tells whether the log doesn't have all events about obj yet.
func eventsWait(obj client.Object) bool {
	audited := *auditSubjectOf(obj).audited
	return audited != nil && len(audited.Pending) > 0
}

// changeWaits tells whether one of the events that wait says already that one of these facts changed.
// Then it says since when the old right is gone, and nobody has the new one yet.
func changeWaits(obj client.Object, keys ...string) bool {
	audited := *auditSubjectOf(obj).audited
	return audited != nil && slices.ContainsFunc(audited.Pending, func(line string) bool {
		details := eventIn(line).Details
		return slices.ContainsFunc(keys, func(key string) bool { return details["previous."+key] != "" })
	})
}

// givesAccess tells whether somebody has access by the last event about a membership.
func givesAccess(m *choristerv1alpha1.ChoDomainMembership) bool {
	return holdsAccess(m) && slices.Contains(auditedFacts(m.Status.Audited), "state="+membershipActive)
}

// holdsAccess tells whether a membership gives something, by its status. One that waits can still give what the old
// role and the new one both allow in production.
func holdsAccess(m *choristerv1alpha1.ChoDomainMembership) bool {
	return m.Status.Phase == membershipActive || m.Status.Phase == membershipWaits
}

// rightsWait tells whether m, which gave access, doesn't give what its spec says, because the log doesn't have that yet.
func rightsWait(m *choristerv1alpha1.ChoDomainMembership) bool {
	return holdsAccess(m) && (changeWaits(m, "application", "domain", "identity", "role") ||
		slices.Contains(auditedFacts(m.Status.Audited), "state="+membershipStateReplaced))
}

// auditReplaced notes that what a membership gave is gone, if somebody made it another one, and that
// waits for the log. A higher role counts, too: Kubernetes can't change the role of a RoleBinding, so
// the old one goes before the new one is there.
func auditReplaced(ctx context.Context, c client.Client, logger audit.Logger, m *choristerv1alpha1.ChoDomainMembership) error {
	facts := givenFacts(m)
	given, now := factDetails(nil, facts), factDetails(nil, membershipFacts(m))
	same := func(key string) bool { return given[key] == now[key] }
	if !givesAccess(m) || changeWaits(m, "application", "domain", "identity", "role") || same("application") && same("domain") && same("identity") && same("role") {
		return nil
	}
	details := map[string]string{"reason": waitsReason}
	actor, _ := editor(m, details) // The others are for the event about what it is now.
	return auditGone(ctx, c, logger, m, facts, membershipStateReplaced, actor, details)
}

// auditGone notes that what a membership gave is gone, with these facts, and in what state that
// leaves it. What somebody made of it since stays for the next event, which says that there is access again.
func auditGone(ctx context.Context, c client.Client, logger audit.Logger, m *choristerv1alpha1.ChoDomainMembership, facts []string, state, actor string, details map[string]string) error {
	facts = append(slices.DeleteFunc(facts, func(fact string) bool { return strings.HasPrefix(fact, "state=") }), "state="+state)
	maps.Copy(details, factDetails(nil, facts))
	audited := m.Status.Audited
	next := choristerv1alpha1.AuditedState{Generation: audited.Generation, Edits: audited.Edits, Facts: append(facts, askedFact+asker(m))}
	return recordChange(ctx, c, logger, m, next, newAuditEvent(m, "Membership"+state, actor, auditResultSuccess, details))
}

// givenFacts returns the facts by which a membership gives access now. If an event waits for
// the log, those on record are already the ones after it.
func givenFacts(m *choristerv1alpha1.ChoDomainMembership) []string {
	facts, before := withoutAsker(m), map[string]string{}
	if m.Status.Audited != nil {
		for _, line := range m.Status.Audited.Pending {
			for detail, value := range eventIn(line).Details {
				key, ok := strings.CutPrefix(detail, "previous.")
				if _, known := before[key]; ok && !known {
					before[key] = value
				}
			}
		}
	}
	for i, fact := range facts {
		key, _, _ := strings.Cut(fact, "=")
		if value, ok := before[key]; ok {
			facts[i] = key + "=" + value
			delete(before, key)
		}
	}
	if end, ok := before["expiresAt"]; ok { // It ended then, and now it never does.
		facts = append(facts, "expiresAt="+end)
	}
	return facts
}

func membershipFacts(m *choristerv1alpha1.ChoDomainMembership) []string {
	spec := writtenSpec(m)
	facts := []string{
		"application=" + spec.Application,
		"domain=" + spec.Domain,
		"identity=" + spec.Identity,
		"role=" + spec.Role,
	}
	if spec.Source != "" {
		facts = append(facts, "source="+spec.Source)
	}
	if spec.OIDCGroup != "" {
		facts = append(facts, "oidcGroup="+spec.OIDCGroup)
	}
	if spec.ExpiresAt != nil {
		facts = append(facts, "expiresAt="+spec.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return facts
}

const (
	sandboxRefusedFact = "state=refused"
	// sandboxOwnerlessFact says that the owner by the last event has no rights any more, and
	// that the new one waits until the log has the change.
	sandboxOwnerlessFact = "state=ownerless"
)

// auditSandbox records that a sandbox was created or changed, or that it can't have
// its namespace.
func auditSandbox(ctx context.Context, c client.Client, logger audit.Logger, sb *choristerv1alpha1.ChoSandbox, refused error) error {
	if eventsWait(sb) {
		if err := auditOwnerless(ctx, c, logger, sb); err != nil {
			return err
		}
	}
	if err := deliverAudit(ctx, c, logger, sb); err != nil {
		return err
	}
	audited := sb.Status.Audited
	facts := []string{"name=" + sb.Spec.Name, "owner=" + sb.Spec.Owner,
		"application=" + sb.Spec.Application, "domain=" + sb.Spec.Domain}
	if refused != nil {
		facts = append(facts, sandboxRefusedFact)
	}
	action, result := "SandboxChanged", auditResultStarted
	same := audited != nil && slices.Equal(withoutAsker(sb), facts)
	switch {
	case same && audited.Generation == editedGeneration(sb):
		return nil
	case refused != nil:
		action, result = "SandboxRefused", auditResultFailure
	case audited == nil || sb.Status.Namespace == "" && slices.Contains(audited.Facts, sandboxRefusedFact):
		action = "SandboxCreated"
	}
	details := factDetails(withoutAsker(sb), facts)
	if same {
		details[undoneDetail] = undoneReason
	}
	actor, others := auditActorController, []audit.Event(nil)
	if refused != nil {
		details["reason"] = refused.Error()
		others = editEvents(sb, unrecordedEdits(sb))
	} else {
		actor, others = giver(sb, details)
	}
	facts = append(facts, askedBy(sb))
	return recordChange(ctx, c, logger, sb, choristerv1alpha1.AuditedState{Generation: editedGeneration(sb), Facts: facts, Edits: edits.Last(edits.Of(sb))},
		append(others, newAuditEvent(sb, action, actor, result, details))...)
}

// auditOwnerless notes that the owner of a sandbox has no rights in it any more, because
// somebody gave it to another one, and that waits for the log. It does so once:
// the rights go at once, and whoever gives it back before the log has room would hide that.
func auditOwnerless(ctx context.Context, c client.Client, logger audit.Logger, sb *choristerv1alpha1.ChoSandbox) error {
	facts := withoutAsker(sb)
	details := factDetails(nil, facts)
	if details["owner"] == "" || details["owner"] == sb.Spec.Owner || details["state"] != "" || changeWaits(sb, "owner") {
		return nil
	}
	details["state"] = strings.TrimPrefix(sandboxOwnerlessFact, "state=")
	details["reason"] = "somebody gave the sandbox to another owner, who has no rights in it until the audit log has that"
	actor, _ := editor(sb, details) // The others are for the event about the new owner.
	audited := sb.Status.Audited
	return recordChange(ctx, c, logger, sb, choristerv1alpha1.AuditedState{Generation: audited.Generation, Edits: audited.Edits,
		Facts: append(facts, sandboxOwnerlessFact, askedFact+asker(sb))}, newAuditEvent(sb, "SandboxOwnerRemoved", actor, auditResultSuccess, details))
}

// neverMade tells that a sandbox was over budget or refused from the start, or is new: there
// never was a namespace.
func neverMade(sb *choristerv1alpha1.ChoSandbox) bool {
	return sb.Status.Namespace == "" && (sb.Status.Audited == nil || len(sb.Status.Audited.Facts) == 0 || slices.Contains(sb.Status.Audited.Facts, sandboxRefusedFact))
}

// auditSandboxEnd records that a sandbox goes, before its namespace does.
func auditSandboxEnd(ctx context.Context, c client.Client, logger audit.Logger, sb *choristerv1alpha1.ChoSandbox) error {
	if err := auditLastEdits(ctx, c, logger, sb); err != nil {
		return err
	}
	details := map[string]string{"name": sb.Spec.Name, "owner": sb.Spec.Owner}
	if neverMade(sb) {
		// Not SandboxDestroyed: another ChoSandbox can have the sandbox of this name, and that goes on.
		actor, err := endedBy(ctx, c, sb, details)
		if err != nil {
			return err
		}
		details["note"] = "it never had a namespace, and nobody had rights by it"
		if sb.Status.LastApplyTime != nil { // It was ready once, and reportRefusal took the namespace off its status.
			details["note"] = "it had a namespace before, and lost it: SandboxNamespaceGone or SandboxRefused says when. chorister leaves alone what has that name now"
		}
		return writeAudit(ctx, c, logger, sb, newAuditEvent(sb, "SandboxDeleted", actor, auditResultSuccess, details))
	}
	action := "SandboxDestroyed"
	actor, err := endedBy(ctx, c, sb, details)
	if err != nil {
		return err
	}
	if idle := meta.FindStatusCondition(sb.Status.Conditions, "IdleAutoDestroy"); idle != nil {
		action, actor = "SandboxAutoDestroyed", auditActorController
		delete(details, "account")
		details["reason"] = idle.Message
	}
	return writeAudit(ctx, c, logger, sb, newAuditEvent(sb, action, actor, auditResultStarted, details))
}

// auditPromotionDecisions records what people did to a promotion request: who
// asked, approved or rejected. It looks at every phase, because a rejection is
// final before the controller sees it. Approvals whose approver lost the role end first and
// are written to the log then, together with what waits for that already: taking something
// away doesn't wait.
func auditPromotionDecisions(ctx context.Context, c client.Client, logger audit.Logger, pr *choristerv1alpha1.ChoPromotionRequest) error {
	known := auditedFacts(pr.Status.Audited)
	facts := slices.Clone(known)
	var events []audit.Event
	record := func(fact string, event audit.Event) {
		if !slices.Contains(known, fact) {
			facts = append(facts, fact)
			events = append(events, event)
		}
	}

	requester := approval.Requester(pr)
	requested := contentDetails(pr, map[string]string{
		"sandbox":     pr.Spec.Sandbox,
		"requestedBy": requester,
		"requestedAt": pr.CreationTimestamp.UTC().Format(time.RFC3339),
	})
	if pr.Spec.ExternalRef != "" {
		requested["externalRef"] = pr.Spec.ExternalRef
	}
	if slices.ContainsFunc(edits.Of(pr), func(e edits.Edit) bool { return e.What == edits.Spec && e.User == auditActorController }) {
		requested["account"] = edits.OwnAccount // chorister asks for no promotion.
	}
	if err := approval.CheckRequester(pr); err != nil {
		requested[claimedDetail], requested[actorUnknownDetail] = pr.Spec.RequestedBy, err.Error()
	}
	record("requested", newAuditEvent(pr, "PromotionRequested", requester, auditResultSuccess, requested))

	before := slices.Clone(pr.Status.Conditions)
	events = append(events, refuseUnsealed(pr, known)...)
	says := !equality.Semantic.DeepEqual(before, pr.Status.Conditions)
	for _, a := range pr.Status.Approvals {
		if approval.OfLater(pr, a) {
			continue
		}
		details := map[string]string{"role": a.Role, "approvedAt": a.ApprovedAt.UTC().Format(time.RFC3339),
			"rules": rulesIn(a.ApplicationGeneration, pr.Spec.Application)}
		fact := "approval=" + a.Approver
		if a.Remark != "" && !slices.Contains(known, fact) {
			full, err := approval.FullRemark(ctx, c, pr, a)
			if err != nil {
				return err
			}
			details["remarks"] = full
		}
		record(fact, newAuditEvent(pr, "PromotionApprovalGiven", a.Approver, auditResultSuccess, contentDetails(pr, details), a.Approver))
	}
	if rej := pr.Status.Rejection; rej != nil && !approval.RejectionOfLater(pr) {
		record(factRejected, newAuditEvent(pr, "PromotionRejected", rej.RejectedBy, auditResultSuccess,
			map[string]string{"role": rej.Role, "rejectedAt": rej.RejectedAt.UTC().Format(time.RFC3339)}, rej.RejectedBy))
	}
	ended, endings, err := endLostApprovals(ctx, c, pr)
	if err != nil {
		return err
	}
	facts, events = append(facts, ended...), append(events, endings...)
	for _, e := range endings { // so that another approval by the same person gets an event
		facts = slices.DeleteFunc(facts, func(fact string) bool { return fact == "approval="+e.Details["named"] })
	}
	if len(events) == 0 {
		if says {
			if err := c.Status().Update(ctx, pr); err != nil {
				return err
			}
		}
		return deliverAudit(ctx, c, logger, pr)
	}
	return recordChange(ctx, c, logger, pr, choristerv1alpha1.AuditedState{Generation: pr.Generation, Facts: facts}, events...)
}
