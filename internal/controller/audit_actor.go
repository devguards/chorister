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
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The controller sees what an object looks like, not who made it so. The webhook
// notes that on the object (package edits), and this turns the notes into the
// actors of events. status.audited.edits says which notes have had their event.

const (
	actorUnknownDetail = "actorUnknown"
	actorUnknownReason = "chorister has no note about who made this change. The webhook that makes such notes may not have been running, or not asked"
	// The webhook may well have run: a note goes once its event is in the log.
	actorOffRecordReason = "the record of the controller could not be relied on, and the object has no note about its last change, so the log may have the name already"

	undoneDetail = "undone"
	undoneReason = "it was changed and changed back before the log had it, so nothing differs from the last event"
)

// byOwnAccount notes in the details of an event about obj that somebody used chorister's own
// account, if the actor says so. chorister itself makes and edits only the ChoNetworks of
// production. What it deletes itself, the callers know.
func byOwnAccount(obj client.Object, actor string, details map[string]string) {
	s := auditSubjectOf(obj)
	if actor == auditActorController && (s.kind != kindNetwork || obj.GetNamespace() != s.application+"-"+s.domain) {
		details["account"] = edits.OwnAccount
	}
}

// claimedDetail has the names in notes without a good seal. Nothing goes by them.
const claimedDetail = "claimed"

// noteClaimed adds to the details of an event about somebody unknown that notes there name these people, but
// didn't come from the webhook.
func noteClaimed(details map[string]string, claimed []string, why string) {
	if len(claimed) == 0 {
		return
	}
	slices.Sort(claimed)
	details[claimedDetail] = redact.Join(slices.Compact(claimed), ", ")
	details[actorUnknownDetail] = "there are notes about who did this, but " + why
}

// noteRefused does that for the notes on obj about what isn't on record yet.
func noteRefused(details map[string]string, obj client.Object, recorded int64, about func(edits.Edit) bool) {
	var claimed []string
	refused, why := edits.Refused(obj)
	for _, e := range refused {
		if e.Seq > recorded && about(e) {
			claimed = append(claimed, e.User)
		}
	}
	noteClaimed(details, claimed, why)
}

// recordedEdits returns up to which note the edits of obj are in the log.
func recordedEdits(obj client.Object) int64 {
	if audited := *auditSubjectOf(obj).audited; audited != nil {
		return audited.Edits
	}
	return 0
}

func isSpec(e edits.Edit) bool { return e.What == edits.Spec }

// unrecordedEdits returns the notes about edits that no event tells of yet, oldest
// first.
func unrecordedEdits(obj client.Object) []edits.Edit {
	recorded := recordedEdits(obj)
	return slices.DeleteFunc(edits.Of(obj), func(e edits.Edit) bool {
		return e.Seq <= recorded || e.What == edits.Deletion || strings.HasPrefix(e.What, edits.RemovedDomain) ||
			strings.HasPrefix(e.What, edits.WithoutBackup) // In the event of the deletion, see lastbackup.AllowedBy.
	})
}

func editDetails(e edits.Edit) map[string]string {
	details := map[string]string{"editedAt": e.At.UTC().Format(time.RFC3339)}
	if e.Count > 1 {
		details["edits"] = strconv.Itoa(e.Count)
		details["firstEditedAt"] = e.First.UTC().Format(time.RFC3339)
	}
	if len(e.Closed) > 0 {
		details["takenBack"] = redact.Join(e.Closed, "; ")
	}
	if len(e.Webhooks) > 0 {
		details[edits.WebhooksDetail] = redact.Join(e.Webhooks, ", ")
	}
	return details
}

// editEvents returns an event for each note: for people whose change was changed
// again, or undone, before the controller saw it.
func editEvents(obj client.Object, list []edits.Edit) []audit.Event {
	action := editedAction(obj)
	events := make([]audit.Event, 0, len(list))
	audited := *auditSubjectOf(obj).audited
	for _, e := range list {
		details := editDetails(e)
		details["change"] = e.What
		details["generation"] = strconv.FormatInt(e.Generation, 10)
		if audited != nil && audited.Generation == recordRefused {
			details["note"] = "the record of the controller could not be relied on, so this may be in the log already"
		} else if e.What != edits.Spec || e.Generation != editedGeneration(obj) {
			details["note"] = "the controller did not see the object as this person left it"
		}
		byOwnAccount(obj, e.User, details)
		events = append(events, newAuditEvent(obj, action, e.User, auditResultSuccess, details, strconv.FormatInt(e.Seq, 10)))
	}
	return events
}

// editor returns who made the spec what it is, and adds to the details of the event
// when. Others who edited it since the last event get their own events, which have
// to come first. When the spec is the one on record, the change isn't an edit.
func editor(obj client.Object, details map[string]string) (actor string, others []audit.Event) {
	var known int64
	if audited := *auditSubjectOf(obj).audited; audited != nil {
		known = audited.Generation
	}
	if known == editedGeneration(obj) {
		return auditActorController, nil
	}
	list := slices.DeleteFunc(unrecordedEdits(obj), func(e edits.Edit) bool { return e.What != edits.Spec })
	if len(list) == 0 || list[len(list)-1].Generation != editedGeneration(obj) {
		details[actorUnknownDetail] = actorUnknownReason
		if known == recordRefused {
			details[actorUnknownDetail] = actorOffRecordReason
		}
		noteRefused(details, obj, recordedEdits(obj), isSpec)
		return auditActorUnknown, editEvents(obj, list)
	}
	last := list[len(list)-1]
	maps.Copy(details, editDetails(last))
	byOwnAccount(obj, last.User, details)
	if known == recordRefused { // Nobody knows how many edits the log doesn't have.
		return last.User, editEvents(obj, list[:len(list)-1])
	}
	if missing := unnamedEdits(obj, list); missing > 0 {
		details["unknownEdits"] = fmt.Sprintf("%d earlier edits have no name: %s", missing, actorUnknownReason)
	}
	return last.User, editEvents(obj, list[:len(list)-1])
}

// unnamedEdits returns how many edits of the spec since the last event have no note in list.
func unnamedEdits(obj client.Object, list []edits.Edit) int64 {
	missing := editedGeneration(obj)
	if audited := *auditSubjectOf(obj).audited; audited != nil {
		missing -= audited.Generation
	}
	for _, e := range list {
		if e.What == edits.Spec {
			missing -= int64(e.Count)
		}
	}
	return missing
}

// askedFact is who made the latest edit of a membership or a sandbox. The notes about it are
// gone with the next edit after their event, but chorister can give what it asks for much later.
const askedFact = "askedBy="

func askedParts(obj client.Object, who string) vouch.Parts {
	return vouch.Parts{{"asked by", auditSubjectOf(obj).kind, string(obj.GetUID()), strconv.FormatInt(editedGeneration(obj), 10), who}}
}

// askedBy returns the fact about who asked for what the spec of obj says, with a seal: the log names them when chorister
// gives it, and nothing else would say so if somebody wrote another name there.
func askedBy(obj client.Object) string {
	who := asker(obj)
	return askedFact + who + " " + vouch.Seal(askedParts(obj, who))
}

// asker returns who asked for what the spec of obj says, also if that edit is on record.
func asker(obj client.Object) string {
	if audited := *auditSubjectOf(obj).audited; audited != nil && audited.Generation == editedGeneration(obj) {
		for _, fact := range audited.Facts {
			line, ok := strings.CutPrefix(fact, askedFact)
			if at := strings.LastIndex(line, " "); ok && at >= 0 && vouch.Good(line[at+1:], askedParts(obj, line[:at])) {
				return line[:at]
			}
		}
	}
	for _, e := range slices.Backward(edits.Of(obj)) {
		if e.What == edits.Spec && e.Generation == editedGeneration(obj) {
			return e.User
		}
	}
	return auditActorUnknown
}

// withoutAsker returns the other facts on record about obj.
func withoutAsker(obj client.Object) []string {
	return slices.DeleteFunc(slices.Clone(auditedFacts(*auditSubjectOf(obj).audited)), func(fact string) bool { return strings.HasPrefix(fact, askedFact) })
}

// giver returns who gave what obj asks for, now that chorister can make it. That is who made
// the last edit, also if chorister said no to that at first.
func giver(obj client.Object, details map[string]string) (actor string, others []audit.Event) {
	if audited := *auditSubjectOf(obj).audited; audited == nil || audited.Generation != editedGeneration(obj) {
		return editor(obj, details)
	}
	if actor = asker(obj); actor == auditActorUnknown {
		details[actorUnknownDetail] = actorUnknownReason
		noteRefused(details, obj, 0, func(e edits.Edit) bool { return isSpec(e) && e.Generation == editedGeneration(obj) })
	}
	details["note"] = "the edit that asked for this is on record already: chorister could not give it then, or took it away in between"
	byOwnAccount(obj, actor, details)
	return actor, nil
}

// remover returns who took a domain out of the application, and adds when to the
// details.
func remover(app *choristerv1alpha1.ChoApplication, domain string, details map[string]string) string {
	for _, e := range slices.Backward(edits.Of(app)) {
		if e.What == edits.RemovedDomain+domain {
			maps.Copy(details, editDetails(e))
			byOwnAccount(app, e.User, details)
			return e.User
		}
	}
	details[actorUnknownDetail] = actorUnknownReason
	noteRefused(details, app, 0, func(e edits.Edit) bool { return e.What == edits.RemovedDomain+domain })
	return auditActorUnknown
}

// maxDeletionTime is how far the note about a deletion and the deletion can be
// apart. An older note is about one that failed. Clocks may differ a little.
const maxDeletionTime = 5 * time.Minute

// deleter returns who deleted obj, and adds when to the details. chorister deletes some of
// these itself, so the callers say when it is somebody who used its account.
func deleter(obj client.Object, details map[string]string) string {
	actor := ""
	var others []string
	for _, e := range slices.Backward(edits.Of(obj)) {
		if e.What != edits.Deletion || obj.GetDeletionTimestamp() == nil || obj.GetDeletionTimestamp().Sub(e.At).Abs() > maxDeletionTime {
			continue
		}
		if actor == "" {
			actor = e.User
			details["deletedAt"] = e.At.UTC().Format(time.RFC3339)
		} else {
			others = append(others, e.User)
		}
	}
	if actor == "" {
		details[actorUnknownDetail] = actorUnknownReason
		noteRefused(details, obj, 0, func(e edits.Edit) bool { return e.What == edits.Deletion })
		return auditActorUnknown
	}
	if len(others) > 0 {
		details["alsoDeletedBy"] = redact.Join(others, ", ") // at the same moment
	}
	return actor
}

// endedBy returns who deleted obj, and adds when to the details. What chorister deletes
// together with an application was deleted by whoever deleted that. The application is
// there until everything that names it is gone.
func endedBy(ctx context.Context, c client.Client, obj client.Object, details map[string]string) (string, error) {
	actor := deleter(obj, details)
	s := auditSubjectOf(obj)
	if s.kind == kindApplication || s.kind == "ChoCluster" {
		byOwnAccount(obj, actor, details)
		return actor, nil
	} else if actor != auditActorController && actor != auditActorUnknown {
		return actor, nil
	}
	app := &choristerv1alpha1.ChoApplication{}
	key := client.ObjectKey{Namespace: obj.GetNamespace(), Name: s.application}
	// An old one from the cache isn't being deleted yet, and then it would look as if somebody had used chorister's account.
	if err := liveGet(ctx, c, key, app); client.IgnoreNotFound(err) != nil {
		return actor, err
	}
	if app.DeletionTimestamp.IsZero() || obj.GetDeletionTimestamp().Before(app.DeletionTimestamp) {
		byOwnAccount(obj, actor, details)
		return actor, nil
	}
	details["reason"] = reasonOfApplication
	delete(details, actorUnknownDetail)
	return deleter(app, details), nil
}

// reasonOfApplication is the reason in the events of what goes together with an application.
const reasonOfApplication = "application deleted"

// auditLastEdits writes what is left to say about edits of an object that is being
// deleted, also of its spec by somebody whom no webhook noted.
func auditLastEdits(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object) error {
	if err := deliverAudit(ctx, c, logger, obj); err != nil {
		return err
	}
	list := unrecordedEdits(obj)
	var next choristerv1alpha1.AuditedState
	audited := *auditSubjectOf(obj).audited
	if audited != nil {
		next = *audited.DeepCopy()
	}
	var last []audit.Event
	// Without a generation on record, chorister never saw it before the deletion. What it was is worth an event too.
	unseen := audited == nil || audited.Generation == 0
	if hasSpecEvents(obj) && (unseen || audited.Generation > 0 && unnamedEdits(obj, list) > 0) {
		var err error
		if last, err = specEvents(obj, specOf(obj).Interface(), &next); err != nil {
			return err
		}
		list = slices.DeleteFunc(list, func(e edits.Edit) bool { return e.What == edits.Spec }) // specEvents has them.
	}
	var isolations []audit.Event
	if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok { // As auditSpec says it: a domain is isolated and opened again meanwhile, too.
		next.Facts, isolations = isolationChanges(app)
		list = slices.DeleteFunc(list, isIsolation)
	}
	events := append(append(editEvents(obj, list), last...), isolations...)
	if unseen && !hasSpecEvents(obj) {
		events = nameUnseen(obj, events)
	}
	if len(events) == 0 {
		return nil
	}
	next.Edits = edits.Last(edits.Of(obj))
	// Also of a kind without specEvents. Without it, the next pass would take obj for unseen again, find no note that isn't on
	// record, and name somebody unknown beside the right one.
	if next.Generation != recordRefused || len(last) > 0 {
		next.Generation = editedGeneration(obj)
	}
	return recordChange(ctx, c, logger, obj, next, events...)
}

// nameUnseen says in the events about an object that wasn't on record before it was deleted that it did nothing.
// There is one about what it is now, also if no webhook noted who made it so.
func nameUnseen(obj client.Object, events []audit.Event) []audit.Event {
	const note = "it was deleted before chorister gave anything for it or had it on record, so nobody ever had anything by it"
	generation := strconv.FormatInt(editedGeneration(obj), 10)
	i := slices.IndexFunc(events, func(e audit.Event) bool {
		return e.Details["change"] == edits.Spec && e.Details["generation"] == generation
	})
	if i < 0 {
		details := map[string]string{"change": edits.Spec, "generation": generation, actorUnknownDetail: actorUnknownReason}
		noteRefused(details, obj, 0, isSpec)
		events = append(events, newAuditEvent(obj, editedAction(obj), auditActorUnknown, auditResultSuccess, details, generation))
		i = len(events) - 1
	}
	events[i].Details["note"] = note
	return events
}

// editedAction is the action of the events of editEvents.
func editedAction(obj client.Object) string {
	return strings.TrimPrefix(strings.TrimPrefix(auditSubjectOf(obj).kind, "Cho"), "Domain") + "Edited"
}

// hasSpecEvents tells whether auditSpec records the changes of this kind.
func hasSpecEvents(obj client.Object) bool {
	switch obj.(type) {
	case *choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoNetwork, *choristerv1alpha1.ChoCluster:
		return true
	}
	return false
}

// auditEnd records that an object goes. The finalizer has to stay until then.
func auditEnd(ctx context.Context, c client.Client, logger audit.Logger, obj client.Object, action string, details map[string]string) error {
	if err := auditLastEdits(ctx, c, logger, obj); err != nil {
		return err
	}
	actor, err := endedBy(ctx, c, obj, details)
	if err != nil {
		return err
	}
	return writeAudit(ctx, c, logger, obj, newAuditEvent(obj, action, actor, auditResultSuccess, details))
}
