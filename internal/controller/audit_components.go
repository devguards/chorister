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
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/redact"
)

// What runs in a sandbox is what gets promoted, so the audit log says who changed it. The
// record of that is in the status of the ChoSandbox: a component that is deleted can't keep
// one, and a finalizer would make its deletion wait for the log. The webhook notes who
// edits on the component, together with the edit, and who deletes in the status of the
// ChoSandbox. This compares the components with the record, so it also sees what the webhook
// didn't. A ChoNetwork isn't here, it has a record of its own.
//
// Several edits by one person within a moment are one event. A request for a promotion ends
// that, see recordedContent: what it copies is in other events than what came later.
//
// Nothing in the sandbox waits for this. While the log can't be written, the notes stay
// where they are until the events that were made before are in it.

const (
	actionComponentCreated = "SandboxComponentCreated"
	actionComponentChanged = "SandboxComponentChanged"
	actionComponentDeleted = "SandboxComponentDeleted"

	notSeenNote = "the controller did not see the component as this person left it"

	// componentInterval is how long several edits of one component are collected for one event
	// for each person. The first is recorded at once.
	componentInterval = 10 * time.Second

	// deletionTime is how long a deletion can take from the note of the webhook on. If the
	// component is still there then, something else refused the deletion.
	deletionTime = time.Minute

	// eventsAtOnce limits the events that are saved together in the status of a ChoSandbox.
	eventsAtOnce = 20
	// detailsAtOnce is the same for the length of their details. An object has 1.5 MiB at most.
	detailsAtOnce = 256 << 10
)

// componentChange is the events about one component, and what the record says after them.
type componentChange struct {
	component string
	uid       types.UID
	record    *choristerv1alpha1.AuditedComponent // nil if it is gone
	events    []audit.Event
	editors   map[string]time.Time // who made the changes, and since when

	// refused is a note about a deletion that didn't happen. There is nothing else then.
	refused *choristerv1alpha1.ComponentDeletion
}

// auditComponents records what changed in the sandbox since the last look, and returns when
// to look again.
func (r *ChoSandboxReconciler) auditComponents(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, namespace string, target client.Client) (time.Duration, error) {
	again := sandboxRequeueInterval
	content, err := readPromotionContent(ctx, target, namespace)
	if err != nil {
		return again, err
	}
	return r.auditContent(ctx, sandbox, namespace, target, content, false)
}

// auditContent is auditComponents for what was read from the sandbox. With atOnce it doesn't
// collect the edits of a moment.
func (r *ChoSandboxReconciler) auditContent(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, namespace string, target client.Client,
	content promotionContent, atOnce bool) (time.Duration, error) {
	again := sandboxRequeueInterval
	if err := r.checkEditors(ctx, sandbox, namespace, target, content); err != nil {
		return again, err
	}
	content = slices.DeleteFunc(slices.Clone(content), func(c promotedResource) bool {
		_, network := c.object.(*choristerv1alpha1.ChoNetwork)
		return network
	})

	there := map[types.UID]client.Object{}
	for _, c := range content {
		there[c.object.GetUID()] = c.object
	}
	// Those that are gone come first: another one may have the name now.
	changes, look, err := r.goneComponents(ctx, sandbox, namespace, target, there)
	if err != nil {
		return again, err
	}
	again = min(again, look)
	for _, c := range content {
		component := c.kind + "/" + c.object.GetName()
		known, ok := sandbox.Status.Components[component]
		if ok && known.UID != c.object.GetUID() {
			ok, known = false, choristerv1alpha1.AuditedComponent{}
		}
		if ok && known.Generation == editedGeneration(c.object) {
			continue
		}
		if left := time.Until(known.At.Add(componentInterval)); ok && left > 0 && !atOnce && sandbox.DeletionTimestamp.IsZero() {
			again = min(again, left)
			continue
		}
		now, err := r.newer(ctx, sandbox, target, c.object, known)
		if err != nil {
			return again, err
		}
		if now == nil {
			if atOnce {
				return again, fmt.Errorf("%s in namespace %s isn't yet as the audit log has it, because what chorister read of it is older", component, namespace)
			}
			again = min(again, time.Minute) // The cache says so when it has it.
			continue
		}
		change, err := editsOfComponent(sandbox, component, now, known)
		if err != nil {
			return again, err
		}
		changes = append(changes, change)
	}
	return again, r.recordComponents(ctx, sandbox, changes)
}

// goneComponents returns the changes for components that are gone, and when to look again.
// Notes about deletions of which nothing came are among them.
func (r *ChoSandboxReconciler) goneComponents(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, namespace string, target client.Client,
	there map[types.UID]client.Object) (changes []componentChange, again time.Duration, err error) {
	again = sandboxRequeueInterval
	gone := map[types.UID]string{}
	for component, known := range sandbox.Status.Components {
		if there[known.UID] == nil && !isNetwork(component) {
			gone[known.UID] = component
		}
	}
	notes := map[types.UID][]choristerv1alpha1.ComponentDeletion{}
	for _, d := range sandbox.Status.Deletions {
		obj := there[d.UID]
		left := time.Until(d.At.Add(deletionTime))
		switch {
		case obj == nil:
			gone[d.UID] = d.Component
			notes[d.UID] = append(notes[d.UID], d)
		case !obj.GetDeletionTimestamp().IsZero(): // The note stays until it is gone.
		case left > 0:
			again = min(again, left)
		default:
			changes = append(changes, componentChange{refused: &d})
		}
	}
	names := make([]types.UID, 0, len(gone))
	for uid := range gone {
		names = append(names, uid)
	}
	slices.SortFunc(names, func(a, b types.UID) int { return strings.Compare(gone[a]+string(a), gone[b]+string(b)) })
	for _, uid := range names {
		isGone, err := r.isGone(ctx, sandbox, target, namespace, gone[uid], uid)
		if err != nil {
			return nil, again, err
		}
		if !isGone { // The cache is behind. It says so when it has it.
			again = min(again, time.Minute)
			continue
		}
		changes = append(changes, eventsOfDeletion(sandbox, namespace, gone[uid], uid, notes[uid]))
	}
	return changes, again, nil
}

// recordComponents saves the changes and their events together, and writes the events to the log.
func (r *ChoSandboxReconciler) recordComponents(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, changes []componentChange) error {
	if sandbox.Status.Components == nil {
		sandbox.Status.Components = map[string]choristerv1alpha1.AuditedComponent{}
	}
	for len(changes) > 0 {
		var events []audit.Event
		for size := 0; len(changes) > 0 && len(events) < eventsAtOnce && size < detailsAtOnce; {
			change := changes[0]
			for _, e := range change.events {
				size += len(e.Details["spec"])
			}
			changes = changes[1:]
			events = append(events, change.events...)
			noteEditors(sandbox, change.editors)
			if change.refused != nil {
				sandbox.Status.Deletions = slices.DeleteFunc(sandbox.Status.Deletions, func(d choristerv1alpha1.ComponentDeletion) bool {
					return d.UID == change.refused.UID && d.User == change.refused.User
				})
				continue
			}
			if change.record != nil {
				sandbox.Status.Components[change.component] = *change.record
				continue
			}
			if sandbox.Status.Components[change.component].UID == change.uid {
				delete(sandbox.Status.Components, change.component)
			}
			sandbox.Status.Deletions = slices.DeleteFunc(sandbox.Status.Deletions, func(d choristerv1alpha1.ComponentDeletion) bool { return d.UID == change.uid })
		}
		var next choristerv1alpha1.AuditedState
		if sandbox.Status.Audited != nil {
			next = *sandbox.Status.Audited.DeepCopy()
		}
		sealEditors(sandbox)
		if err := recordChange(ctx, r.Client, r.AuditLogger, sandbox, next, events...); err != nil {
			return err
		}
	}
	return nil
}

// newer returns the component as the API server itself has it, or nil if there is nothing in it that isn't on record.
// After a start, obj can come from an API server that is behind, and be older than known: then chorister recorded the
// edits since, or that it is gone, and would find a change that nobody made.
func (r *ChoSandboxReconciler) newer(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, target client.Reader, obj client.Object,
	known choristerv1alpha1.AuditedComponent) (client.Object, error) {
	if sandbox.Status.Cluster == "" {
		target = r.live(target)
	}
	now := reflect.New(reflect.TypeOf(obj).Elem()).Interface().(client.Object)
	if err := target.Get(ctx, client.ObjectKeyFromObject(obj), now); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	// Not "older than known": whoever writes a high generation there would hide what comes after.
	if now.GetUID() != obj.GetUID() || now.GetUID() == known.UID && editedGeneration(now) == known.Generation {
		return nil, nil
	}
	return now, nil
}

// isGone asks the API server itself whether a component is gone, because a cache can be
// older than the record.
func (r *ChoSandboxReconciler) isGone(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, target client.Reader, namespace, component string, uid types.UID) (bool, error) {
	if sandbox.Status.Cluster == "" {
		target = r.live(target)
	}
	kind, name, _ := strings.Cut(component, "/")
	obj := &metav1.PartialObjectMetadata{}
	obj.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(kind))
	err := target.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, obj)
	if errors.IsNotFound(err) {
		return true, nil
	}
	return obj.UID != uid, err
}

// live returns what asks the API server of this cluster itself, or target without it.
func (r *ChoSandboxReconciler) live(target client.Reader) client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return target
}

// editedGeneration is the generation of obj after its last edit: a deletion adds one. Whatever
// compares with the generation on record has to use it, because a deletion can come while chorister
// works on an object that it read before.
func editedGeneration(obj client.Object) int64 {
	if !obj.GetDeletionTimestamp().IsZero() {
		return obj.GetGeneration() - 1
	}
	return obj.GetGeneration()
}

// editsOfComponent returns the events about the edits of a component since known, which is empty
// for a new one. The last of them shows what the component is now.
func editsOfComponent(sandbox *choristerv1alpha1.ChoSandbox, component string, obj client.Object, known choristerv1alpha1.AuditedComponent) (componentChange, error) {
	generation := editedGeneration(obj)
	notes := edits.Of(obj)
	change := componentChange{component: component, uid: obj.GetUID(), record: &choristerv1alpha1.AuditedComponent{
		UID: obj.GetUID(), Generation: generation, Edits: max(known.Edits, edits.Last(notes)), At: metav1.Now()}}
	list, missing := sinceRecord(notes, known, generation)
	change.editors = editorsIn(list, missing)

	details := map[string]string{"generation": strconv.FormatInt(generation, 10)}
	if known.Generation > 0 {
		details["previous.generation"] = strconv.FormatInt(known.Generation, 10)
	}
	last := edits.Edit{User: auditActorUnknown, What: edits.Spec}
	if len(list) > 0 && list[len(list)-1].Generation == generation {
		last, list = list[len(list)-1], list[:len(list)-1]
	} else {
		missing--
		// Also if the others have too many edits, see noteMissing: the last one has no name.
		noteEditor(change.editors, choristerv1alpha1.UnknownEditor, time.Now())
	}
	change.events = unseenEdits(sandbox, obj.GetNamespace(), component, list)
	since := func(e edits.Edit) bool { return e.Generation == 0 || e.Generation > known.Generation }
	if unseen := slices.IndexFunc(change.events, func(e audit.Event) bool { return e.Actor == auditActorUnknown }); unseen >= 0 {
		// Only a creation is in the list without a name, see sinceRecord. Then the last event is about the edits after it.
		noteRefused(change.events[unseen].Details, obj, known.Edits, func(e edits.Edit) bool { return e.What == edits.Creation })
		since = func(e edits.Edit) bool { return e.What != edits.Creation }
	}
	if last.User == auditActorUnknown {
		noteRefused(details, obj, known.Edits, since)
	}
	noteMissing(details, missing)
	shown, err := shownSpec(obj)
	if err != nil {
		return change, err
	}
	details["spec"], details["specHash"] = shown, hashText(shown)
	change.events = append(change.events, componentEvent(sandbox, obj.GetNamespace(), component, last, details))
	return change, nil
}

// eventsOfDeletion returns the events about a component that is gone, with those about edits
// that nobody had seen before.
func eventsOfDeletion(sandbox *choristerv1alpha1.ChoSandbox, namespace, component string, uid types.UID, notes []choristerv1alpha1.ComponentDeletion) componentChange {
	change := componentChange{component: component, uid: uid}
	known := sandbox.Status.Components[component]
	if known.UID != uid {
		known = choristerv1alpha1.AuditedComponent{}
	}
	details := map[string]string{}
	actor := auditActorUnknown
	var claimed []string
	why := ""
	notes = slices.DeleteFunc(slices.Clone(notes), func(d choristerv1alpha1.ComponentDeletion) bool {
		if edits.DeletionSealed(sandbox, d) {
			return false
		}
		claimed, why = append(claimed, d.User), edits.WhyDeletionRefused(sandbox, d)
		return true
	})
	if len(notes) == 0 {
		change.editors = editorsIn(nil, 1)
		details[actorUnknownDetail] = actorUnknownReason
		if sandbox.Status.Cluster != "" {
			details[actorUnknownDetail] = "the sandbox is on another cluster, which doesn't tell chorister who deletes a component"
		}
		noteClaimed(details, claimed, why)
	} else {
		last := notes[len(notes)-1]
		actor = last.User
		details["deletedAt"] = last.At.UTC().Format(time.RFC3339)
		others := make([]string, 0, len(notes)-1)
		for _, d := range notes[:len(notes)-1] {
			others = append(others, d.User)
		}
		if len(others) > 0 {
			details["alsoAskedToDelete"] = strings.Join(others, ", ")
		}
		if last.Earlier > 0 {
			details["earlierDeletions"] = fmt.Sprintf("%d others with this name, deleted by the same user while the audit log could not be written", last.Earlier)
			details["earlierEditors"] = strings.Join(last.EarlierEditors, ", ")
		}
		list, missing := sinceRecord(edits.OfNotes(last.Notes), known, last.Generation)
		change.editors = editorsIn(list, missing)
		for _, d := range notes {
			for _, user := range append(slices.Clone(d.EarlierEditors), d.User) {
				noteEditor(change.editors, user, d.At.Time)
			}
		}
		change.events = unseenEdits(sandbox, namespace, component, list)
		noteMissing(details, missing)
	}
	change.events = append(change.events, newComponentEvent(sandbox, namespace, component, actionComponentDeleted, actor, details))
	return change
}

// sinceRecord returns the notes that aren't on record, one for each person and kind of change,
// and how many edits up to generation have none. A new component always has its creation there.
func sinceRecord(notes []edits.Edit, known choristerv1alpha1.AuditedComponent, generation int64) (list []edits.Edit, missing int64) {
	list = edits.Merge(slices.DeleteFunc(notes, func(e edits.Edit) bool { return e.Seq <= known.Edits }))
	if known.Generation == 0 && !slices.ContainsFunc(list, func(e edits.Edit) bool { return e.What == edits.Creation }) {
		list = slices.Insert(list, 0, edits.Edit{User: auditActorUnknown, What: edits.Creation, Generation: 1, Count: 1})
	}
	missing = generation - known.Generation
	for _, e := range list {
		missing -= int64(e.Count)
	}
	return list, missing
}

func noteMissing(details map[string]string, missing int64) {
	if missing > 0 {
		reason := actorUnknownReason
		if details[claimedDetail] != "" {
			reason = details[actorUnknownDetail]
		}
		details["unknownEdits"] = fmt.Sprintf("%d more edits have no name: %s", missing, reason)
	} else if missing < 0 {
		// In another cluster the webhook doesn't know what is on record, and puts many notes together.
		details["note"] = "the numbers and fields can include earlier edits by the same person that are on record already"
	}
}

// unseenEdits returns the events about edits whose result the controller never saw.
func unseenEdits(sandbox *choristerv1alpha1.ChoSandbox, namespace, component string, list []edits.Edit) []audit.Event {
	var events []audit.Event
	for _, e := range list {
		events = append(events, componentEvent(sandbox, namespace, component, e,
			map[string]string{"generation": strconv.FormatInt(e.Generation, 10), "note": notSeenNote}))
	}
	return events
}

func componentEvent(sandbox *choristerv1alpha1.ChoSandbox, namespace, component string, e edits.Edit, details map[string]string) audit.Event {
	action := actionComponentChanged
	if e.What == edits.Creation {
		action = actionComponentCreated
	}
	if e.User == auditActorUnknown {
		if details[actorUnknownDetail] == "" {
			details[actorUnknownDetail] = actorUnknownReason
		}
	} else {
		maps.Copy(details, editDetails(e))
	}
	if len(e.Fields) > 0 {
		details["changedFields"] = strings.Join(e.Fields, ", ")
	}
	return newComponentEvent(sandbox, namespace, component, action, e.User, details)
}

// newComponentEvent goes by the sandbox for the application and the domain. What a component
// says about itself can be wrong.
func newComponentEvent(sandbox *choristerv1alpha1.ChoSandbox, namespace, component, action, actor string, details map[string]string) audit.Event {
	event := newAuditEvent(sandbox, action, actor, auditResultSuccess, details)
	event.Resource, event.Namespace = component, namespace
	details["sandbox"] = sandbox.Spec.Name
	if actor == auditActorController {
		details["account"] = edits.OwnAccount
	}
	return event
}

// shownSpec returns the spec of a component as the audit log may have it: without the values
// of variables, commands and labels.
func shownSpec(obj client.Object) (string, error) {
	data, err := json.Marshal(specOf(obj).Interface())
	if err != nil {
		return "", err
	}
	var spec any
	if err := json.Unmarshal(data, &spec); err != nil {
		return "", err
	}
	data, err = json.Marshal(redact.Fields(spec))
	return string(data), err
}
