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
	"encoding/json"
	goerrors "errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Kubernetes deletes an object when all that it names as its owners are gone, or never were. So whoever writes
// an owner on something deletes it, only later and under the name of the garbage collector. The admission rules refuse
// both for most of what is in production, but they can be off for a while, and the owner stays. So chorister takes off
// each owner that doesn't belong there, and says who wrote it. This comes before all else that it does for a component, also for an archived one.
//
//   - What chorister made with maker.put, and namespaces and the like: chorister compares the owners there too.
//   - The components of production, their volume claims and logins, and what StackGres has for a database: takeOwnersOff.
//   - In chorister's own namespace the end of the audit log and the key of the seals: freeOwnParts.
//   - What people declare beside components: the ChoCluster, applications, ChoNetworks, memberships, sandboxes and promotion
//     requests with freeDeclared, and requests to open something with freeOpenings.
//
// A right owner that is gone or going doesn't keep anything either: with only such ones left, Kubernetes deletes the object at once. So they go in the same
// patch as the foreign one, which may have been all that kept it.
//
// An owner with blockOwnerDeletion changes nothing: if somebody deletes that owner, it waits until this object is gone, or
// until it doesn't name the owner any more.

const ownersPath = "metadata.ownerReferences"

// belongs says whether something may have an owner.
type belongs func(metav1.OwnerReference) bool

func nobody(metav1.OwnerReference) bool { return false }

// only lets one object be the owner. Its UID alone says nothing: the garbage collector looks for the kind and the name that the
// owner has beside it, and takes it for gone if nothing is there.
func only(scheme *runtime.Scheme, object client.Object) belongs {
	kind, err := apiutil.GVKForObject(object, scheme)
	if err != nil { // Nothing that isn't in the scheme gets here.
		return nobody
	}
	return func(owner metav1.OwnerReference) bool {
		return isSameOwner(owner, *metav1.NewControllerRef(object, kind))
	}
}

func isSameOwner(a, b metav1.OwnerReference) bool {
	return a.UID == b.UID && a.Name == b.Name && a.Kind == b.Kind && a.APIVersion == b.APIVersion
}

// foreignOwners returns the owners that don't belong there.
func foreignOwners(there client.Object, may belongs) []metav1.OwnerReference {
	return slices.DeleteFunc(slices.Clone(there.GetOwnerReferences()), may)
}

// undeclaredOwners returns the owners of an object that chorister doesn't declare.
func undeclaredOwners(declared, there client.Object) []metav1.OwnerReference {
	return foreignOwners(there, func(owner metav1.OwnerReference) bool {
		return slices.ContainsFunc(declared.GetOwnerReferences(), func(o metav1.OwnerReference) bool { return isSameOwner(o, owner) })
	})
}

// shownOwners is how the status and the log show owners.
func shownOwners(owners []metav1.OwnerReference) any {
	all := make([]any, 0, len(owners))
	for _, owner := range owners {
		one := map[string]any{"name": owner.Name, "uid": string(owner.UID)}
		if owner.Kind != "" { // See ownersSeen.changed.
			one["apiVersion"], one["kind"] = owner.APIVersion, owner.Kind
		}
		if owner.Controller != nil {
			one["controller"] = *owner.Controller
		}
		if owner.BlockOwnerDeletion != nil {
			one["blockOwnerDeletion"] = *owner.BlockOwnerDeletion
		}
		all = append(all, one)
	}
	if len(all) == 0 {
		return nil
	}
	return all
}

// ownerWriter returns the note of the API server about who wrote one of these owners, the last one if there are more,
// or nil. Who wrote something else on the object later has nothing to do with it.
func ownerWriter(there client.Object, owners []metav1.OwnerReference) *metav1.ManagedFieldsEntry {
	all := ownerWriters(there, owners)
	if len(all) == 0 {
		return nil
	}
	return &all[len(all)-1]
}

// ownerWriters returns all those notes, the last one at the end.
func ownerWriters(there client.Object, owners []metav1.OwnerReference) (all []metav1.ManagedFieldsEntry) {
	for _, entry := range there.GetManagedFields() {
		var fields map[string]any
		if entry.Time == nil || entry.FieldsV1 == nil || json.Unmarshal(entry.FieldsV1.Raw, &fields) != nil {
			continue
		}
		written, _, _ := unstructured.NestedMap(fields, "f:metadata", "f:ownerReferences")
		if slices.ContainsFunc(owners, func(o metav1.OwnerReference) bool {
			_, ok := written[fmt.Sprintf("k:{%q:%q}", "uid", o.UID)]
			return ok
		}) {
			all = append(all, *entry.DeepCopy())
		}
	}
	slices.SortStableFunc(all, func(a, b metav1.ManagedFieldsEntry) int { return a.Time.Compare(b.Time.Time) })
	return all
}

// whoWroteOwners names that one, and says when it was, if that can be true. since is for doubtful.
func whoWroteOwners(there client.Object, owners []metav1.OwnerReference, since *metav1.Time) (by string, at *metav1.Time) {
	last := ownerWriter(there, owners)
	switch {
	case last == nil:
		return nameless, nil
	case last.Manager == ourName(): // Something added it to what chorister wrote.
		return itsWayOrNot, nil
	}
	one := writerOf(there, *last, since)
	return one.String(), authorship{named: []author{one}}.from()
}

// ownerGuard takes foreign owners off, for whoever keeps the finding with save. That comes first: afterwards nothing shows it.
type ownerGuard struct {
	client.Client
	save func(kind string, there client.Object, foreign, kept []metav1.OwnerReference) error
	// own, if there is one, returns the owners that the object has to have, which are put back.
	own func(ctx context.Context, there client.Object) ([]metav1.OwnerReference, error)
	// missing, if there is one, returns those of them that somebody took off and that are put back now.
	missing func(ctx context.Context, there client.Object) ([]metav1.OwnerReference, error)
	// staying, if there is one, returns those of the right owners that the object may keep. See ownersSeen.staying.
	staying func(ctx context.Context, there client.Object, right []metav1.OwnerReference) ([]metav1.OwnerReference, error)
}

// isRight says whether an object has no owner that doesn't belong there, and lacks none.
func (g *ownerGuard) isRight(ctx context.Context, there client.Object, foreign []metav1.OwnerReference) (bool, error) {
	if len(foreign) > 0 || g.missing == nil {
		return len(foreign) == 0, nil
	}
	missing, err := g.missing(ctx, there)
	return len(missing) == 0, err
}

// check looks at one object and returns whether it took something off or put something back.
func (g *ownerGuard) check(ctx context.Context, there client.Object, may belongs) (bool, error) {
	if !there.GetDeletionTimestamp().IsZero() {
		return false, nil
	}
	if right, err := g.isRight(ctx, there, foreignOwners(there, may)); right || err != nil {
		return false, err
	}
	kind, err := apiutil.GVKForObject(there, g.Scheme())
	if err != nil {
		return false, err
	}
	now := &unstructured.Unstructured{} // The cache may still have what chorister took off already.
	now.SetGroupVersionKind(kind)
	if err := g.Get(ctx, client.ObjectKeyFromObject(there), now); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	foreign := foreignOwners(now, may)
	if now.GetUID() != there.GetUID() {
		return false, nil
	}
	if right, err := g.isRight(ctx, now, foreign); right || err != nil {
		return false, err
	}
	// An object that is made anew meanwhile has other owners, and the patch is refused.
	kept := slices.DeleteFunc(slices.Clone(now.GetOwnerReferences()), func(o metav1.OwnerReference) bool { return !may(o) })
	if err := g.save(kind.Kind, now, foreign, kept); err != nil {
		return false, err
	}
	if g.own != nil {
		own, err := g.own(ctx, now)
		if err != nil {
			return false, err
		}
		kept = withOwners(kept, own)
	}
	if g.staying != nil {
		if kept, err = g.staying(ctx, now, kept); err != nil {
			return false, err
		}
	}
	// Only the owners, and only if they are still these. Else the next look sees the others.
	test := map[string]any{"op": "test", "path": "/metadata/ownerReferences", "value": now.Object["metadata"].(map[string]any)["ownerReferences"]}
	if len(now.GetOwnerReferences()) == 0 { // Nothing can be compared with a list that isn't there.
		test = map[string]any{"op": "test", "path": "/metadata/resourceVersion", "value": now.GetResourceVersion()}
	}
	patch, err := json.Marshal([]map[string]any{test, {"op": "add", "path": "/metadata/ownerReferences", "value": append([]metav1.OwnerReference{}, kept...)}})
	if err != nil {
		return false, err
	}
	undo := func() {}
	if len(foreign) > 0 {
		undo = deleted.takesOff(now)
	}
	if err := g.Patch(ctx, now, client.RawPatch(types.JSONPatchType, patch)); err != nil {
		undo()
		return false, client.IgnoreNotFound(fmt.Errorf("put the owners of %s %s right: %w", kind.Kind, there.GetName(), err))
	}
	ctrl.LoggerFrom(ctx).Info("Put the owners of an object right", "taken off", len(foreign), "kind", kind.Kind, "namespace", there.GetNamespace(), "name", there.GetName())
	there.SetResourceVersion(now.GetResourceVersion())
	there.SetOwnerReferences(now.GetOwnerReferences())
	return true, nil
}

// withOwners returns the owners in all, and those of more that aren't there yet. Only one can be the controller, else the API server refuses all of
// them. The one that is there stays it: that can have been StackGres or Kubernetes, and for the garbage collector all owners are the same.
func withOwners(all, more []metav1.OwnerReference) []metav1.OwnerReference {
	all = slices.Clone(all)
	for _, owner := range more {
		if !slices.ContainsFunc(all, func(o metav1.OwnerReference) bool { return o.UID == owner.UID }) {
			if slices.ContainsFunc(all, func(o metav1.OwnerReference) bool { return ptr.Deref(o.Controller, false) }) {
				owner.Controller = nil
			}
			all = append(all, owner)
		}
	}
	return all
}

// notPutRight is what takeOwnersOff returns if the owners of something couldn't be put right, but the status has all that was found.
type notPutRight struct{ error }

// goOn returns an error after which a look at a component can't go on. If only owners couldn't be put right, it can, and has to: whoever wrote an owner
// that is refused would else also keep the backups, the logins and the status from being looked at. The next look comes within a minute then.
func goOn(ctx context.Context, err error, next *time.Duration) error {
	var left notPutRight
	if !goerrors.As(err, &left) {
		return err
	}
	ctrl.LoggerFrom(ctx).Error(left.error, "Failed to put owners right")
	*next = uneditedInterval
	return nil
}

// comeBack has the next look come after next, if there is one and the result doesn't say sooner.
func comeBack(next *time.Duration, result *ctrl.Result, err *error) {
	if *err == nil && *next > 0 && (result.RequeueAfter == 0 || result.RequeueAfter > *next) {
		result.RequeueAfter = *next
	}
}

// takeOwnersOff does that for a component, and keeps in its status what it found. In a sandbox the component itself is somebody
// else's to give an owner to. See goOn for what it returns.
func takeOwnersOff(ctx context.Context, c client.Client, component client.Object) error {
	return takeAllOwnersOff(ctx, c, &ownersSeen{Client: c, component: component})
}

// takeOwnersOffHeld is for a component of which chorister changes nothing now, for example because its disk isn't encrypted and has to be. Else
// maker.put looks at what it made, and that, or the data in a volume, would go for a foreign owner just where it matters most.
func takeOwnersOffHeld(ctx context.Context, c client.Client, component client.Object) error {
	return takeAllOwnersOff(ctx, c, &ownersSeen{Client: c, component: component, held: true})
}

func takeAllOwnersOff(ctx context.Context, c client.Client, seen *ownersSeen) error {
	component := seen.component
	altered := alteredIn(component)
	saved := slices.Clone(*altered)
	last := func(kind string, there client.Object) *choristerv1alpha1.AlteredObject {
		return ownerFindingOf(*altered, kind, nameBeside(component, there))
	}
	db, isDatabase := component.(*choristerv1alpha1.ChoDatabase)
	missing := func(ctx context.Context, there client.Object) ([]metav1.OwnerReference, error) {
		if one := last(kindNameOf(there), there); one != nil && strings.Contains(one.By, tookOwnerOff) && time.Since(one.Written.Time) < uneditedInterval {
			return nil, nil // Something takes it off again and again, and two programs that put each other right would do that without end.
		}
		return seen.missing(ctx, there)
	}
	var unsaved error
	guard := &ownerGuard{Client: c, own: seen.own, missing: missing, staying: seen.staying, save: func(kind string, there client.Object, foreign, kept []metav1.OwnerReference) error {
		own, err := seen.own(ctx, there)
		if err != nil {
			return err
		}
		one := seen.finding(kind, there, foreign, kept, own)
		if before := last(kind, there); before != nil && (len(foreign) == 0 || strings.Contains(before.By, tookOwnerOff)) {
			one = withEarlier(*before, one)
		}
		if before := last(kind, there); before != nil && !before.PutBack && before.By == one.By && slices.Equal(before.Fields, one.Fields) && slices.Equal(before.Values, one.Values) {
			one = *before // It was refused then, and nothing is new. It is saved all the same: that fails if component isn't what it is now.
		}
		*altered = withFinding(ctx, c, component, *altered, one)
		sealRecord(component)
		if err := c.Status().Update(ctx, component); err != nil {
			unsaved = err
			return err
		}
		saved = slices.Clone(*altered)
		return nil
	}}
	seen.there = map[string]bool{}
	goes := func(there client.Object, may belongs) error {
		kind, err := apiutil.GVKForObject(there, c.Scheme())
		if err != nil {
			return err
		}
		now := &unstructured.Unstructured{} // The cache may still have what chorister took off before.
		now.SetGroupVersionKind(kind)
		if err := c.Get(ctx, client.ObjectKeyFromObject(there), now); err != nil || now.GetUID() != there.GetUID() {
			return client.IgnoreNotFound(err)
		}
		one, foreign := last(kind.Kind, now), foreignOwners(now, may)
		if len(foreign) == 0 {
			if one != nil && !one.PutBack {
				one.PutBack, one.Written = true, metav1.Now()
			}
			return nil
		}
		own, err := seen.own(ctx, now)
		if err != nil {
			return err
		}
		found := seen.finding(kind.Kind, now, foreign, foreignOwners(now, func(o metav1.OwnerReference) bool { return !may(o) }), own)
		if found.By = staying(found.By); one == nil || one.PutBack || one.By != found.By || !slices.Equal(one.Values, found.Values) {
			*altered = withFinding(ctx, c, component, *altered, found)
		}
		return nil
	}
	var refused []error
	check := func(there client.Object, may belongs) error {
		seen.there[kindNameOf(there)+"/"+nameBeside(component, there)] = true
		if !there.GetDeletionTimestamp().IsZero() {
			if component.GetDeletionTimestamp().IsZero() { // Else all of it goes, and the owners of that can be gone before.
				refused = append(refused, goes(there, may))
			}
			return nil
		}
		off, err := guard.check(ctx, there, may)
		if err != nil { // StackGres can refuse a change for a while, and the others have to be freed all the same.
			refused = append(refused, err)
		}
		one := last(kindNameOf(there), there)
		if err != nil || one == nil || one.PutBack {
			return nil
		}
		if !off { // It was refused before. Perhaps whoever wrote it took it off again.
			missing, err := seen.missing(ctx, there)
			if err != nil || len(missing) > 0 || len(foreignOwners(there, may)) > 0 {
				return nil // Whoever asks for the missing ones next says why that failed.
			}
		}
		one.PutBack, one.Written = true, metav1.Now()
		return nil
	}
	ns := &corev1.Namespace{}
	production := c.Get(ctx, client.ObjectKey{Name: component.GetNamespace()}, ns) == nil && ns.Labels[labelApplication] != "" && ns.Labels[labelSandbox] == ""
	if production {
		if err := check(component, nobody); err != nil {
			return err
		}
	}
	if isDatabase {
		seen.db, seen.sandbox, seen.now = db, ns.Labels[labelSandbox] != "", map[string][]string{}
	}
	if err := eachOwned(ctx, c, component, seen, check); err != nil {
		return err
	}
	for i := range *altered {
		one := &(*altered)[i]
		if !isOwnerFinding(*one) || one.PutBack || seen.there[one.Kind+"/"+one.Name] || one.Kind == kindClaim && !seen.claims {
			continue
		}
		if isGoing := strings.HasSuffix(one.By, staysOn); isGoing || one.Kind == kindClaim { // It is gone.
			if one.PutBack, one.Written = true, metav1.Now(); !isGoing && !strings.HasPrefix(one.By, tookOwnerOff) {
				one.By = staying(one.By)
			}
		}
	}
	told := func() {}
	if isDatabase {
		told = seen.lost(ctx, altered)
	}
	refused = append(refused, seen.err) // The next look can tell.
	// Whoever makes what a component consists of says itself what is right again.
	*altered = slices.DeleteFunc(*altered, func(one choristerv1alpha1.AlteredObject) bool {
		return isOwnerFinding(one) && one.PutBack && !staysThere(ctx, c, component, one)
	})
	noted := false
	if isDatabase && !maps.EqualFunc(db.Status.Owners, seen.now, slices.Equal) {
		db.Status.Owners, noted = seen.now, true
	}
	if noted || !equality.Semantic.DeepEqual(saved, *altered) {
		sealRecord(component)
		if unsaved = goerrors.Join(unsaved, c.Status().Update(ctx, component)); unsaved == nil {
			told()
		}
	}
	if err := goerrors.Join(refused...); unsaved != nil || err == nil {
		return goerrors.Join(err, unsaved)
	} else {
		return notPutRight{err}
	}
}

// ownerFindingOf returns what was found last about the owners of an object, or nil.
func ownerFindingOf(altered []choristerv1alpha1.AlteredObject, kind, name string) *choristerv1alpha1.AlteredObject {
	for i := range altered {
		if one := &altered[i]; one.Kind == kind && one.Name == name && isOwnerFinding(*one) {
			return one
		}
	}
	return nil
}

// finding says what was wrong with the owners of an object, and who wrote the foreign ones.
func (s *ownersSeen) finding(kind string, there client.Object, foreign, kept, own []metav1.OwnerReference) choristerv1alpha1.AlteredObject {
	now := metav1.Now()
	field := []changedField{s.changed(kind, there, kept, own)}
	one := choristerv1alpha1.AlteredObject{Kind: kind, Name: nameBeside(s.component, there), Fields: namesOf(field), Values: valuesOf(field), Since: now, Written: now}
	switch {
	case len(foreign) > 0:
		one.By, one.From = whoWroteOwners(there, foreign, nil)
		if why := stateOf(there).causeOf(foreign); len(why.by) > 0 && len(why.later) > 0 { // It is being deleted, and that need not be for those.
			one.By, one.From = why.names(), why.from()
		}
		one.By = s.explain(kind, there, foreign, one.By)
	case s.db != nil:
		one.By = ownerTakenOff
	default:
		one.By = tookOwnerOff
	}
	return one
}

const (
	// tookOwnerOff is who it was if an owner is off and no other was written.
	tookOwnerOff = "somebody who took the owner off, and nobody knows who: the API server doesn't note that"
	// ownerTakenOff is that for what StackGres or Kubernetes made.
	ownerTakenOff = tookOwnerOff + ". It can also have been StackGres or Kubernetes itself"
)

// staysOn is how it goes on after who wrote an owner on something that is being deleted. chorister takes none off there: that saves nothing any more,
// and who wrote it would be gone from the object with it.
const staysOn = "It is being deleted, and that owner stays on it until it is gone"

// staying says that of who wrote an owner, also if there is no room for all of that.
func staying(by string) string {
	return redact.Sprintf("%s. %s", cutTo(by, maxBy-2*len(staysOn)-100), staysOn)
}

// withEarlier returns what was found now about the owners of an object together with what was found a moment ago, which perhaps nobody has
// read yet. If something takes the same owner off again and again, it stays the same finding.
func withEarlier(last, now choristerv1alpha1.AlteredObject) choristerv1alpha1.AlteredObject {
	isKnown := func(v choristerv1alpha1.AlteredValue) bool { return slices.Contains(last.Values, v) }
	if time.Since(last.Written.Time) >= 2*uneditedInterval && !slices.ContainsFunc(now.Values, isKnown) {
		return now
	}
	now.Since, now.By = last.Since, joinBy(last.By, now.By)
	if last.From != nil {
		now.From = last.From
	}
	if slices.ContainsFunc(now.Values, isKnown) {
		now.Values = last.Values
	} else {
		now.Values = append(slices.Clone(last.Values), now.Values...)
	}
	return now
}

// freeOf takes the foreign owners off an object whose changes are events about obj, and puts that on record there first. Before
// obj has a record, there is nothing to put it in: saving the first one wakes chorister, and then it does this.
func freeOf(ctx context.Context, c client.Client, obj, there client.Object, may belongs) error {
	if *auditSubjectOf(obj).audited == nil {
		return nil
	}
	itself := obj == there
	guard := &ownerGuard{Client: c, save: func(kind string, there client.Object, foreign, kept []metav1.OwnerReference) error {
		event := ownerEvent(obj, kind, there, foreign, kept)
		if _, ofCluster := obj.(*choristerv1alpha1.ChoCluster); !ofCluster || itself { // Of the rest, people declare each one.
			event.Action, event.Domain = actionTrapped, auditSubjectOf(obj).domain
		}
		return saveRepeated(ctx, c, obj, event)
	}}
	_, err := guard.check(ctx, there, may)
	return err
}

const kindOpeningRequest = "ChoOpeningRequest"

func ownerEvent(obj client.Object, kind string, there client.Object, foreign, kept []metav1.OwnerReference) audit.Event {
	field := changedField{path: ownersPath, was: shownOwners(kept), is: shownOwners(there.GetOwnerReferences())}
	// The application owns a request to open something. If only others are left there, somebody may have replaced that one.
	field.wasUnknown = kind == kindOpeningRequest && len(kept) == 0
	look := lookedAt{did: "was changed", fields: []changedField{field}}
	if last := ownerWriter(there, foreign); last != nil {
		look.last = *last
	}
	return putRightEvent(obj, there, there, schema.GroupVersionKind{Kind: kind}, look,
		"Kubernetes deletes it when all its owners are gone, so chorister takes off the one that somebody wrote there")
}

// actionTrapped says that Kubernetes would have deleted for an owner what people declared.
const actionTrapped = "ForeignOwnerFound"

// freeDeclared does that for obj itself. The webhooks let nobody write an owner on one of these. An error other than a conflict
// must not keep access from ending in time, and the next look tries again.
func freeDeclared(ctx context.Context, c client.Client, obj client.Object) error {
	return onlyConflict(ctx, obj, freeOf(ctx, c, obj, obj, nobody))
}

func onlyConflict(ctx context.Context, obj client.Object, err error) error {
	if err == nil || errors.IsConflict(err) {
		return err
	}
	ctrl.LoggerFrom(ctx).Error(err, "Failed to take a foreign owner off", "namespace", obj.GetNamespace(), "name", obj.GetName())
	return nil
}

// freeOpenings does it for the requests to open something for an application. They go with it, so it owns them.
func (r *ChoApplicationReconciler) freeOpenings(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	list := &choristerv1alpha1.ChoOpeningRequestList{}
	if err := r.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
		return err
	}
	for i := range list.Items {
		req := &list.Items[i]
		// One from before belongs to an earlier application with this name. It opens nothing for this one.
		if req.Spec.Application != app.Name || req.CreationTimestamp.Before(&app.CreationTimestamp) {
			continue
		}
		if err := onlyConflict(ctx, req, freeOf(ctx, r.Client, app, req, only(r.Scheme, app))); err != nil {
			return err
		}
	}
	return nil
}

// freeOwnParts does that for what chorister can't go on without: if the end of the audit log is lost, nothing shows any more what was cut off
// there, and without the key of the seals the next start takes all that was approved for forged. It also says if one of them was deleted.
func (r *ChoClusterReconciler) freeOwnParts(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	secret := &corev1.Secret{}
	for _, part := range []struct {
		fact, name string
		there      client.Object
	}{{headFact, audit.HeadName, &corev1.ConfigMap{}}, {sealKeyFact, vouch.SecretName, secret}} {
		err := r.Get(ctx, client.ObjectKey{Namespace: Namespace(), Name: part.name}, part.there)
		if client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("read who owns %s: %w", part.name, err)
		}
		gone := err != nil
		if part.there == client.Object(secret) {
			err = r.keepSealKey(ctx, cluster, secret, gone)
		} else {
			err = r.checkOwnPart(ctx, cluster, ownPart{prefix: part.fact, name: part.name, there: part.there, gone: gone, then: "If chorister ran on, it goes on with the end that it has in memory, which is AuditLogEndPutBack in the log. After a start it has none and numbers from 1 again, which is AuditLogBegunAgain"})
		}
		if err != nil {
			return err
		}
		if gone || part.there == client.Object(secret) && !vouch.Usable(secret) { // That one is deleted too.
			continue
		}
		if err := freeOf(ctx, r.Client, cluster, part.there, nobody); err != nil {
			return err
		}
	}
	return nil
}

const (
	// headFact and sealKeyFact mark in the facts of the ChoCluster which objects these are. Another UID says that one was deleted, also if
	// that was while chorister wasn't running.
	headFact    = "auditHead="
	sealKeyFact = "sealKey="
	// sealKeyMark comes before what says which key it was, see vouch.Mark, or markUnknown. It isn't in sealKeyFact, because an older
	// version would take that for another Secret.
	sealKeyMark = "sealKeyMark="
	markUnknown = "unknown"

	// conditionSealKey says what became of the key of the seals after somebody deleted it. Before that, there is none.
	conditionSealKey = "SealKeyKept"
	keyIsAnother     = "AnotherKey"
	keyIsUseless     = "NoUsableKey"
)

// keepSealKey puts the key back that this process has in memory. The event comes first, as nothing shows it later. But the key comes back also
// if that can't be saved: this process can end at any time, and the next one would make a new key.
//
// A Secret with a key that is too short, or without one, is as good as gone. It is deleted, as nobody can change what is in an immutable one.
//
// Whether a key is the same as before, only the mark on record says. That this process has it says nothing: a start makes a new key if there is none.
func (r *ChoClusterReconciler) keepSealKey(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, secret *corev1.Secret, gone bool) error {
	had := ptr.Deref(meta.FindStatusCondition(cluster.Status.Conditions, conditionSealKey), metav1.Condition{})
	known, now := knownFact(cluster, sealKeyFact), sealKeyFact+string(secret.UID)
	mark, before := sealKeyMark+vouch.Mark(), knownFact(cluster, sealKeyMark)
	part := ownPart{prefix: sealKeyFact, name: vouch.SecretName, there: secret, gone: gone}
	replaced, isOurs := known != "" && (gone || known != now), !gone && vouch.IsKey(secret)
	useless := !gone && !isOurs && !vouch.Usable(secret)
	// What chorister found instead of a key at a start, or while nobody led. That Secret is gone, and only this one says so.
	uid, instead := vouch.InPlaceOf(secret)
	// The data of an immutable Secret stays as it is. So if it is the one on record and nobody said that there is another key, a mark that doesn't fit isn't chorister's.
	changeable := !gone && known == now && !ptr.Deref(secret.Immutable, false) && had.Reason != keyIsAnother

	var condition metav1.Condition
	switch another := before != "" && before != mark && before != sealKeyMark+markUnknown; {
	case gone && (replaced || had.Status == metav1.ConditionFalse):
		part.then = "chorister puts the key that it has in its memory back"
		condition = keyCondition(metav1.ConditionFalse, "Deleted", "Secret %s/%s was deleted, and chorister has its key only in memory. It puts that one back. As long as this is False, don't start chorister again: "+
			"it would make another key, and all that was approved would count as forged. "+whoDeletedKey)
	case gone:
	case useless:
		part.gone = true // so that the one which chorister makes is no news
		part.then = "The Secret there has no key that chorister can use. " + vouch.Origin(secret) + ". chorister deletes it and puts the key that it has in its memory back"
		if known == now {
			part.did = "was changed"
		} else if known == "" && had.Reason != keyIsUseless {
			part.did = "was changed or replaced"
		}
		condition = keyCondition(metav1.ConditionFalse, keyIsUseless, "Secret %s/%s has no key that chorister can use, and chorister has its key only in memory. It deletes that Secret and puts its key back. As long as this is False, "+
			"don't start chorister again: it would make another key, and all that was approved would count as forged. "+whoDeletedKey)
	case !isOurs && (replaced || changeable):
		part.then = "Another key is there. chorister starts again with that one, and what it approved and wrote before counts as forged"
		if changeable {
			part.did = "was changed"
		}
		condition = keyCondition(metav1.ConditionFalse, keyIsAnother, "Another key is in Secret %s/%s than before. chorister starts again with that one. What it approved and wrote before counts as forged. "+
			"If you have the Secret from before, put it back. "+whoDeletedKey)
	case !isOurs:
	case another && (known != now || changeable || had.Reason == keyIsAnother):
		part.then = "Another key is there than before. " + keySince() + ", and what it approved and wrote with the one before counts as forged. " +
			"What somebody changed after chorister last looked with the one before, and before it looks with this one, can be missing in the log. " +
			"That there was another one comes from a record without a seal of this key, so ClusterRecordRefused is in the log too"
		switch {
		case known != now:
			part.did = wasDeleted
		case changeable:
			part.did = "was changed"
		default: // It is on record what happened, but not since when chorister has this key.
			part.did = "isn't the one from before"
		}
		condition = anotherKey()
	case had.Reason == keyIsAnother && known == now:
		condition = anotherKey()
	case before == sealKeyMark+markUnknown && replaced:
		part.then = "Nobody knows whether the key there is the one from before, because the record doesn't say which that was. " + keySince() + ". If it is another one, what chorister approved and wrote before counts as forged"
		condition = keyNotCompared()
	case before == sealKeyMark+markUnknown && had.Status == metav1.ConditionFalse,
		// An older version said this about each key that it had at the start. Only what chorister puts back is younger than its key.
		(before == "" || before == sealKeyMark+markUnknown) && had.Status == metav1.ConditionTrue && known == now && !vouch.Since().Before(secret.CreationTimestamp.Time):
		condition = keyNotCompared()
	case replaced || had.Status == metav1.ConditionFalse:
		part.then = "The same key is there again, so all that chorister sealed with it still counts"
		condition = keyCondition(metav1.ConditionTrue, "PutBack", "Secret %s/%s was deleted. The same key is there again, so all that chorister sealed with it still counts. "+whoDeletedKey)
	}
	if instead != "" && isOurs {
		if known != now {
			part.then += ". " + instead
			if known == sealKeyFact+uid {
				part.did = "was changed"
			}
		}
		if condition.Type != "" {
			condition.Message += ". " + instead
		}
	}
	if condition.Type != "" {
		setCondition(&cluster.Status.Conditions, condition)
	}
	if isOurs || before == "" { // Without a mark, the seal of the record is what says that it was this key.
		part.mark = mark
	}
	err := r.checkOwnPart(ctx, cluster, part)
	var back *corev1.Secret
	var failed error
	switch {
	case gone:
		back, failed = vouch.PutBack(ctx, r.Client, Namespace())
	case useless:
		back, failed = vouch.PutInPlaceOf(ctx, r.Client, secret)
	default:
		return err
	}
	if err = goerrors.Join(err, failed); err != nil || back == nil {
		return err
	}
	return r.keepSealKey(ctx, cluster, back, false) // So that it is known from now on. The cache can take a moment.
}

const whoDeletedKey = "MadeByChoristerChanged in the audit log says what is known of who did it"

// keyCondition takes a message that has a place for the namespace and the name of the Secret.
func keyCondition(status metav1.ConditionStatus, reason, message string) metav1.Condition {
	return metav1.Condition{Type: conditionSealKey, Status: status, Reason: reason, Message: fmt.Sprintf(message, Namespace(), vouch.SecretName)}
}

func anotherKey() metav1.Condition {
	return keyCondition(metav1.ConditionFalse, keyIsAnother, "Another key is in Secret %s/%s than before. "+keySince()+". What it approved and wrote with the one before counts as forged. "+
		"If you have the Secret from before, put it back. "+whoDeletedKey)
}

func keyNotCompared() metav1.Condition {
	return keyCondition(metav1.ConditionUnknown, "NotCompared", "Secret %s/%s was deleted at some time. Nobody knows whether the key there is the one from before, because the record doesn't say which that was. "+
		keySince()+". If it is another one, what chorister approved and wrote before counts as forged. "+whoDeletedKey)
}

func keySince() string {
	if since := vouch.Since(); !since.IsZero() {
		return "chorister has this one since " + since.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	return "Nobody knows since when chorister has this one"
}

// keyFacts are what a record says about the key. It can be without a good seal: then it is only good to compare, and nobody
// can write the mark of a key without having that key.
func keyFacts(audited *choristerv1alpha1.AuditedState) (facts []string) {
	mark := sealKeyMark + markUnknown
	for _, fact := range auditedFacts(audited) {
		if strings.HasPrefix(fact, sealKeyFact) && len(facts) == 0 {
			facts = append(facts, fact)
		} else if strings.HasPrefix(fact, sealKeyMark) {
			mark = fact
		}
	}
	return append(facts, mark)
}

func knownFact(cluster *choristerv1alpha1.ChoCluster, prefix string) string {
	facts := auditedFacts(cluster.Status.Audited)
	if i := slices.IndexFunc(facts, func(fact string) bool { return strings.HasPrefix(fact, prefix) }); i >= 0 {
		return facts[i]
	}
	return ""
}

// ownPart is what is known of one of these.
type ownPart struct {
	prefix, name string
	there        client.Object
	gone         bool
	// then says in the event what comes of it.
	then string
	// did says what happened, if there is an event also with the same one on record, or none. Otherwise the first one is no news.
	did string
	// mark is the fact that says which key it is, or "" to leave that as it is.
	mark string
}

// checkOwnPart puts on record that one of these isn't the one from before, and who had written an owner on that.
func (r *ChoClusterReconciler) checkOwnPart(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, part ownPart) error {
	known, now := knownFact(cluster, part.prefix), part.prefix+string(part.there.GetUID())
	if part.gone {
		now = ""
	}
	mark := knownFact(cluster, sealKeyMark)
	if part.mark == "" {
		part.mark = mark
	}
	if cluster.Status.Audited == nil || known == now && mark == part.mark && part.did == "" {
		return nil
	}
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = slices.DeleteFunc(next.Facts, func(fact string) bool { return fact == known || fact == mark })
	for _, fact := range []string{now, part.mark} {
		if fact != "" {
			next.Facts = append(next.Facts, fact)
		}
	}
	slices.Sort(next.Facts)
	var events []audit.Event
	if known != "" && known != now || part.did != "" {
		kind := kindNameOf(part.there)
		look, how := lookedAt{did: cmp.Or(part.did, wasDeleted)}, ""
		named := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: part.name}}
		if look.did == wasDeleted {
			last := deleted.of(ctx, kind, Namespace(), part.name, strings.TrimPrefix(known, part.prefix))
			text, why := last.goneText(nobody)
			how = text + ". "
			if look.why = why; len(why.owners) > 0 {
				look.fields = []changedField{{path: ownersPath, is: shownOwners(why.owners)}}
			}
		}
		events = calm(cluster, &next.Repeated, func(e audit.Event) audit.Event { return e },
			[]audit.Event{putRightEvent(cluster, named, named, schema.GroupVersionKind{Kind: kind}, look, how+part.then)})
	}
	return saveChange(ctx, r.Client, cluster, next, events...)
}

// ownPartsTrapped lets through that somebody wrote an owner on one of these, that one is gone, and that there is no key any more in the Secret for it.
var ownPartsTrapped = predicate.And(predicate.Or(ownersChanged, goes, hasNoKey), predicate.NewPredicateFuncs(func(o client.Object) bool {
	return o.GetNamespace() == Namespace() && (o.GetName() == audit.HeadName || o.GetName() == vouch.SecretName)
}))

var hasNoKey = predicate.NewPredicateFuncs(func(o client.Object) bool {
	secret, isSecret := o.(*corev1.Secret)
	return isSecret && !vouch.Usable(secret)
})

// isOwnerFinding says whether only the owners of an object were wrong.
func isOwnerFinding(one choristerv1alpha1.AlteredObject) bool {
	return len(one.Fields) == 1 && one.Fields[0] == ownersPath
}

// eachOwned hands over what a component would lose with a foreign owner, but for what maker.put looks at, and says who may own it.
func eachOwned(ctx context.Context, c client.Client, component client.Object, seen *ownersSeen, check func(client.Object, belongs) error) error {
	namespace, set, stackGresOnly := component.GetNamespace(), component.GetName(), false
	var secrets []string
	switch o := component.(type) {
	case *choristerv1alpha1.ChoDatabase:
		set, stackGresOnly = sgClusterName(o), true
		secrets = []string{loginSecret(o), compiler.BackupSecretName(o)}
	case *choristerv1alpha1.ChoCache:
		secrets = []string{cacheSecret(o)}
	case *choristerv1alpha1.ChoQueue:
		secrets = []string{queueSecret(o)}
	}
	for _, name := range secrets {
		secret := &corev1.Secret{}
		if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, secret); errors.IsNotFound(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("read a login: %w", err)
		}
		if err := check(secret, only(c.Scheme(), component)); err != nil {
			return err
		}
	}
	if db, ok := component.(*choristerv1alpha1.ChoDatabase); ok {
		for i := range db.Status.Consumers {
			secret, err := consumerSecret(ctx, c, db, &db.Status.Consumers[i])
			if err != nil {
				return fmt.Errorf("read the login of a consumer: %w", err)
			}
			if secret.ResourceVersion == "" || !isLoginTo(db, secret) {
				continue
			}
			if err := check(secret, nobody); err != nil { // Its database is in another namespace, and can't own it.
				return err
			}
		}
	}
	if seen.held {
		if err := seen.eachWritten(ctx, check); err != nil {
			return err
		}
	}
	l := lifecycleOf(component)
	if l == nil { // A ChoCompute has none, and no volume.
		return nil
	}

	statefulSet := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: set}, statefulSet); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("read a StatefulSet: %w", err)
	}
	isSet := only(c.Scheme(), statefulSet)
	storage, isStorage := component.(*choristerv1alpha1.ChoStorage)
	// The volume of a queue or a cache has to outlive its StatefulSet, and so that one says that it doesn't own it. With the StatefulSet or the
	// component as its owner, the data would go as soon as somebody deletes one of them. If somebody has the StatefulSet say otherwise,
	// Kubernetes writes that owner, and would do so again and again. chorister puts the StatefulSet right first then.
	mayOwnClaim := func(owner metav1.OwnerReference) bool {
		policy := statefulSet.Spec.PersistentVolumeClaimRetentionPolicy
		return policy != nil && policy.WhenDeleted == appsv1.DeletePersistentVolumeClaimRetentionPolicyType && isSet(owner)
	}
	if stackGresOnly {
		seen.set = statefulSet
		if statefulSet.UID != "" {
			if err := seen.check(ctx, statefulSet, check, sgClusterGVK); err != nil {
				return err
			}
		}
		if err := eachOfStackGres(ctx, c, namespace, set, seen, check); err != nil {
			return err
		}
	}
	if isStorage && !l.archived() && !seen.held && usesDisk(component) {
		return nil // maker.put does it.
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	seen.claims = true
	for i := range claims.Items {
		claim := &claims.Items[i]
		if !l.isVolume(claim) {
			continue
		}
		var err error
		if isStorage {
			err = check(claim, seen.mayOwnVolume(storage, claim))
		} else if stackGresOnly {
			err = seen.check(ctx, claim, check, sgClusterGVK, statefulSetGVK)
		} else {
			err = check(claim, mayOwnClaim)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// eachOfStackGres does that for the objects of StackGres of a database. What chorister makes there has no owner at all, see
// deleteCluster, and the defaults of StackGres have the SGCluster.
func eachOfStackGres(ctx context.Context, c client.Client, namespace, cluster string, seen *ownersSeen, check func(client.Object, belongs) error) error {
	type one struct {
		kind schema.GroupVersionKind
		name string
		made bool // by StackGres
	}
	all := make([]one, 0, 3+len(madeForDatabases))
	all = append(all, one{sgPoolingConfigGVK, cluster + "-default", true}, one{sgScriptGVK, cluster + "-default", true},
		one{sgPostgresConfigGVK, defaultPostgresConfig(cluster), true})
	for _, kind := range madeForDatabases {
		all = append(all, one{kind, cluster, false})
	}
	for _, o := range all {
		there := &unstructured.Unstructured{}
		there.SetGroupVersionKind(o.kind)
		if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: o.name}, there); errors.IsNotFound(err) || isNoMatchError(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("read %s %s: %w", o.kind.Kind, o.name, err)
		}
		var err error
		if o.made {
			err = seen.check(ctx, there, check, sgClusterGVK)
		} else {
			err = check(there, nobody)
		}
		if err != nil {
			return err
		}
	}
	backups := &unstructured.UnstructuredList{}
	backups.SetGroupVersionKind(sgBackupGVK)
	if err := c.List(ctx, backups, client.InNamespace(namespace)); isNoMatchError(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("list SGBackups: %w", err)
	}
	for i := range backups.Items {
		of, _, _ := unstructured.NestedString(backups.Items[i].Object, "spec", "sgCluster")
		if of != cluster && of != namespace+"."+cluster {
			continue
		}
		// The script of StackGres that makes the scheduled ones, create-backup.sh, gives them no owner either: they shall outlive what made
		// them, and the SGCluster too.
		if err := check(&backups.Items[i], nobody); err != nil {
			return err
		}
	}
	return nil
}

// ownersChanged lets through that an object has other owners. The generation says nothing of that.
var ownersChanged = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		return !equality.Semantic.DeepEqual(e.ObjectOld.GetOwnerReferences(), e.ObjectNew.GetOwnerReferences())
	},
}

// claimHolder wakes the caches or the queues that a volume claim is from.
func claimHolder(c client.Client, list client.ObjectList) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, claim client.Object) (requests []reconcile.Request) {
		all := list.DeepCopyObject().(client.ObjectList)
		if err := c.List(ctx, all, client.InNamespace(claim.GetNamespace())); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "Failed to list who has a volume claim")
			return nil
		}
		_ = meta.EachListItem(all, func(o runtime.Object) error {
			holder := o.(client.Object)
			if strings.HasPrefix(claim.GetName(), "data-"+holder.GetName()+"-") {
				requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(holder)})
			}
			return nil
		})
		return requests
	})
}
