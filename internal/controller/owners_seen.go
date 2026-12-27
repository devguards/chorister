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
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

var statefulSetGVK = appsv1.SchemeGroupVersion.WithKind(kindStatefulSet)

// ownersSeen tells the owners that StackGres and Kubernetes write on what belongs to a database from forged ones.
//
// An owner counts if it is there with that UID. One that isn't can be honest all the same: an SGCluster is made anew after it was
// lost, and what the one before had names that one until Kubernetes has collected it. A forged owner looks just like that. So
// status.owners has for each object the owners that chorister saw on it while they were there. Only those may be gone.
type ownersSeen struct {
	client.Client
	component client.Object
	// held says that chorister changes nothing of the component now, so maker.put doesn't look at what it made before.
	held bool
	// there is what was looked at now, as "kind/name", and claims says that all volume claims are among that.
	there  map[string]bool
	claims bool

	// The rest is for a database only.
	db      *choristerv1alpha1.ChoDatabase
	sandbox bool
	set     *appsv1.StatefulSet // as the cache has it
	now     map[string][]string // the next status.owners
	err     error               // why it couldn't tell. Those owners stay until it can.
}

// ofController follows the UID in status.owners if that owner is the controller of the object.
const ofController = " controller"

func ownerEntry(owner metav1.OwnerReference) string {
	if ptr.Deref(owner.Controller, false) {
		return string(owner.UID) + ofController
	}
	return string(owner.UID)
}

// hadOwner says whether status.owners has an owner for an object.
func hadOwner(had []string, uid types.UID) bool {
	return slices.ContainsFunc(had, func(entry string) bool { return strings.TrimSuffix(entry, ofController) == string(uid) })
}

func ownersKey(kind string, there client.Object) string {
	return kind + "/" + there.GetName() + "/" + string(there.GetUID())
}

// check hands over an object that only the SGCluster or StatefulSet of the database may own, and notes who does.
func (s *ownersSeen) check(ctx context.Context, there client.Object, check func(client.Object, belongs) error, kinds ...schema.GroupVersionKind) error {
	gvk, err := s.GroupVersionKindFor(there)
	if err != nil {
		return err
	}
	key := ownersKey(gvk.Kind, there)
	had := s.db.Status.Owners[key]
	// An earlier database with this name left it, and Kubernetes is about to collect it for its dead owner.
	earlier := isEarlier(s.db, there, s.sandbox)
	may := func(owner metav1.OwnerReference) bool {
		i := slices.IndexFunc(kinds, func(kind schema.GroupVersionKind) bool { return s.isNamed(owner, kind) })
		return i >= 0 && (earlier || hadOwner(had, owner.UID) || s.isThere(ctx, kinds[i], owner))
	}
	s.now[key] = []string{}
	if err := check(there, may); err != nil {
		return err
	}
	if earlier {
		delete(s.now, key)
		return nil
	}
	for _, owner := range there.GetOwnerReferences() {
		if may(owner) && s.err == nil || hadOwner(had, owner.UID) {
			s.now[key] = append(s.now[key], ownerEntry(owner))
		}
	}
	missing, err := s.missing(ctx, there)
	if err != nil {
		s.err = err
	}
	// They couldn't be put right, or not yet, and the next look has to know what was there before.
	if len(missing) > 0 || err != nil || len(foreignOwners(there, may)) > 0 {
		for _, entry := range had {
			if !hadOwner(s.now[key], types.UID(strings.TrimSuffix(entry, ofController))) {
				s.now[key] = append(s.now[key], entry)
			}
		}
	}
	return nil
}

// lost puts what of the database Kubernetes deleted for an owner that somebody wrote there into altered. The rules were off then, and
// it was faster than chorister. The caller saves that, and calls told afterwards. What chorister makes with maker.put isn't here, see noteDeleted.
func (s *ownersSeen) lost(ctx context.Context, altered *[]choristerv1alpha1.AlteredObject) (told func()) {
	var all []lastState
	namespaces := []string{s.db.Namespace}
	for i := range s.db.Status.Consumers {
		if one := &s.db.Status.Consumers[i]; !slices.Contains(namespaces, one.Application+"-"+one.Domain) {
			namespaces = append(namespaces, one.Application+"-"+one.Domain)
		}
	}
	for _, namespace := range namespaces {
		for _, one := range deleted.owned(namespace) {
			may := s.mayOwn(ctx, one.meta)
			if _, known := one.told.Load(s.db.UID); known || may == nil || one.at.Before(s.db.CreationTimestamp.Time) || isEarlier(s.db, one.meta, s.sandbox) {
				continue
			}
			foreign := foreignOwners(one.meta, may)
			if len(foreign) == 0 {
				continue
			}
			all = append(all, one)
			kept := foreignOwners(one.meta, func(o metav1.OwnerReference) bool { return !may(o) })
			own, err := s.own(ctx, one.meta)
			if err != nil { // The next look can tell.
				all = all[:len(all)-1]
				continue
			}
			field := []changedField{s.changed(one.meta.Kind, one.meta, kept, own)}
			now := metav1.Now()
			found := choristerv1alpha1.AlteredObject{Kind: one.meta.Kind, Name: nameBeside(s.db, one.meta), Fields: namesOf(field), Values: valuesOf(field),
				By: one.whoTrapped(foreign), Since: now, Written: now, PutBack: true}
			_, found.From = whoWroteOwners(one.meta, foreign, nil)
			if last := alteredBefore(s.db, found.Name); last != nil && found.Kind == kindSecret { // Perhaps nobody has read that yet.
				addSecretChange(&found, last)
				found.Since = last.Since
			}
			*altered = withFinding(ctx, s.Client, s.db, *altered, found)
		}
	}
	return func() {
		for _, one := range all {
			one.told.Store(s.db.UID, true)
		}
	}
}

// own returns the owners that something of the component had, or has to have, and that are put back if somebody wrote others there. A login goes
// with the component. The login of a consumer is in another namespace, where Kubernetes would take that owner for gone. What StackGres and
// Kubernetes gave an owner gets the one that chorister saw on it, if that is still there: with one that isn't, Kubernetes would delete it.
func (s *ownersSeen) own(ctx context.Context, there client.Object) (owners []metav1.OwnerReference, err error) {
	name := kindNameOf(there)
	if there.GetNamespace() != s.component.GetNamespace() {
		return nil, nil
	}
	if name == kindSecret {
		kind, err := apiutil.GVKForObject(s.component, s.Scheme())
		return []metav1.OwnerReference{*metav1.NewControllerRef(s.component, kind)}, err
	}
	if s.madeVolume(there) || s.hasWritten(there) {
		kind, err := apiutil.GVKForObject(s.component, s.Scheme())
		return []metav1.OwnerReference{*metav1.NewControllerRef(s.component, kind)}, err
	}
	if !s.isOfOthers(name, there.GetName()) {
		return nil, nil
	}
	kinds := []schema.GroupVersionKind{sgClusterGVK}
	if name == kindClaim {
		kinds = append(kinds, statefulSetGVK)
	}
	for _, entry := range s.db.Status.Owners[ownersKey(name, there)] {
		uid, controls := strings.CutSuffix(entry, ofController)
		owner := metav1.OwnerReference{Name: sgClusterName(s.db), UID: types.UID(uid)} // Both have this name.
		if controls {
			owner.Controller = ptr.To(true)
		}
		for _, kind := range kinds {
			owner.APIVersion, owner.Kind = kind.GroupVersion().String(), kind.Kind
			if o, err := s.readOwner(ctx, kind, owner); err != nil {
				return nil, err
			} else if o != nil {
				if o.GetDeletionTimestamp().IsZero() { // Whoever deletes it can want to keep this one. Kubernetes takes it off first then.
					owners = append(owners, owner)
				}
				break
			}
		}
	}
	return owners, s.err // Whoever can't tell whether one is there leaves all as it is, and looks again.
}

// staying returns those of the right owners of an object that are there and that nobody is deleting. Whoever takes a foreign owner off, which is there, and leaves
// only others, has Kubernetes delete the object, and with a volume claim the data. Without any owner it stays.
// What an earlier database with this name left keeps them all. Its time is over, and without them Kubernetes would never collect it.
func (s *ownersSeen) staying(ctx context.Context, there client.Object, right []metav1.OwnerReference) (staying []metav1.OwnerReference, err error) {
	if s.db != nil && isEarlier(s.db, there, s.sandbox) {
		return right, nil
	}
	for _, owner := range right {
		if owner.UID != s.component.GetUID() { // The component itself is there: a look at one that is being deleted ends before this.
			o, err := s.readOwner(ctx, schema.FromAPIVersionAndKind(owner.APIVersion, owner.Kind), owner)
			if err != nil {
				return nil, err
			}
			if o == nil || !o.GetDeletionTimestamp().IsZero() {
				continue
			}
		}
		staying = append(staying, owner)
	}
	return staying, nil
}

// madeVolume says whether this is the volume claim of a storage that chorister made for it, with the storage as its owner. One that chorister has no
// record of can be from an earlier storage with this name.
func (s *ownersSeen) madeVolume(there client.Object) bool {
	if _, isStorage := s.component.(*choristerv1alpha1.ChoStorage); !isStorage || kindNameOf(there) != kindClaim {
		return false
	}
	return slices.ContainsFunc(*recordsIn(s.component), func(o choristerv1alpha1.WrittenObject) bool {
		return o.Kind == kindClaim && o.Name == there.GetName() && o.UID == string(there.GetUID())
	})
}

// hasWritten says whether chorister made this for the component and changes nothing of it now. Its volume claim and its login have rules of their own.
func (s *ownersSeen) hasWritten(there client.Object) bool {
	kind := kindNameOf(there)
	return s.held && kind != kindClaim && kind != kindSecret && slices.ContainsFunc(*recordsIn(s.component), func(o choristerv1alpha1.WrittenObject) bool {
		return !isPlan(o) && o.Kind == kind && o.Name == there.GetName() && o.UID == string(there.GetUID())
	})
}

// eachWritten hands over all of these.
func (s *ownersSeen) eachWritten(ctx context.Context, check func(client.Object, belongs) error) error {
	for _, record := range slices.Clone(*recordsIn(s.component)) {
		_, there, err := madeKind(s.Scheme(), record.Kind)
		if err != nil {
			return err
		}
		if err := s.Get(ctx, client.ObjectKey{Namespace: s.component.GetNamespace(), Name: record.Name}, there); errors.IsNotFound(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("read what chorister made: %w", err)
		}
		if s.hasWritten(there) {
			if err := check(there, only(s.Scheme(), s.component)); err != nil {
				return err
			}
		}
	}
	return nil
}

// mayOwnVolume says who may own the volume claim of a storage. The storage that had this name before accuses nobody, if chorister didn't make
// the claim for this one: Kubernetes is about to delete it for that.
func (s *ownersSeen) mayOwnVolume(storage *choristerv1alpha1.ChoStorage, claim client.Object) belongs {
	made, isIt := s.madeVolume(claim), only(s.Scheme(), storage)
	return func(owner metav1.OwnerReference) bool {
		return isIt(owner) || !made && owner.Kind == kindStorage && owner.Name == storage.Name && strings.HasPrefix(owner.APIVersion, choristerv1alpha1.GroupVersion.Group+"/")
	}
}

// missing returns the owners that something of a database had when chorister last looked and that are off while they are still there. Without
// them, Kubernetes wouldn't delete it with its database. A login isn't here: whoever writes it compares its owner too.
func (s *ownersSeen) missing(ctx context.Context, there client.Object) (owners []metav1.OwnerReference, err error) {
	name := kindNameOf(there)
	isOff := func(uid types.UID) bool {
		return !slices.ContainsFunc(there.GetOwnerReferences(), func(o metav1.OwnerReference) bool { return o.UID == uid })
	}
	if s.madeVolume(there) || s.hasWritten(there) {
		own, err := s.own(ctx, there)
		return slices.DeleteFunc(own, func(o metav1.OwnerReference) bool { return !isOff(o.UID) }), err
	}
	if !s.isOfOthers(name, there.GetName()) || !slices.ContainsFunc(s.db.Status.Owners[ownersKey(name, there)], func(entry string) bool {
		return isOff(types.UID(strings.TrimSuffix(entry, ofController)))
	}) {
		return nil, nil
	}
	own, err := s.own(ctx, there)
	return slices.DeleteFunc(own, func(o metav1.OwnerReference) bool {
		return !isOff(o.UID) || o.Kind == kindStatefulSet && !s.deletesClaims()
	}), err
}

// deletesClaims says whether the StatefulSet of the database shall own its volume claims. If not, Kubernetes itself takes it off them.
func (s *ownersSeen) deletesClaims() bool {
	policy := s.set.Spec.PersistentVolumeClaimRetentionPolicy
	return policy != nil && policy.WhenDeleted == appsv1.DeletePersistentVolumeClaimRetentionPolicyType
}

// isOfOthers says whether StackGres or Kubernetes gives this an owner, so that status.owners has it.
func (s *ownersSeen) isOfOthers(kind, name string) bool {
	return s.db != nil && (kind == kindClaim || s.isMade(kind, name))
}

// changed says which owners something had before somebody wrote others there, and which ones it has. Whoever writes the list anew takes the right
// ones off with it, so those that are left don't say all. own are those that are put back.
func (s *ownersSeen) changed(kind string, there client.Object, kept, own []metav1.OwnerReference) changedField {
	before := withOwners(kept, own)
	field := changedField{path: ownersPath, is: shownOwners(there.GetOwnerReferences())}
	if kind == kindClaim && s.db == nil {
		// What was there of a volume that chorister made is known, and one that a StatefulSet asked for has no owner.
		_, isStorage := s.component.(*choristerv1alpha1.ChoStorage)
		field.wasUnknown = isStorage && !s.madeVolume(there) && len(kept) == 0
	}
	if s.isOfOthers(kind, there.GetName()) {
		had, known := s.db.Status.Owners[ownersKey(kind, there)]
		field.wasUnknown = !known && len(kept) == 0
		if known { // One that belongs there can have come since, perhaps in place of another one.
			before = slices.DeleteFunc(before, func(o metav1.OwnerReference) bool { return !hadOwner(had, o.UID) })
		}
		for _, entry := range had {
			id, controls := strings.CutSuffix(entry, ofController)
			uid := types.UID(id)
			if i := slices.IndexFunc(before, func(o metav1.OwnerReference) bool { return o.UID == uid }); i >= 0 {
				if controls != ptr.Deref(before[i].Controller, false) {
					before[i].Controller = nil
					if controls {
						before[i].Controller = ptr.To(true)
					}
				}
				continue
			}
			// It is gone. Only a volume claim can have had the SGCluster or the StatefulSet.
			owner := metav1.OwnerReference{Name: sgClusterName(s.db), UID: uid}
			if kind != kindClaim {
				owner.APIVersion, owner.Kind = sgClusterGVK.GroupVersion().String(), sgClusterGVK.Kind
			}
			before = append(before, owner)
		}
	}
	field.was = shownOwners(before)
	return field
}

// isMade says whether StackGres makes this for the database, with the SGCluster as its owner.
func (s *ownersSeen) isMade(kind, name string) bool {
	cluster := sgClusterName(s.db)
	return kind == kindStatefulSet && name == cluster || (kind == sgPoolingConfigGVK.Kind || kind == sgScriptGVK.Kind) && name == cluster+"-default" ||
		kind == sgPostgresConfigGVK.Kind && name == defaultPostgresConfig(cluster)
}

// mayOwn says who may own something that is gone, or nil if it wasn't of this database.
func (s *ownersSeen) mayOwn(ctx context.Context, gone *metav1.PartialObjectMetadata) belongs {
	cluster := sgClusterName(s.db)
	made := func(owner metav1.OwnerReference) bool {
		return s.isNamed(owner, sgClusterGVK) && (hadOwner(s.db.Status.Owners[ownersKey(gone.Kind, gone)], owner.UID) ||
			deleted.find(sgClusterGVK.Kind, gone.Namespace, owner.Name, string(owner.UID)) != nil || s.isThere(ctx, sgClusterGVK, owner))
	}
	isConsumer := func(one choristerv1alpha1.DatabaseConsumer) bool {
		return gone.Namespace == one.Application+"-"+one.Domain && gone.Name == compiler.LoginSecretName(one.Domain, s.db.Namespace, s.db.Name)
	}
	switch {
	case gone.Kind == kindSecret && slices.ContainsFunc(s.db.Status.Consumers, isConsumer):
		return nobody
	case gone.Namespace != s.db.Namespace:
		return nil
	case gone.Kind == kindSecret && (gone.Name == loginSecret(s.db) || gone.Name == compiler.BackupSecretName(s.db)):
		return only(s.Scheme(), s.db)
	case s.isMade(gone.Kind, gone.Name):
		return made
	case gone.Name == cluster && slices.ContainsFunc(madeForDatabases, func(kind schema.GroupVersionKind) bool { return kind.Kind == gone.Kind }):
		return nobody
	case gone.Kind == sgBackupGVK.Kind:
		// The metadata doesn't say of which database it was. StackGres and chorister begin the name with that of the SGCluster, but whoever
		// makes one by hand needn't. Then each database of the namespace says it, as chorister can't ask any more.
		if strings.HasPrefix(gone.Name, cluster+"-") || !s.isOfAnother(ctx, gone.Name) {
			return nobody
		}
	}
	return nil
}

// isOfAnother says whether the name of a backup begins with that of another database in the namespace.
func (s *ownersSeen) isOfAnother(ctx context.Context, backup string) bool {
	list := &choristerv1alpha1.ChoDatabaseList{}
	if err := s.List(ctx, list, client.InNamespace(s.db.Namespace)); err != nil {
		s.err = fmt.Errorf("list databases: %w", err)
		return false
	}
	return slices.ContainsFunc(list.Items, func(db choristerv1alpha1.ChoDatabase) bool { return strings.HasPrefix(backup, sgClusterName(&db)+"-") })
}

// isNamed says whether an owner has the kind and the name of the one of the database.
func (s *ownersSeen) isNamed(owner metav1.OwnerReference, kind schema.GroupVersionKind) bool {
	return owner.Kind == kind.Kind && strings.HasPrefix(owner.APIVersion, kind.Group+"/") && owner.Name == sgClusterName(s.db)
}

// isThere looks past the cache, each time that it doesn't know one: an owner is there before anything names it, so this look
// has to come after the one at what names it.
func (s *ownersSeen) isThere(ctx context.Context, kind schema.GroupVersionKind, owner metav1.OwnerReference) bool {
	if kind == statefulSetGVK && s.set.UID != "" && s.set.UID == owner.UID {
		return true
	}
	there, err := s.readOwner(ctx, kind, owner)
	if err != nil {
		s.err = err
	}
	return there != nil || err != nil
}

// readOwner returns that owner, or nil if it isn't there with that UID.
func (s *ownersSeen) readOwner(ctx context.Context, kind schema.GroupVersionKind, owner metav1.OwnerReference) (*unstructured.Unstructured, error) {
	there := &unstructured.Unstructured{}
	there.SetGroupVersionKind(kind)
	err := s.Get(ctx, client.ObjectKey{Namespace: s.component.GetNamespace(), Name: owner.Name}, there)
	if errors.IsNotFound(err) || isNoMatchError(err) || err == nil && there.GetUID() != owner.UID {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read an owner, %s %s: %w", kind.Kind, owner.Name, err)
	}
	return there, nil
}

// setOwnsClaim follows who wrote the StatefulSet of a queue or cache as the owner of its volume: that need not be who wanted it.
const setOwnsClaim = "Kubernetes writes that one itself if somebody has the StatefulSet delete its volume claims (persistentVolumeClaimRetentionPolicy)"

// explain adds to who wrote these owners why one with the right name doesn't count.
func (s *ownersSeen) explain(kind string, there client.Object, foreign []metav1.OwnerReference, by string) string {
	// If somebody takes chorister's finalizer off a component past the rules, its Secret stays, and nobody did anything to that one.
	if own, err := apiutil.GVKForObject(s.component, s.Scheme()); err == nil && by == itsWayOrNot && slices.ContainsFunc(foreign, func(o metav1.OwnerReference) bool {
		return o.Kind == own.Kind && o.APIVersion == own.GroupVersion().String() && o.Name == s.component.GetName() && o.UID != s.component.GetUID()
	}) {
		return earlierOrNot
	}
	if kind == kindClaim && s.db == nil && slices.ContainsFunc(foreign, func(o metav1.OwnerReference) bool {
		return o.Kind == kindStatefulSet && o.Name == s.component.GetName()
	}) {
		return redact.Sprintf("%s. %s", by, setOwnsClaim)
	}
	key := ownersKey(kind, there)
	_, asked := s.now[key]
	i := slices.IndexFunc(foreign, func(o metav1.OwnerReference) bool { return s.isNamed(o, sgClusterGVK) || s.isNamed(o, statefulSetGVK) })
	if !asked || i < 0 {
		return by
	}
	if _, before := s.db.Status.Owners[key]; !before {
		return redact.Sprintf("nobody knows whom, and whether anybody did wrong: the %s that it names as its owner isn't there with that UID, and "+
			"chorister hadn't looked at this object before. That owner was written by %s", foreign[i].Kind, by)
	}
	return redact.Sprintf("%s. The %s that it names as its owner isn't there with that UID, and didn't own it when chorister last looked", by, foreign[i].Kind)
}
