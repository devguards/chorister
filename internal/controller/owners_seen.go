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

	// The rest is for a database only.
	db      *choristerv1alpha1.ChoDatabase
	sandbox bool
	set     *appsv1.StatefulSet // as the cache has it
	now     map[string][]string // the next status.owners
	err     error               // why it couldn't tell. Those owners stay until it can.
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
		return i >= 0 && (earlier || slices.Contains(had, string(owner.UID)) || s.isThere(ctx, kinds[i], owner))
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
		if may(owner) && s.err == nil || slices.Contains(had, string(owner.UID)) {
			s.now[key] = append(s.now[key], string(owner.UID))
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
			field := []changedField{s.changed(ctx, one.meta.Kind, one.meta, kept)}
			now := metav1.Now()
			found := choristerv1alpha1.AlteredObject{Kind: one.meta.Kind, Name: nameBeside(s.db, one.meta), Fields: namesOf(field), Values: valuesOf(field),
				By: one.whoTrapped(foreign), Since: now, Written: now, PutBack: true}
			if by := ownerWriter(one.meta, foreign); by != nil {
				found.From = by.Time
			}
			*altered = append(slices.DeleteFunc(*altered, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == found.Kind && o.Name == found.Name }), found)
		}
	}
	return func() {
		for _, one := range all {
			one.told.Store(s.db.UID, true)
		}
	}
}

// own returns the owners that chorister itself gives something of the component beside maker.put: a login goes with it. The login of a consumer is
// in another namespace, where Kubernetes would take that owner for gone.
func (s *ownersSeen) own(there client.Object) []metav1.OwnerReference {
	if there.GetNamespace() != s.component.GetNamespace() || kindNameOf(there) != kindSecret {
		return nil
	}
	kind, err := apiutil.GVKForObject(s.component, s.Scheme())
	if err != nil {
		return nil
	}
	return []metav1.OwnerReference{*metav1.NewControllerRef(s.component, kind)}
}

// changed says which owners something had before somebody wrote others there, and which ones it has. Whoever writes the list anew takes the right
// ones off with it, so those that are left don't say all.
func (s *ownersSeen) changed(ctx context.Context, kind string, there client.Object, kept []metav1.OwnerReference) changedField {
	before := withOwners(kept, s.own(there))
	field := changedField{path: ownersPath, is: shownOwners(there.GetOwnerReferences())}
	if s.db != nil && (kind == kindClaim || s.isMade(kind, there.GetName())) {
		had, known := s.db.Status.Owners[ownersKey(kind, there)]
		field.wasUnknown = !known && len(kept) == 0
		for _, uid := range had {
			if slices.ContainsFunc(before, func(o metav1.OwnerReference) bool { return string(o.UID) == uid }) {
				continue
			}
			// It is the SGCluster or the StatefulSet, and both have this name. Only a volume claim can have the second one.
			owner := metav1.OwnerReference{Name: sgClusterName(s.db), UID: types.UID(uid)}
			for _, of := range []schema.GroupVersionKind{sgClusterGVK, statefulSetGVK} {
				owner.APIVersion, owner.Kind = of.GroupVersion().String(), of.Kind
				if kind != kindClaim || s.isThere(ctx, of, owner) {
					break
				}
				owner.APIVersion, owner.Kind = "", ""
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
		return s.isNamed(owner, sgClusterGVK) && (slices.Contains(s.db.Status.Owners[ownersKey(gone.Kind, gone)], string(owner.UID)) ||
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
	there := &unstructured.Unstructured{}
	there.SetGroupVersionKind(kind)
	err := s.Get(ctx, client.ObjectKey{Namespace: s.db.Namespace, Name: owner.Name}, there)
	if errors.IsNotFound(err) || isNoMatchError(err) {
		return false
	}
	if err != nil {
		s.err = fmt.Errorf("read an owner, %s %s: %w", kind.Kind, owner.Name, err)
		return true
	}
	return there.GetUID() == owner.UID
}

// explain adds to who wrote these owners why one with the right name doesn't count.
func (s *ownersSeen) explain(kind string, there client.Object, foreign []metav1.OwnerReference, by string) string {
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
