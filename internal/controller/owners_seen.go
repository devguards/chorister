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
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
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
