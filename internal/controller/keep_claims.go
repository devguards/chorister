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
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

const retentionPath = "spec.persistentVolumeClaimRetentionPolicy"

// keepClaims has the StatefulSet of a queue or a cache leave its volume claims alone, where maker.put doesn't look at it: in the archive, and
// while the disk of the component is refused. Nothing else there is put right, but this is about the data that the archive is for: when
// somebody has the StatefulSet delete its claims, Kubernetes makes it their owner, and the data goes with it. It changes no pod. The
// finding is saved before. after is when to look again, if something writes it again and again.
func keepClaims(ctx context.Context, c client.Client, component client.Object) (after time.Duration, err error) {
	switch component.(type) {
	case *choristerv1alpha1.ChoQueue, *choristerv1alpha1.ChoCache:
	default: // StackGres makes the StatefulSet of a database, and a storage has none.
		return 0, nil
	}
	if !usesDisk(component) {
		return 0, nil
	}
	set := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(component), set); err != nil {
		return 0, client.IgnoreNotFound(err)
	}
	fields, err := deletesClaims(set)
	if err != nil {
		return 0, err
	}
	m := newMaker(c, component)
	if len(fields) > 0 { // The cache can be behind, and then chorister has done it already.
		now, err := m.live(ctx, statefulSetGVK, set)
		if now == nil || err != nil {
			return 0, err
		}
		set = now.(*appsv1.StatefulSet)
		if fields, err = deletesClaims(set); err != nil {
			return 0, err
		}
	}
	last := m.last(kindStatefulSet, set.Name)
	isOurs := last != nil && !slices.ContainsFunc(last.Fields, func(field string) bool { return !strings.HasPrefix(field, retentionPath) })
	recent := isOurs && time.Since(last.Written.Time) < uneditedInterval
	save := func(one *choristerv1alpha1.AlteredObject) error {
		altered := alteredIn(component)
		*altered = slices.DeleteFunc(slices.Clone(*altered), func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == kindStatefulSet && o.Name == set.Name })
		if one != nil {
			*altered = append(*altered, *one)
		}
		sealRecord(component)
		return c.Status().Update(ctx, component)
	}
	switch {
	case len(fields) == 0 && isOurs && !last.PutBack: // chorister stopped before it could say so.
		last.PutBack = true
		return 0, save(last)
	case len(fields) == 0 && isOurs && !staysThere(ctx, c, component, *last):
		return 0, save(nil)
	case len(fields) == 0:
		return 0, nil
	case recent && !last.PutBack:
		return uneditedInterval, nil
	}
	written := metav1.Now()
	if recent { // It came back. Two programs that put each other right would do that without end.
		written = last.Written
	}
	if err := m.note(ctx, statefulSetGVK, set.Name, fields, set, written, doubt{unknown: somebodyUnknown}); err != nil {
		return 0, err
	}
	one := &m.found[0]
	if err := save(one); err != nil || recent {
		return uneditedInterval, err
	}
	right := set.DeepCopy()
	right.Spec.PersistentVolumeClaimRetentionPolicy = keptClaims()
	if err := c.Patch(ctx, right, client.MergeFromWithOptions(set, client.MergeFromWithOptimisticLock{})); err != nil {
		return 0, client.IgnoreNotFound(fmt.Errorf("have StatefulSet %s keep its volume claims: %w", set.Name, err))
	}
	ctrl.LoggerFrom(ctx).Info("Had a StatefulSet keep its volume claims", "namespace", set.Namespace, "name", set.Name)
	one.PutBack = true
	return uneditedInterval, save(one)
}

func keptClaims() *appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy {
	return &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
		WhenDeleted: appsv1.RetainPersistentVolumeClaimRetentionPolicyType, WhenScaled: appsv1.RetainPersistentVolumeClaimRetentionPolicyType}
}

// deletesClaims says with which fields a StatefulSet has Kubernetes delete its volume claims.
func deletesClaims(set *appsv1.StatefulSet) ([]changedField, error) {
	if set.Spec.PersistentVolumeClaimRetentionPolicy == nil {
		return nil, nil
	}
	right := set.DeepCopy()
	right.Spec.PersistentVolumeClaimRetentionPolicy = keptClaims()
	return alteredValues(right, set)
}
