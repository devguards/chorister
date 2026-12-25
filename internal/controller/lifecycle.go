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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	lifecycleActive    = "Active"
	lifecycleArchived  = "Archived"
	lifecycleDeletable = "Deletable"
)

// lifecycle points into the status of a resource that holds data. A promotion that drops
// such a resource archives it, and one that has it again brings it back.
type lifecycle struct {
	kind                       string
	state                      *string
	archivedAt, deletableAfter **metav1.Time
	ready                      *bool
	conditions                 *[]metav1.Condition
	// isVolume recognizes the volume claims of the resource, nil if it keeps nothing on a disk.
	isVolume func(*corev1.PersistentVolumeClaim) bool
}

// lifecycleOf returns nil for what holds no data.
func lifecycleOf(obj client.Object) *lifecycle {
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoDatabase:
		s := &o.Status
		return &lifecycle{"ChoDatabase", &s.Lifecycle, &s.ArchivedAt, &s.DeletableAfter, &s.Ready, &s.Conditions, validation.ClaimOfDatabase(o)}
	case *choristerv1alpha1.ChoQueue:
		s := &o.Status
		l := &lifecycle{"ChoQueue", &s.Lifecycle, &s.ArchivedAt, &s.DeletableAfter, &s.Ready, &s.Conditions, nil}
		if o.Spec.Type != "streaming" {
			l.isVolume = validation.ClaimOfStatefulSet(o.Name)
		}
		return l
	case *choristerv1alpha1.ChoCache:
		s := &o.Status
		l := &lifecycle{"ChoCache", &s.Lifecycle, &s.ArchivedAt, &s.DeletableAfter, &s.Ready, &s.Conditions, nil}
		if cachePersists(o) {
			l.isVolume = validation.ClaimOfStatefulSet(o.Name)
		}
		return l
	case *choristerv1alpha1.ChoStorage:
		s := &o.Status
		l := &lifecycle{"ChoStorage", &s.Lifecycle, &s.ArchivedAt, &s.DeletableAfter, &s.Ready, &s.Conditions, nil}
		if o.Spec.Variant != "object" {
			l.isVolume = validation.ClaimOfStorage(o)
		}
		return l
	}
	return nil
}

func (l *lifecycle) archived() bool {
	return *l.state == lifecycleArchived || *l.state == lifecycleDeletable
}

// bringBack makes an archived resource an active one again. Its controller does the rest.
func (l *lifecycle) bringBack() {
	*l.state, *l.archivedAt, *l.deletableAfter = lifecycleActive, nil, nil
	meta.RemoveStatusCondition(l.conditions, lifecycleDeletable)
}

// cantComeBack says why a promotion can't put its spec onto obj, which is in production: it
// is being deleted, or it was archived and what it stored is gone. Then the promotion would
// end with an empty database under the name of the old one.
func cantComeBack(ctx context.Context, c client.Reader, obj client.Object) error {
	l := lifecycleOf(obj)
	if l == nil {
		return nil
	}
	if obj.GetDeletionTimestamp() != nil {
		return fmt.Errorf("%s %s in production is being deleted, with its data. Ask again when it is gone, then it starts empty",
			l.kind, obj.GetName())
	}
	if !l.archived() || l.isVolume == nil {
		return nil
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(obj.GetNamespace())); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	for i := range claims.Items {
		if l.isVolume(&claims.Items[i]) && claims.Items[i].DeletionTimestamp == nil {
			return nil
		}
	}
	return fmt.Errorf("%s %s in production is archived, and it has no volume with data (any more), so it would start empty. "+
		"Give the new one another name, or delete the old one once it is Deletable", l.kind, obj.GetName())
}

// reconcileArchived leaves what obj runs and stores as it is, and makes it Deletable once
// its time is over. After that somebody has to delete it by hand.
func reconcileArchived(ctx context.Context, c client.Client, obj client.Object) (ctrl.Result, error) {
	l := lifecycleOf(obj)
	if *l.state == lifecycleDeletable {
		return ctrl.Result{}, nil
	}
	*l.ready = false
	lost, err := lostData(ctx, c, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	message := l.kind + " is archived; data preserved but not actively managed"
	if lost != "" {
		message = l.kind + " is archived, but its data is lost: " + lost
	}
	setCondition(l.conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             lifecycleArchived,
		Message:            message,
		ObservedGeneration: obj.GetGeneration(),
	})
	left := time.Hour
	if after := *l.deletableAfter; after != nil {
		left = time.Until(after.Time)
	}
	if left <= 0 {
		*l.state = lifecycleDeletable
		setCondition(l.conditions, metav1.Condition{
			Type:               lifecycleDeletable,
			Status:             metav1.ConditionTrue,
			Reason:             "RetentionExpired",
			Message:            "Archive retention period expired; resource eligible for explicit deletion",
			ObservedGeneration: obj.GetGeneration(),
		})
		if err := c.Status().Update(ctx, obj); err != nil {
			return ctrl.Result{}, err
		}
		logf.FromContext(ctx).Info("Marked archived resource as deletable", "kind", l.kind, "name", obj.GetName())
		return ctrl.Result{}, nil
	}
	return ctrl.Result{RequeueAfter: left}, c.Status().Update(ctx, obj)
}
