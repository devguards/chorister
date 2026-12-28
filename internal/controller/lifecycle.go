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
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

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
	// isVolume recognizes the volume claims of the resource by their names, also those that it
	// doesn't use any more, see usesClaim.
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
		return &lifecycle{"ChoQueue", &s.Lifecycle, &s.ArchivedAt, &s.DeletableAfter, &s.Ready, &s.Conditions, validation.ClaimOfStatefulSet(o.Name)}
	case *choristerv1alpha1.ChoCache:
		s := &o.Status
		return &lifecycle{kindCache, &s.Lifecycle, &s.ArchivedAt, &s.DeletableAfter, &s.Ready, &s.Conditions, validation.ClaimOfStatefulSet(o.Name)}
	case *choristerv1alpha1.ChoStorage:
		s := &o.Status
		return &lifecycle{"ChoStorage", &s.Lifecycle, &s.ArchivedAt, &s.DeletableAfter, &s.Ready, &s.Conditions, validation.ClaimOfStorage(o)}
	}
	return nil
}

func (l *lifecycle) archived() bool {
	return *l.state == lifecycleArchived || *l.state == lifecycleDeletable
}

// archivedChanges wakes the application when something is archived or comes back: the ways that
// other domains have to it close and open with that. It also does when a login of another domain changes.
var archivedChanges = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		if was, ok := e.ObjectOld.(*choristerv1alpha1.ChoDatabase); ok &&
			!equality.Semantic.DeepEqual(was.Status.Consumers, e.ObjectNew.(*choristerv1alpha1.ChoDatabase).Status.Consumers) {
			return true
		}
		return lifecycleOf(e.ObjectOld).archived() != lifecycleOf(e.ObjectNew).archived()
	},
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
	if !l.archived() || !usesDisk(obj) {
		return nil
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(obj.GetNamespace())); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	for i := range claims.Items {
		if l.isVolume(&claims.Items[i]) && usesClaim(obj, claims.Items[i].Name) && claims.Items[i].DeletionTimestamp == nil {
			return nil
		}
	}
	return fmt.Errorf("%s %s in production is archived, and it has no volume with data (any more), so it would start empty. "+
		"Give the new one another name, or delete the old one once it is Deletable", l.kind, obj.GetName())
}

// reconcileArchived leaves what obj runs and stores as it is, but for what would delete its data, and makes it Deletable once
// its time is over. After that somebody has to delete it by hand.
func reconcileArchived(ctx context.Context, c client.Client, obj client.Object) (ctrl.Result, error) {
	again, err := keepClaims(ctx, c, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	before := obj.DeepCopyObject()
	look, err := lookHeld(ctx, c, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	if again == 0 || look < again {
		again = look
	}
	l := lifecycleOf(obj)
	if *l.state == lifecycleDeletable {
		if equality.Semantic.DeepEqual(before, obj) {
			return ctrl.Result{RequeueAfter: again}, nil
		}
		return ctrl.Result{RequeueAfter: again}, c.Status().Update(ctx, obj)
	}
	*l.ready = false
	lost, going, err := lostData(ctx, c, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	message := l.kind + " is archived; data preserved but not actively managed"
	if lost != "" {
		message = l.kind + " is archived, but its data is lost: " + lost
	}
	if going != "" && lost == "" {
		message = l.kind + " is archived, but its data goes soon: " + going + ". " + saveIt
	} else if going != "" {
		message += ". The rest goes soon: " + going + ". " + saveIt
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
	if l.endArchive(obj) {
		if err := c.Status().Update(ctx, obj); err != nil {
			return ctrl.Result{}, err
		}
		logf.FromContext(ctx).Info("Marked archived resource as deletable", "kind", l.kind, "name", obj.GetName())
		return ctrl.Result{RequeueAfter: again}, nil
	}
	if again > 0 {
		left = min(left, again)
	}
	return ctrl.Result{RequeueAfter: left}, c.Status().Update(ctx, obj)
}

// endArchive makes obj Deletable if it is archived and its time is over.
func (l *lifecycle) endArchive(obj client.Object) bool {
	if *l.state != lifecycleArchived || !over(*l.deletableAfter) {
		return false
	}
	*l.state = lifecycleDeletable
	setCondition(l.conditions, metav1.Condition{
		Type:               lifecycleDeletable,
		Status:             metav1.ConditionTrue,
		Reason:             "RetentionExpired",
		Message:            "Archive retention period expired; resource eligible for explicit deletion",
		ObservedGeneration: obj.GetGeneration(),
	})
	return true
}

// deletionCheckInterval is how often a component that is being deleted looks whether the audit log has
// that. The change of the application wakes it earlier.
const deletionCheckInterval = time.Minute

// finishDeletion lets a queue, cache or storage go that is being deleted. If its time in the archive is over,
// its data goes with it, and before that the event that says so into the audit log.
func finishDeletion(ctx context.Context, c client.Client, obj client.Object, finalizer string) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(obj, finalizer) {
		return ctrl.Result{}, nil
	}
	if waits, err := deleteData(ctx, c, obj); err != nil {
		return ctrl.Result{}, err
	} else if waits {
		return ctrl.Result{RequeueAfter: deletionCheckInterval}, nil
	}
	if err := deleteAddress(ctx, c, obj); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, client.IgnoreNotFound(patchFinalizer(ctx, c, obj, finalizer, controllerutil.RemoveFinalizer))
}

// deleteAddress deletes the Secret with the address of a queue or a cache that is being deleted. The garbage collector would do that too, but
// the rule "parts" doesn't let it: it can't tell a queue that is gone from one that somebody only wrote on the Secret. The name of the Secret has the
// domain in it, and somebody may have changed that in the spec since, so chorister goes by the names under which it wrote one.
func deleteAddress(ctx context.Context, c client.Client, obj client.Object) error {
	names := sets.New[string]()
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoQueue:
		names.Insert(queueSecret(o))
	case *choristerv1alpha1.ChoCache:
		names.Insert(cacheSecret(o))
	default:
		return nil
	}
	records := *recordsIn(obj)
	for i := range records {
		if records[i].Kind == kindSecret {
			names.Insert(records[i].Name)
		}
	}
	for _, name := range sets.List(names) {
		secret := &corev1.Secret{}
		if err := c.Get(ctx, client.ObjectKey{Namespace: obj.GetNamespace(), Name: name}, secret); errors.IsNotFound(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("read the Secret %s: %w", name, err)
		}
		made := slices.ContainsFunc(records, func(o choristerv1alpha1.WrittenObject) bool {
			return o.Kind == kindSecret && o.Name == name && o.UID == string(secret.UID)
		})
		if !made && !metav1.IsControlledBy(secret, obj) {
			continue // It isn't from chorister.
		}
		if err := c.Delete(ctx, secret, client.Preconditions{UID: &secret.UID}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete the Secret %s: %w", name, err)
		}
	}
	return nil
}

// patchFinalizer adds or removes a finalizer and saves that, if there is a difference. It
// doesn't send the whole object: writing back a spec can change how it is written, and
// that would count as an edit by chorister.
func patchFinalizer(ctx context.Context, c client.Client, obj client.Object, finalizer string, change func(client.Object, string) bool) error {
	before := obj.DeepCopyObject().(client.Object)
	if !change(obj, finalizer) {
		return nil
	}
	return c.Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

// deleteData deletes the volume claims of obj in production if its time in the archive is over. It
// returns whether that has to wait until its application has noticed and the audit log has it.
// It doesn't wait for the claims to go: Kubernetes keeps them until no pod uses them.
func deleteData(ctx context.Context, c client.Client, obj client.Object) (waits bool, err error) {
	l := lifecycleOf(obj)
	if !l.archived() || !over(*l.deletableAfter) {
		return false, nil // Somebody got past the rules, or it is in a sandbox. That is no reason to lose data.
	}
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: obj.GetNamespace()}, ns); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if _, sandbox := ns.Labels[labelSandbox]; sandbox || !ns.DeletionTimestamp.IsZero() {
		return false, nil // The claims go with the namespace.
	}
	app, component, err := recordOf(ctx, c, ns, obj)
	switch {
	case err != nil:
		return false, err
	case app == nil: // Nobody is there to wait for.
	case !app.DeletionTimestamp.IsZero():
		return false, nil // The namespace goes next.
	case component != nil && component.UID == string(obj.GetUID()) && !over(component.DeletableAfter):
		return false, nil // The two don't agree, so the data stays.
	case component != nil && component.UID == string(obj.GetUID()) || !onRecord(app):
		return true, nil
	}
	// What runs goes first, or it would make new claims in place of the old ones.
	workload := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), workload); err == nil && metav1.IsControlledBy(workload, obj) {
		if err := forgetWritten(ctx, c, obj, "StatefulSet", workload.Name); err != nil {
			return false, err
		}
		err = c.Delete(ctx, workload)
		if client.IgnoreNotFound(err) != nil {
			return false, err
		}
	} else if client.IgnoreNotFound(err) != nil {
		return false, err
	}
	content, err := readPromotionContent(ctx, c, ns.Name)
	if err != nil {
		return false, err
	}
	claims, err := content.claimsOf(ctx, c, obj)
	if err != nil {
		return false, err
	}
	for i := range claims {
		if err := c.Delete(ctx, &claims[i], client.Preconditions{UID: &claims[i].UID}); client.IgnoreNotFound(err) != nil {
			return false, fmt.Errorf("delete volume claim %s: %w", claims[i].Name, err)
		}
		logf.FromContext(ctx).Info("Deleted the volume claim of an archived component", "kind", l.kind, "name", obj.GetName(), "claim", claims[i].Name)
	}
	return false, nil
}
