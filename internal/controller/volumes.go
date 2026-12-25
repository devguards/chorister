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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const (
	actionVolumeLost    = "ProductionVolumeLost"
	actionVolumeSettled = "ProductionVolumeSettled"

	// The same for the SGCluster of a database.
	actionDatabaseLost    = "ProductionDatabaseLost"
	actionDatabaseSettled = "ProductionDatabaseSettled"

	volumeDeleted = "was deleted"
	volumeLost    = "has no volume behind it any more"
	volumeOther   = "has another volume behind it"

	kindClaim = "PersistentVolumeClaim"

	// expiredAnnotation is on the volume claims of a component that is Deletable. The rule
	// "volumes" lets others delete only those, Kubernetes included.
	expiredAnnotation = "chorister.dev/expired"
)

// volumeChanges are those that findVolumes looks at.
var volumeChanges = builder.WithPredicates(predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		was, ok := e.ObjectOld.(*corev1.PersistentVolumeClaim)
		is, ok2 := e.ObjectNew.(*corev1.PersistentVolumeClaim)
		return ok && ok2 && (was.UID != is.UID || was.Status.Phase != is.Status.Phase || was.Spec.VolumeName != is.Spec.VolumeName ||
			was.DeletionTimestamp.IsZero() != is.DeletionTimestamp.IsZero())
	},
})

// findVolumes compares the volumes of the components in a domain, and the SGClusters of its
// databases, with those on record, and puts new ones on record. before and after are the components on record before and after
// content was read. What a promotion works on right now is left for later.
func (l *componentsLost) findVolumes(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication, domain string, before, after []choristerv1alpha1.PromotedComponent, content promotionContent) error {
	namespace := app.Name + "-" + domain
	seen := metav1.NewTime(time.Now().Add(-cacheLag))
	list := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	claims := map[string]client.Object{}
	for i := range list.Items {
		claims[kindClaim+"/"+namespace+"/"+list.Items[i].Name] = &list.Items[i]
	}
	for _, component := range after {
		owner := componentKey(app.Name, domain, component.PromotedResource)
		mine := map[string]choristerv1alpha1.PromotedVolume{}
		for key, was := range app.Status.Volumes {
			if was.Component == owner {
				mine[key] = was
			}
		}
		if l.changing[owner] || !slices.ContainsFunc(before, component.Same) {
			for key, was := range mine {
				l.volumes[key], l.changing[key] = was, true
			}
			continue
		}
		obj := content.get(component.Kind, component.Name)
		if obj != nil {
			kept := lifecycleOf(obj)
			if kept == nil || kept.isVolume == nil {
				continue // A promotion can have changed that. What is on the old ones isn't used any more.
			}
			for key, object := range claims {
				claim, ok := object.(*corev1.PersistentVolumeClaim)
				if _, known := mine[key]; ok && !known && kept.isVolume(claim) {
					mine[key] = choristerv1alpha1.PromotedVolume{Component: owner}
				}
			}
			if db, ok := obj.(*choristerv1alpha1.ChoDatabase); ok {
				key := sgClusterGVK.Kind + "/" + namespace + "/" + sgClusterName(db)
				if _, known := mine[key]; !known {
					mine[key] = choristerv1alpha1.PromotedVolume{Component: owner}
				}
			}
		}
		for _, key := range slices.Sorted(maps.Keys(mine)) {
			was := mine[key]
			if name, ok := strings.CutPrefix(key, sgClusterGVK.Kind+"/"+namespace+"/"); ok {
				cluster, err := clusterNow(ctx, c, client.ObjectKey{Namespace: namespace, Name: name})
				if err != nil {
					return err
				}
				if cluster != nil {
					claims[key] = cluster
				}
			}
			now, err := volumeNow(ctx, c, claims[key])
			if err != nil {
				return err
			}
			_, reported := app.Status.Missing[key]
			if was.UID == "" || reported && component.Request != was.Request {
				// Seen for the first time, or a promotion has put the component there again since.
				if now != nil {
					now.Component, now.Request, now.SeenAt = owner, component.Request, &seen
					if made := claims[key].GetCreationTimestamp(); seen.Before(&made) {
						now.SeenAt = &made
					}
					l.volumes[key] = *now
					continue
				}
				if was.UID == "" || !usesClaim(obj, key) {
					continue // It has no volume yet, or needs none under this name any more.
				}
			}
			if one := volumeLoss(component, &was, claims[key], now); one != nil {
				if !reported {
					was.Request = component.Request
				}
				one.domain = domain
				l.losses[key] = *one
			}
			l.volumes[key] = was
		}
	}
	return nil
}

// usesClaim says whether obj, a component in production, keeps data on the claim with this
// key. A cache that a promotion gave fewer replicas leaves the claims of the others behind.
func usesClaim(obj client.Object, key string) bool {
	cache, ok := obj.(*choristerv1alpha1.ChoCache)
	if !ok {
		return true
	}
	number, err := strconv.Atoi(key[strings.LastIndex(key, "-")+1:])
	return err != nil || number < int(cacheReplicas(cache))
}

// clusterNow returns the SGCluster of a database, or nil if there is none. Like all that is
// unstructured it comes from the API server and not from the cache.
func clusterNow(ctx context.Context, c client.Reader, key client.ObjectKey) (client.Object, error) {
	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(sgClusterGVK)
	if err := c.Get(ctx, key, cluster); apierrors.IsNotFound(err) || isNoMatchError(err) {
		return nil, nil // Whoever deletes the kind deletes all of them.
	} else if err != nil {
		return nil, fmt.Errorf("read SGCluster %s: %w", key.Name, err)
	}
	return cluster, nil
}

// volumeNow returns the volume behind object, which is a claim or an SGCluster, or nil if there is none.
func volumeNow(ctx context.Context, c client.Reader, object client.Object) (*choristerv1alpha1.PromotedVolume, error) {
	if object == nil || object.GetDeletionTimestamp() != nil {
		return nil, nil
	}
	claim, ok := object.(*corev1.PersistentVolumeClaim)
	if !ok {
		return &choristerv1alpha1.PromotedVolume{UID: string(object.GetUID())}, nil
	}
	if claim.Status.Phase != corev1.ClaimBound || claim.Spec.VolumeName == "" {
		return nil, nil
	}
	// Unstructured, so that it comes from the API server and nothing keeps all volumes of the cluster.
	volume := &unstructured.Unstructured{}
	volume.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("PersistentVolume"))
	if err := c.Get(ctx, client.ObjectKey{Name: claim.Spec.VolumeName}, volume); apierrors.IsNotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("read the volume of claim %s: %w", claim.Name, err)
	}
	return &choristerv1alpha1.PromotedVolume{UID: string(claim.UID), Volume: volume.GetName(), VolumeUID: string(volume.GetUID())}, nil
}

// volumeLoss returns nil if claim, or the SGCluster, still has the volume on record.
func volumeLoss(component choristerv1alpha1.PromotedComponent, was *choristerv1alpha1.PromotedVolume, claim client.Object, now *choristerv1alpha1.PromotedVolume) *loss {
	one := lossOf(component, nil) // for whether its time is over
	one.volume = was
	switch {
	case claim == nil:
		one.state = volumeDeleted
	case string(claim.GetUID()) != was.UID:
		created := claim.GetCreationTimestamp()
		one.state, one.replaced = missingReplaced, &created
	case claim.GetDeletionTimestamp() != nil:
		one.state, one.deleted = volumeDeleted, claim.GetDeletionTimestamp()
	case now == nil:
		one.state = volumeLost
	case now.VolumeUID != was.VolumeUID:
		one.state = volumeOther
	default:
		return nil
	}
	return one
}

// lostData names what obj, a component in production, had its data on, if that isn't there any
// more as the last promotion of it left it. It goes by what the application has on record. A
// later promotion takes what is there then, so the loss counts until that has copied obj.
func lostData(ctx context.Context, c client.Reader, obj client.Object) (string, error) {
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: obj.GetNamespace()}, ns); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	owner := strings.Split(ns.Annotations[ownership.Annotation], "/")
	if len(owner) != 3 || owner[0] != "ChoApplication" {
		return "", nil // Nothing in a sandbox is on record.
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: owner[1], Name: owner[2]}, app); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	kind := lifecycleOf(obj).kind
	last := app.Status.Promoted[strings.TrimPrefix(obj.GetNamespace(), app.Name+"-")]
	at := slices.IndexFunc(last.Resources, func(r choristerv1alpha1.PromotedComponent) bool { return r.Kind == kind && r.Name == obj.GetName() })
	if at < 0 {
		return "", nil
	}
	var lost []string
	for _, key := range slices.Sorted(maps.Keys(app.Status.Missing)) {
		volume, ok := app.Status.Volumes[key]
		if ok && volume.Component == kind+"/"+obj.GetNamespace()+"/"+obj.GetName() && volume.Request == last.Resources[at].Request {
			lost = append(lost, ruleName(key)+" "+app.Status.Missing[key])
		}
	}
	return joinMessages(lost), nil
}

// sayLost makes the condition Ready of a component False if its data is lost, see lostData.
func sayLost(ready *metav1.Condition, lost string) {
	if lost == "" {
		return
	}
	message := "Its data is lost: " + lost + ". It counts as lost until a promotion puts the component there again"
	if ready.Status == metav1.ConditionFalse {
		message += ". " + ready.Message
	}
	ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, "DataLost", message
}

// losesData lets through the moment when an application finds data lost, and when a promotion
// may have settled that. It wakes the components, which say so.
var losesData = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		was, ok := e.ObjectOld.(*choristerv1alpha1.ChoApplication)
		is, ok2 := e.ObjectNew.(*choristerv1alpha1.ChoApplication)
		return ok && ok2 && (!maps.Equal(was.Status.Missing, is.Status.Missing) ||
			len(is.Status.Missing) > 0 && !equality.Semantic.DeepEqual(was.Status.Promoted, is.Status.Promoted))
	},
}

// componentWakers are the changes of an application that matter to what holds data.
var componentWakers = builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, getsOnRecord, losesData))

// holderDetail is the detail of an event that names what had the data.
func holderDetail(key string) string {
	if strings.HasPrefix(key, sgClusterGVK.Kind+"/") {
		return "sgCluster"
	}
	return "claim"
}

// volumeSettledEvent says why the volume that was on record doesn't count as lost any more.
// now is what is on record from now on, if there is anything.
func volumeSettledEvent(app *choristerv1alpha1.ChoApplication, key string, was, now choristerv1alpha1.PromotedVolume, there bool) audit.Event {
	action, what := actionVolumeSettled, "volume"
	if strings.HasPrefix(key, sgClusterGVK.Kind+"/") {
		action, what = actionDatabaseSettled, sgClusterGVK.Kind
	}
	how := "it is there again, with the volume that it had"
	switch {
	case there && (now.UID != was.UID || now.VolumeUID != was.VolumeUID):
		how = "promotion " + now.Request + " put the component there since, with the " + what + " that is there now. chorister can't tell what is on it"
	case !there:
		how = howSettled(app, was.Component)
		if strings.HasPrefix(how, "it is there") {
			how = "the component doesn't use this volume any more"
		}
	}
	settled := settledBy(app, key, how)
	settled.Action = action
	settled.Details[holderDetail(key)], settled.Details["component"] = ruleName(key), ruleName(was.Component)
	return settled
}

// markVolumes says on the volume claims of obj whether its time in the archive is over.
func markVolumes(ctx context.Context, c client.Client, obj client.Object) error {
	l := lifecycleOf(obj)
	if l.isVolume == nil {
		return nil
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(obj.GetNamespace())); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	for i := range claims.Items {
		claim := &claims.Items[i]
		if _, marked := claim.Annotations[expiredAnnotation]; !l.isVolume(claim) || marked == (*l.state == lifecycleDeletable) {
			continue
		}
		before := claim.DeepCopy()
		if *l.state == lifecycleDeletable {
			if claim.Annotations == nil {
				claim.Annotations = map[string]string{}
			}
			claim.Annotations[expiredAnnotation] = annotationTrue
		} else {
			delete(claim.Annotations, expiredAnnotation)
		}
		if err := c.Patch(ctx, claim, client.MergeFrom(before)); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("mark volume claim %s: %w", claim.Name, err)
		}
	}
	return nil
}
