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
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

const (
	actionVolumeLost    = "ProductionVolumeLost"
	actionVolumeSettled = "ProductionVolumeSettled"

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

// findVolumes compares the volumes of the components in a domain with those on record, and
// puts new ones on record. before and after are the components on record before and after
// content was read. What a promotion works on right now is left for later.
func (l *componentsLost) findVolumes(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication, domain string, before, after []choristerv1alpha1.PromotedComponent, content promotionContent) error {
	namespace := app.Name + "-" + domain
	list := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	claims := map[string]*corev1.PersistentVolumeClaim{}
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
		if obj := content.get(component.Kind, component.Name); obj != nil {
			kept := lifecycleOf(obj)
			if kept == nil || kept.isVolume == nil {
				continue // A promotion can have changed that. What is on the old ones isn't used any more.
			}
			for key, claim := range claims {
				if _, known := mine[key]; !known && kept.isVolume(claim) {
					mine[key] = choristerv1alpha1.PromotedVolume{Component: owner}
				}
			}
		}
		for _, key := range slices.Sorted(maps.Keys(mine)) {
			was := mine[key]
			now, err := volumeNow(ctx, c, claims[key])
			if err != nil {
				return err
			}
			_, reported := app.Status.Missing[key]
			if was.UID == "" || reported && component.Request != was.Request {
				// Seen for the first time, or a promotion has put the component there again since.
				if now != nil {
					now.Component, now.Request = owner, component.Request
					l.volumes[key] = *now
					continue
				}
				if was.UID == "" {
					continue // It has no volume yet.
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

// volumeNow returns the volume behind claim, or nil if there is none.
func volumeNow(ctx context.Context, c client.Reader, claim *corev1.PersistentVolumeClaim) (*choristerv1alpha1.PromotedVolume, error) {
	if claim == nil || claim.DeletionTimestamp != nil || claim.Status.Phase != corev1.ClaimBound || claim.Spec.VolumeName == "" {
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

// volumeLoss returns nil if claim still has the volume on record.
func volumeLoss(component choristerv1alpha1.PromotedComponent, was *choristerv1alpha1.PromotedVolume, claim *corev1.PersistentVolumeClaim, now *choristerv1alpha1.PromotedVolume) *loss {
	one := lossOf(component, nil) // for whether its time is over
	one.volume = was
	switch {
	case claim == nil:
		one.state = volumeDeleted
	case string(claim.UID) != was.UID:
		created := claim.CreationTimestamp
		one.state, one.replaced = missingReplaced, &created
	case claim.DeletionTimestamp != nil:
		one.state, one.deleted = volumeDeleted, claim.DeletionTimestamp
	case now == nil:
		one.state = volumeLost
	case now.VolumeUID != was.VolumeUID:
		one.state = volumeOther
	default:
		return nil
	}
	return one
}

// volumeSettledEvent says why the volume that was on record doesn't count as lost any more.
// now is what is on record from now on, if there is anything.
func volumeSettledEvent(app *choristerv1alpha1.ChoApplication, key string, was, now choristerv1alpha1.PromotedVolume, there bool) audit.Event {
	how := "it is there again, with the volume that it had"
	switch {
	case there && (now.UID != was.UID || now.VolumeUID != was.VolumeUID):
		how = "promotion " + now.Request + " put the component there since, with the volume that is there now. chorister can't tell what is on it"
	case !there:
		how = howSettled(app, was.Component)
		if strings.HasPrefix(how, "it is there") {
			how = "the component keeps nothing on a volume any more"
		}
	}
	settled := settledBy(app, key, how)
	settled.Action = actionVolumeSettled
	settled.Details["claim"], settled.Details["component"] = ruleName(key), ruleName(was.Component)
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
