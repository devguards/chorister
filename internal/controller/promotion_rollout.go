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

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/registry"
)

const (
	// defaultRolloutLimit is what Kubernetes gives a Deployment as well.
	defaultRolloutLimit = 10 * time.Minute
	// rolloutPoll is how often production is looked at. It can be another cluster,
	// which can't be watched from here.
	rolloutPoll = 5 * time.Second
)

func isCopied(pr *choristerv1alpha1.ChoPromotionRequest) bool {
	return meta.IsStatusConditionTrue(pr.Status.Conditions, choristerv1alpha1.PromotionCopied)
}

// waitForRollout ends a promotion whose resources are in production: as completed
// once they run, as failed when they still don't after the limit, and as replaced if a later
// one has put its own content there: what runs then says nothing about this one.
func (r *ChoPromotionRequestReconciler) waitForRollout(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, production client.Client) (ctrl.Result, error) {
	// Not from the cache: it can still name the request before this one.
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}
	if last := app.Status.Promoted[pr.Spec.Domain].Request; last != "" && last != pr.Name {
		message := fmt.Sprintf("Request %s put its own content into production before chorister had seen everything of this one run", last)
		setCondition(&pr.Status.Conditions, metav1.Condition{Type: choristerv1alpha1.PromotionRolledOut, Status: metav1.ConditionFalse,
			Reason: choristerv1alpha1.PromotionReplaced, Message: message, ObservedGeneration: pr.Generation})
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionReplaced, "OvertakenByLater", message)
	}
	namespace := fmt.Sprintf("%s-%s", pr.Spec.Application, pr.Spec.Domain)
	replaced, stays, err := replacedBy(ctx, production, namespace, pr)
	if err != nil {
		return ctrl.Result{}, err
	}
	if stays != "" {
		setCondition(&pr.Status.Conditions, metav1.Condition{Type: choristerv1alpha1.PromotionRolledOut, Status: metav1.ConditionFalse,
			Reason: reasonNotReplaced, Message: stays, ObservedGeneration: pr.Generation})
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonNotReplaced, "The approved resources are in production, but "+stays)
	}
	waiting, unchecked, closed, paused, err := rolloutState(ctx, production, namespace, pr.Status.Content.Resources)
	if err != nil {
		return ctrl.Result{}, err
	}
	waiting = append(slices.Clone(replaced), waiting...)
	cond := metav1.Condition{
		Type:               choristerv1alpha1.PromotionRolledOut,
		Status:             metav1.ConditionTrue,
		Reason:             "Running",
		Message:            "The promoted resources run in production",
		ObservedGeneration: pr.Generation,
	}
	if len(unchecked) > 0 {
		cond.Message += ". Not checked, because chorister can't tell: " + redact.Join(unchecked, ", ")
	}
	if len(closed) > 0 {
		cond.Message += ". " + redact.Join(closed, ". ")
	}
	if len(waiting) == 0 {
		if err := r.forgetEditors(ctx, pr); err != nil {
			return ctrl.Result{}, err
		}
		setCondition(&pr.Status.Conditions, cond)
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionCompleted, "PromotionComplete", cond.Message)
	}

	cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, reasonNotRunning, redact.Join(waiting, "; ")
	if len(replaced) > 0 {
		cond.Status, cond.Reason = metav1.ConditionUnknown, "Replacing"
	} else if paused {
		cond.Status, cond.Reason = metav1.ConditionUnknown, reasonBackupRuns
	}
	setCondition(&pr.Status.Conditions, cond)
	if cond.Status == metav1.ConditionUnknown { // A backup can take hours, and a bucket can be away as long. The time counts from when that is over.
		return ctrl.Result{RequeueAfter: rolloutPoll}, r.Status().Update(ctx, pr)
	}
	limit := r.RolloutLimit
	if limit == 0 {
		limit = defaultRolloutLimit
	}
	since := meta.FindStatusCondition(pr.Status.Conditions, choristerv1alpha1.PromotionRolledOut).LastTransitionTime
	if time.Since(since.Time) > limit {
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "RolloutFailed",
			fmt.Sprintf("The approved resources are in production, but after %s they don't all run. %s", limit, cond.Message))
	}
	return ctrl.Result{RequeueAfter: rolloutPoll}, r.Status().Update(ctx, pr)
}

// reasonNotReplaced is why a promotion ends when its approvers read that a database begins again, and it can't.
const reasonNotReplaced = "NotReplaced"

// replacedBy returns the databases that pr has begin again and that haven't yet, and in stays what became of one that can't any more.
func replacedBy(ctx context.Context, production client.Client, namespace string, pr *choristerv1alpha1.ChoPromotionRequest) (waiting []string, stays string, err error) {
	for _, res := range pr.Status.Content.Resources {
		if res.Kind != kindDatabase {
			continue
		}
		db := &choristerv1alpha1.ChoDatabase{}
		if err := production.Get(ctx, client.ObjectKey{Namespace: namespace, Name: res.Name}, db); errors.IsNotFound(err) {
			continue // rolloutState says so.
		} else if err != nil {
			return nil, "", err
		}
		if why := notReplaced(db, pr); why != "" {
			return nil, fmt.Sprintf("ChoDatabase %s stays, though the approvers read that it begins again: %s. Ask again to see what a promotion would do now", res.Name, why), nil
		}
		if db.Annotations[givesUpAnnotation] != "" && db.Annotations[begunForAnnotation] == nameFor(pr) {
			waiting = append(waiting, "ChoDatabase/"+res.Name+" hasn't begun again yet")
		}
	}
	return waiting, "", nil
}

// rolloutState looks at the promoted resources in production. It returns those that
// aren't ready with the reason, those of which nobody checks whether they run, and what stays closed, as the
// approvers read, although the rest of its ChoNetwork is ready. paused says that a
// database takes no change now because of a backup.
func rolloutState(ctx context.Context, production client.Client, namespace string, resources []choristerv1alpha1.PromotedResource) (waiting, unchecked, closed []string, paused bool, err error) {
	for _, res := range resources {
		name := res.Kind + "/" + res.Name
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(res.Kind))
		if err := production.Get(ctx, client.ObjectKey{Namespace: namespace, Name: res.Name}, obj); errors.IsNotFound(err) {
			waiting = append(waiting, name+" isn't in production anymore")
			continue
		} else if err != nil {
			return nil, nil, nil, false, err
		}
		var status struct {
			Status struct {
				Conditions []metav1.Condition `json:"conditions"`
			} `json:"status"`
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &status); err != nil {
			return nil, nil, nil, false, fmt.Errorf("read the status of %s: %w", name, err)
		}
		ready := meta.FindStatusCondition(status.Status.Conditions, "Ready")
		applied := meta.FindStatusCondition(status.Status.Conditions, conditionApplied)
		image, _, _ := unstructured.NestedString(obj.Object, "spec", "image")
		image = registry.WithoutLogin(image)
		switch {
		case res.Image != "" && image != res.Image: // Then its state says nothing about what was approved.
			waiting = append(waiting, name+" has another image by now: "+image)
		case ready == nil || ready.ObservedGeneration < obj.GetGeneration():
			waiting = append(waiting, name+" wasn't picked up yet")
		case ready.Status == metav1.ConditionFalse && ready.Reason == reasonPathsStayClosed && res.Kind == "ChoNetwork":
			closed = append(closed, name+": "+ready.Message)
		case ready.Status != metav1.ConditionTrue:
			waiting = append(waiting, name+": "+ready.Message)
		case applied != nil && applied.Status == metav1.ConditionFalse:
			waiting = append(waiting, name+": "+applied.Message)
			paused = paused || applied.Reason == reasonBackupRuns
		case res.Kind == "ChoStorage":
			unchecked = append(unchecked, name)
		}
	}
	return waiting, unchecked, closed, paused, nil
}
