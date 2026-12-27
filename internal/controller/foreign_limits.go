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
	"regexp"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// onlyLimits is about what scales or limits production without a promotion, from before the
// admission rules or made while they were off. A quota of no pods stops a whole domain.
var onlyLimits = foreignKind{
	detail: "limit", found: "ForeignLimitFound", gone: "ForeignLimitGone",
	condition: "LimitsFromChorister", reason: "OtherLimits",
	ok: "chorister made everything that scales or limits production",
	wrong: "chorister didn't make these, and they can scale, resize or stop what runs in production. Delete them. Scaling and " +
		"resources belong into a component, quotas into the ChoApplication: ",
	elsewhere: "chorister doesn't look for quotas and autoscalers in another cluster: ",
}

const (
	domainQuotaName      = "domain-quota"
	domainLimitRangeName = "domain-limit-range"
	hpaSuffix, pdbSuffix = "-hpa", "-pdb"
)

var (
	quotaKind      = corev1.SchemeGroupVersion.WithKind("ResourceQuota")
	limitRangeKind = corev1.SchemeGroupVersion.WithKind("LimitRange")
	hpaKind        = autoscalingv2.SchemeGroupVersion.WithKind("HorizontalPodAutoscaler")
	vpaKind        = schema.GroupVersionKind{Group: "autoscaling.k8s.io", Version: "v1", Kind: "VerticalPodAutoscaler"}
	pdbKind        = policyv1.SchemeGroupVersion.WithKind("PodDisruptionBudget")
	limitKinds     = []schema.GroupVersionKind{quotaKind, limitRangeKind, hpaKind, vpaKind, pdbKind}
)

func isLimit(kind string) bool {
	return slices.ContainsFunc(limitKinds, func(k schema.GroupVersionKind) bool { return k.Kind == kind })
}

// foreignLimits returns what scales or limits the pods in the namespaces and isn't from
// chorister, or from StackGres for a database. One that is being deleted still limits.
func (k *ruleKeeper) foreignLimits(ctx context.Context, application string, namespaces []string) ([]*unstructured.Unstructured, error) {
	var found []*unstructured.Unstructured
	for _, namespace := range namespaces {
		for _, kind := range limitKinds {
			items, err := k.list(ctx, kind, namespace)
			if err != nil {
				return nil, fmt.Errorf("list %ss: %w", kind.Kind, err)
			}
			for i := range items {
				explained, err := k.limitExplained(ctx, application, &items[i])
				if err != nil {
					return nil, err
				}
				if !explained {
					found = append(found, &items[i])
				}
			}
		}
	}
	return found, nil
}

// limitExplained goes by the name and the owner. What it says needs no look: the controller
// that makes it puts that right, and Kubernetes removes it when its only owner isn't there.
func (k *ruleKeeper) limitExplained(ctx context.Context, application string, o *unstructured.Unstructured) (bool, error) {
	suffix := ""
	switch o.GetKind() {
	case quotaKind.Kind:
		return o.GetName() == domainQuotaName && o.GetLabels()[labelApplication] == application, nil
	case limitRangeKind.Kind:
		return o.GetName() == domainLimitRangeName && o.GetLabels()[labelApplication] == application, nil
	case hpaKind.Kind:
		suffix = hpaSuffix
	case pdbKind.Kind:
		suffix = pdbSuffix
	default:
		return false, nil
	}
	owner := metav1.GetControllerOf(o)
	if owner == nil || len(o.GetOwnerReferences()) > 1 {
		return false, nil
	}
	if owner.Kind == sgClusterGVK.Kind && owner.APIVersion == sgClusterGVK.GroupVersion().String() {
		return o.GetKind() == pdbKind.Kind, nil
	}
	if owner.Kind != "ChoCompute" || owner.APIVersion != choristerv1alpha1.GroupVersion.String() || o.GetName() != owner.Name+suffix {
		return false, nil
	}
	compute := &choristerv1alpha1.ChoCompute{}
	if err := k.target.Get(ctx, client.ObjectKey{Namespace: o.GetNamespace(), Name: owner.Name}, compute); err != nil {
		return client.IgnoreNotFound(err) == nil, client.IgnoreNotFound(err)
	}
	// A copied owner proves nothing. chorister deletes what isn't declared any more, but this look can come first.
	declares := o.GetKind() == hpaKind.Kind && compute.Spec.Autoscaling != nil || o.GetKind() == pdbKind.Kind && podsToKeep(compute) > 0
	recorded := slices.ContainsFunc(compute.Status.Written, func(w choristerv1alpha1.WrittenObject) bool {
		return w.Kind == o.GetKind() && w.Name == o.GetName() && w.UID == string(o.GetUID())
	})
	return slices.Contains(makes(compute), "Deployment") && (declares || recorded), nil // Nobody looks after one for a job.
}

// limitChanges leaves out what Kubernetes counts all the time, in the status.
var limitChanges = predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
	state := func(o client.Object) string {
		content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
		if err != nil {
			return o.GetResourceVersion()
		}
		return shortHash(o.GetUID(), o.GetLabels(), o.GetOwnerReferences(), content["spec"])
	}
	return state(e.ObjectOld) != state(e.ObjectNew)
}}

// podName is in the reason why a pod can't be made. Each try has another one.
var podName = regexp.MustCompile(`pods "[^"]*"`)

// missingPods says what a Deployment or StatefulSet lacks: pods that Kubernetes doesn't make,
// for instance because of a quota. Nobody sees that from the pods that are there.
func missingPods(o client.Object) string {
	want, have, why := int32(0), int32(0), ""
	switch o := o.(type) {
	case *appsv1.Deployment:
		want, have = ptr.Deref(o.Spec.Replicas, 1), o.Status.Replicas
		for _, c := range o.Status.Conditions {
			if c.Type == appsv1.DeploymentReplicaFailure && c.Status == corev1.ConditionTrue {
				why = "Kubernetes can't make more: " + podName.ReplaceAllString(c.Message, "a pod")
			}
		}
	case *appsv1.StatefulSet:
		want, have = ptr.Deref(o.Spec.Replicas, 1), o.Status.Replicas
	}
	if have >= want && why == "" {
		return ""
	}
	return strings.TrimSuffix(fmt.Sprintf("%s has %d of %d pods. %s", o.GetName(), have, want, why), ". ")
}

var missingPodsChange = predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
	return missingPods(e.ObjectOld) != missingPods(e.ObjectNew)
}}

// lacking returns what the Deployments and StatefulSets in a namespace lack.
func (r *ChoApplicationReconciler) lacking(ctx context.Context, namespace string) ([]string, error) {
	deployments, sets := &appsv1.DeploymentList{}, &appsv1.StatefulSetList{}
	if err := r.List(ctx, deployments, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	if err := r.List(ctx, sets, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	var lacking []string
	for i := range deployments.Items {
		lacking = append(lacking, missingPods(&deployments.Items[i]))
	}
	for i := range sets.Items {
		lacking = append(lacking, missingPods(&sets.Items[i]))
	}
	slices.Sort(lacking) // A list from the cache has no order.
	return slices.DeleteFunc(lacking, func(s string) bool { return s == "" }), nil
}
