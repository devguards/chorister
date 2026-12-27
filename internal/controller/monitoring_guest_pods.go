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
	"encoding/json"
	"fmt"
	"slices"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/redact"
)

// The Services of the monitoring stack send whoever looks for a part of it to each pod with its label "app". The
// admission rule chorister-monitoring keeps others from giving that to a pod, but it can be off for a while. A
// pod that no Deployment of the stack made then gets a part of what is for Loki or Grafana, passwords too.

// isBehindService says whether a Service of the monitoring stack sends somebody to this pod, as soon as it is ready.
func isBehindService(pod *corev1.Pod) bool {
	return slices.Contains(stackServices, pod.Labels["app"]) && pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed
}

// addForeignPods adds the pods behind the Services of the stack that aren't from it, those from one place together. waits says
// that Kubernetes is about to delete one: when somebody deletes a Deployment of chorister, or replaces it, the
// pods of before come from something that is gone, and nobody put them there. If one stays, it counts.
func (r *ChoClusterReconciler) addForeignPods(ctx context.Context, namespace string, found map[string]*unstructured.Unstructured) (waits bool, err error) {
	pods := &corev1.PodList{} // They come first: what they come from was there before them.
	if err := r.List(ctx, pods, client.InNamespace(namespace)); err != nil {
		return false, err
	}
	pods.Items = slices.DeleteFunc(pods.Items, func(pod corev1.Pod) bool { return !isBehindService(&pod) })
	before, seen := r.leftOver[namespace], map[types.UID]time.Time{}
	if r.leftOver == nil {
		r.leftOver = map[string]map[types.UID]time.Time{}
	}
	r.leftOver[namespace] = seen
	if len(pods.Items) == 0 {
		return false, nil
	}
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	sets, deployments := &appsv1.ReplicaSetList{}, &appsv1.DeploymentList{}
	if err := reader.List(ctx, sets, client.InNamespace(namespace)); err != nil {
		return false, err
	}
	if err := reader.List(ctx, deployments, client.InNamespace(namespace)); err != nil {
		return false, err
	}
	groups := map[types.UID]*strangerPods{}
	since := map[types.UID]metav1.Time{}
	for i := range pods.Items {
		pod := &pods.Items[i]
		part := pod.Labels["app"]
		from := metav1.GetControllerOf(pod)
		gone := false // what it says that it comes from
		if from != nil && from.Kind == "ReplicaSet" {
			set := slices.IndexFunc(sets.Items, func(set appsv1.ReplicaSet) bool { return set.UID == from.UID })
			if gone = set < 0; !gone {
				if by := metav1.GetControllerOf(&sets.Items[set]); by != nil && by.Kind == kindDeployment {
					from = by
					gone = !slices.ContainsFunc(deployments.Items, func(d appsv1.Deployment) bool { return d.UID == by.UID })
				}
			}
		}
		if from != nil && !gone && from.Kind == kindDeployment && from.Name == part {
			continue // from chorister, see changedPods
		}
		if gone {
			seen[pod.UID] = before[pod.UID]
			if seen[pod.UID].IsZero() {
				seen[pod.UID] = time.Now()
			}
			// The time of its deletion is when it has to be over.
			if time.Since(seen[pod.UID]) < uneditedInterval || !pod.DeletionTimestamp.IsZero() && time.Since(pod.DeletionTimestamp.Time) < uneditedInterval {
				waits = true
				continue
			}
			from = nil
		}
		group := &strangerPods{kind: kindPods, name: pod.Name, uid: pod.UID}
		if from != nil {
			group = &strangerPods{kind: kindPodsOf + from.Kind, name: from.Name, uid: from.UID}
		}
		if groups[group.uid] == nil {
			group.why = redact.Sprintf("its label app=%s has Service %s send a part of those to it who look for that, as soon as it is ready", part, part)
			groups[group.uid], since[group.uid] = group, behindSince(pod)
		} else if at := behindSince(pod); at.Time.Before(since[group.uid].Time) {
			since[group.uid] = at
		}
		groups[group.uid].pods = append(groups[group.uid].pods, pod)
	}
	for uid, group := range groups {
		o := group.object(namespace, namesOfLogins)
		o.SetCreationTimestamp(since[uid]) // for "from" in the event
		found[ruleKey(o)] = o
	}
	return waits, nil
}

// behindSince is when a pod got its label "app", as far as the API server knows: it has one time for all that a
// program wrote. That is when it was made, if nobody gave it the label later.
func behindSince(pod *corev1.Pod) metav1.Time {
	since := pod.CreationTimestamp
	for _, entry := range pod.ManagedFields {
		var fields struct {
			Metadata struct {
				Labels map[string]any `json:"f:labels"`
			} `json:"f:metadata"`
		}
		if entry.Time == nil || entry.FieldsV1 == nil || json.Unmarshal(entry.FieldsV1.Raw, &fields) != nil {
			continue
		}
		if _, wrote := fields.Metadata.Labels["f:app"]; wrote && entry.Time.Sub(since.Time) > time.Second {
			since = *entry.Time // There is one such entry, or they wrote the same.
		}
	}
	return since
}

// behindService is what the condition says about pods from addForeignPods.
func behindService(o *unstructured.Unstructured) string {
	image, _, _ := unstructured.NestedString(o.Object, "spec", "image")
	why, _, _ := unstructured.NestedString(o.Object, "spec", "why")
	if why == "" {
		return ""
	}
	return fmt.Sprintf(" (%s): %s", image, why)
}
