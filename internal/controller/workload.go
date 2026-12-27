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
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/chorister-dev/chorister/internal/redact"
)

// notRunningRetry is how soon a workload that doesn't run is looked at again. The
// reason is often in the pods, and their changes don't start a reconciliation.
const notRunningRetry = 10 * time.Second

// restrictPod makes a pod meet the Pod Security level "restricted", which the
// namespaces of domains and sandboxes enforce: the cluster refuses any other pod.
// user is for an image that would start as root. Nil keeps the user of the image.
func restrictPod(pod *corev1.PodSpec, user *int64) {
	pod.SecurityContext = &corev1.PodSecurityContext{
		RunAsNonRoot:   ptr.To(true),
		RunAsUser:      user,
		RunAsGroup:     user,
		FSGroup:        user, // or it can't write to its volumes
		SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
	for i := range pod.Containers {
		pod.Containers[i].SecurityContext = &corev1.SecurityContext{
			AllowPrivilegeEscalation: ptr.To(false),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		}
	}
}

// workloadProblem reads the Deployment, StatefulSet or Job that a resource made, and
// says why its current version doesn't run. It is empty when that runs.
func workloadProblem(ctx context.Context, c client.Client, key client.ObjectKey, workload client.Object) (string, error) {
	if err := c.Get(ctx, key, workload); errors.IsNotFound(err) {
		return "it was just created", nil // The cache lags behind.
	} else if err != nil {
		return "", err
	}
	var labels map[string]string
	var ready, want int32
	switch w := workload.(type) {
	case *appsv1.Deployment:
		s := w.Status
		labels, ready, want = w.Spec.Template.Labels, s.UpdatedReplicas-s.UnavailableReplicas, ptr.Deref(w.Spec.Replicas, 1)
		// The available pods can be those of the version before, so none of it may be left.
		if s.ObservedGeneration >= w.Generation && s.UpdatedReplicas >= want && s.AvailableReplicas >= want && s.Replicas == s.UpdatedReplicas {
			return "", nil
		}
		for _, cond := range s.Conditions {
			if cond.Type == appsv1.DeploymentReplicaFailure && cond.Status == corev1.ConditionTrue {
				return podName.ReplaceAllString(cond.Message, "a pod"), nil
			}
		}
	case *appsv1.StatefulSet:
		s := w.Status
		labels, ready, want = w.Spec.Template.Labels, s.ReadyReplicas, ptr.Deref(w.Spec.Replicas, 1)
		if s.ObservedGeneration >= w.Generation && ready >= want && s.CurrentRevision == s.UpdateRevision {
			return "", nil
		}
	case *batchv1.Job:
		labels, want = w.Spec.Template.Labels, 1
		for _, cond := range w.Status.Conditions {
			if cond.Type == batchv1.JobFailed && cond.Status == corev1.ConditionTrue {
				return cond.Message, nil
			}
		}
		if w.Status.Succeeded > 0 || ptr.Deref(w.Status.Ready, 0) > 0 {
			return "", nil
		}
	default:
		return "", fmt.Errorf("can't tell whether %T runs", workload)
	}
	problem, err := podProblem(ctx, c, key.Namespace, labels, max(ready, 0), want)
	if err == nil {
		var refused string
		refused, err = refusedPods(ctx, c, workload)
		problem += refused
	}
	if kind, _ := apiutil.GVKForObject(workload, c.Scheme()); err == nil && !workload.GetDeletionTimestamp().IsZero() { // Nothing that the pods say explains that.
		problem = beingDeleted(kind.Kind, key.Name) + ". " + problem
	}
	return problem, err
}

// refusedPods says why Kubernetes doesn't make the pods that a StatefulSet or Job lacks, for instance because of a quota.
// Only its events tell: neither of them has a condition for that, as a Deployment does.
func refusedPods(ctx context.Context, c client.Client, workload client.Object) (string, error) {
	kind := ""
	switch w := workload.(type) {
	case *appsv1.StatefulSet:
		if w.Status.Replicas < ptr.Deref(w.Spec.Replicas, 1) {
			kind = kindStatefulSet
		}
	case *batchv1.Job:
		if w.Status.Active == 0 {
			kind = "Job"
		}
	}
	if kind == "" {
		return "", nil
	}
	events, err := eventsIn(ctx, c, workload.GetNamespace())
	if err != nil {
		return "", err
	}
	var last time.Time
	why := ""
	for i := range events {
		event := &events[i]
		if about := event.InvolvedObject; about.Kind != kind || about.UID != workload.GetUID() || !lastSeen(event).After(last) {
			continue
		}
		switch event.Reason {
		case "FailedCreate":
			last, why = lastSeen(event), event.Message
		case "SuccessfulCreate": // Whatever kept it from that before is over.
			last, why = lastSeen(event), ""
		}
	}
	if why == "" {
		return "", nil
	}
	return ". Kubernetes couldn't make one when it tried last: " + podName.ReplaceAllString(why, "a pod"), nil
}

// eventsIn returns the events in a namespace, from the API server: no cache keeps them.
func eventsIn(ctx context.Context, c client.Client, namespace string) ([]corev1.Event, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "EventList"})
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list the events in %s: %w", namespace, err)
	}
	events := make([]corev1.Event, len(list.Items))
	for i := range list.Items {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &events[i]); err != nil {
			return nil, fmt.Errorf("read an event in %s: %w", namespace, err)
		}
	}
	return events, nil
}

// lastSeen is when something was reported last. Some programs only write one of the times.
func lastSeen(event *corev1.Event) time.Time {
	at := event.LastTimestamp.Time
	if event.Series != nil && event.Series.LastObservedTime.After(at) {
		at = event.Series.LastObservedTime.Time
	}
	if event.EventTime.After(at) {
		at = event.EventTime.Time
	}
	return at
}

// podProblem gives the reason that the first pod in trouble has, or else a count.
func podProblem(ctx context.Context, c client.Client, namespace string, labels map[string]string, ready, want int32) (string, error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(namespace), client.MatchingLabels(labels)); err != nil {
		return "", err
	}
	lost := ""
	for i := range pods.Items {
		pod := &pods.Items[i]
		is := map[corev1.PodConditionType]corev1.ConditionStatus{}
		for _, cond := range pod.Status.Conditions {
			is[cond.Type] = cond.Status
			if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
				why := cond.Message
				if machine := lostMachine(ctx, c, pod); machine != "" {
					why = fmt.Sprintf("its data is on the machine %s, which isn't in the cluster any more. It is there again if that machine comes back with the same name. "+
						`If it doesn't, see "When a machine is lost for good" in docs/restore-a-database.md`, machine)
				}
				return fmt.Sprintf("pod %s has no node: %s", pod.Name, why), nil
			}
		}
		// The node says both. When it stops answering, Kubernetes changes only the first.
		if is[corev1.PodReady] == corev1.ConditionFalse && is[corev1.ContainersReady] == corev1.ConditionTrue && len(pod.Spec.ReadinessGates) == 0 {
			lost = fmt.Sprintf(". The node %s of pod %s doesn't answer", pod.Spec.NodeName, pod.Name)
		}
		for _, cs := range pod.Status.ContainerStatuses {
			if w := cs.State.Waiting; w != nil && w.Reason != "ContainerCreating" {
				return redact.Sprintf("pod %s: %s: %s", pod.Name, w.Reason, w.Message), nil
			}
		}
	}
	return fmt.Sprintf("%d of %d pods of this version are ready", ready, want) + lost, nil
}

// lostMachine names the machine that has a volume of pod on its own disk and isn't in the cluster any more. It is empty
// if there is none, or if that can't be read: what the scheduler says is right too.
func lostMachine(ctx context.Context, c client.Client, pod *corev1.Pod) string {
	for _, v := range pod.Spec.Volumes {
		claim, volume := &corev1.PersistentVolumeClaim{}, &corev1.PersistentVolume{}
		if v.PersistentVolumeClaim == nil ||
			c.Get(ctx, client.ObjectKey{Namespace: pod.Namespace, Name: v.PersistentVolumeClaim.ClaimName}, claim) != nil || claim.Spec.VolumeName == "" ||
			liveGet(ctx, c, client.ObjectKey{Name: claim.Spec.VolumeName}, volume) != nil {
			continue
		}
		if machine, err := goneMachine(ctx, c, volume); err == nil && machine != "" {
			return machine
		}
	}
	return ""
}

// goneMachine names the machine that has volume on its own disk, if no machine that can use it is in the cluster any more.
func goneMachine(ctx context.Context, c client.Client, volume *corev1.PersistentVolume) (string, error) {
	if volume.Spec.NodeAffinity == nil || volume.Spec.NodeAffinity.Required == nil {
		return "", nil
	}
	nodes, there := &corev1.NodeList{}, map[string]bool{}
	if err := (liveReader{c}).List(ctx, nodes); err != nil {
		return "", fmt.Errorf("list nodes: %w", err)
	}
	for i := range nodes.Items {
		host := nodes.Items[i].Labels[corev1.LabelHostname]
		if host == "" {
			return "", nil // It could be that one.
		}
		there[host], there[nodes.Items[i].Name] = true, true
	}
	machine := ""
	for _, term := range volume.Spec.NodeAffinity.Required.NodeSelectorTerms {
		// Any term is enough for the volume, and a term needs all of its expressions.
		at := slices.IndexFunc(term.MatchExpressions, func(on corev1.NodeSelectorRequirement) bool {
			return on.Key == corev1.LabelHostname && on.Operator == corev1.NodeSelectorOpIn && !slices.ContainsFunc(on.Values, func(v string) bool { return there[v] })
		})
		if at < 0 {
			return "", nil
		}
		machine = redact.Join(term.MatchExpressions[at].Values, ", ")
	}
	return machine, nil
}

const reasonNotRunning = "NotRunning"

// workloadCondition is the condition Ready of a resource that runs pods, and when to
// look at it again. workload is what runs them, or nil. If somebody deleted that, its pods can run for as long as a finalizer keeps it.
func workloadCondition(obj client.Object, problem string, workload client.Object) (metav1.Condition, ctrl.Result) {
	cond := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Running",
		Message:            "Runs",
		ObservedGeneration: obj.GetGeneration(),
	}
	if problem == "" {
		if workload != nil && !workload.GetDeletionTimestamp().IsZero() {
			cond.Message = beingDeleted(kindNameOf(workload), workload.GetName()) + ". Still runs"
		}
		return cond, ctrl.Result{}
	}
	cond.Status, cond.Reason = metav1.ConditionFalse, reasonNotRunning
	cond.Message = "Doesn't run: " + redact.Item(problem) // A node quotes the address of an image.
	return cond, ctrl.Result{RequeueAfter: notRunningRetry}
}
