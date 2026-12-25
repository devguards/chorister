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
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// The namespaces of domains enforce the Pod Security level "restricted". Here the API
// server itself judges the pods, because no controller makes them in envtest.
var _ = Describe("Workloads in a restricted namespace", func() {
	It("are let in by the cluster", func() {
		const ns = "restricted-pods"
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns,
			Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"}}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns}})).To(Succeed())
		named := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: ns} }
		compute := func(name, variant string) client.Object {
			return &choristerv1alpha1.ChoCompute{ObjectMeta: named(name), Spec: choristerv1alpha1.ChoComputeSpec{
				Application: "a", Domain: "d", Image: "i:1", Variant: variant, Schedule: "0 0 * * *", RunAsUser: ptr.To(int64(7))}}
		}
		cache := func(name string, ha bool) client.Object {
			return &choristerv1alpha1.ChoCache{ObjectMeta: named(name), Spec: choristerv1alpha1.ChoCacheSpec{Application: "a", Domain: "d", Size: "small", HA: ha}}
		}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("queue"), Spec: choristerv1alpha1.ChoQueueSpec{Application: "a", Domain: "d", Type: "nats"}}
		computes := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		caches := &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}

		deploy, set, job, cron := &appsv1.Deployment{}, &appsv1.StatefulSet{}, &batchv1.Job{}, &batchv1.CronJob{}
		for _, c := range []struct {
			obj      client.Object
			r        reconcile.Reconciler
			workload client.Object
			pod      func() corev1.PodSpec
		}{
			{compute("web", "long-running"), computes, deploy, func() corev1.PodSpec { return deploy.Spec.Template.Spec }},
			{compute("job", "job"), computes, job, func() corev1.PodSpec { return job.Spec.Template.Spec }},
			{compute("cron", "cronjob"), computes, cron, func() corev1.PodSpec { return cron.Spec.JobTemplate.Spec.Template.Spec }},
			{cache("cache", false), caches, deploy, func() corev1.PodSpec { return deploy.Spec.Template.Spec }},
			{cache("cache-ha", true), caches, set, func() corev1.PodSpec { return set.Spec.Template.Spec }},
			{queue, &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, set, func() corev1.PodSpec {
				pod := set.Spec.Template.Spec // The controller of StatefulSets would add the volume.
				pod.Volumes = append(pod.Volumes, corev1.Volume{Name: "data"})
				return pod
			}},
		} {
			key := client.ObjectKeyFromObject(c.obj)
			Expect(k8sClient.Create(ctx, c.obj)).To(Succeed())
			_, err := c.r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, c.workload)).To(Succeed())
			Expect(k8sClient.Create(ctx, &corev1.Pod{ObjectMeta: named(key.Name), Spec: c.pod()})).To(Succeed(), key.Name)
		}
	})
})

func TestWorkloadConditionHidesLogin(t *testing.T) {
	cond, _ := workloadCondition(&appsv1.Deployment{}, `pod p: InvalidImageName: Failed to apply default image tag "bob:hunter2@reg.example.com/app": invalid reference format`)
	if strings.Contains(cond.Message, "hunter2") || !strings.Contains(cond.Message, `"***@reg.example.com/app"`) {
		t.Error(cond.Message)
	}
}

func TestWorkloadProblem(t *testing.T) {
	meta := metav1.ObjectMeta{Name: "w", Namespace: "n", Generation: 2}
	labels := map[string]string{"app": "w"}
	template := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}}
	deploy := func(s appsv1.DeploymentStatus) client.Object {
		return &appsv1.Deployment{ObjectMeta: meta, Spec: appsv1.DeploymentSpec{Template: template}, Status: s}
	}
	set := func(s appsv1.StatefulSetStatus) client.Object {
		return &appsv1.StatefulSet{ObjectMeta: meta, Spec: appsv1.StatefulSetSpec{Template: template}, Status: s}
	}
	job := func(s batchv1.JobStatus) client.Object {
		return &batchv1.Job{ObjectMeta: meta, Spec: batchv1.JobSpec{Template: template}, Status: s}
	}
	pod := func(s corev1.PodStatus) client.Object {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "n", Labels: labels}, Spec: corev1.PodSpec{NodeName: "n1"}, Status: s}
	}
	for name, c := range map[string]struct {
		workload, pod client.Object
		want          string
	}{
		"rolled out":          {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}), nil, ""},
		"status of old spec":  {deploy(appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}), nil, "1 of 1 pods of this version are ready"},
		"old pod still there": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1, UnavailableReplicas: 1}), nil, "0 of 1 pods of this version are ready"},
		"pods refused": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Conditions: []appsv1.DeploymentCondition{
			{Type: appsv1.DeploymentReplicaFailure, Status: corev1.ConditionTrue, Message: "violates PodSecurity"}}}), nil, "violates PodSecurity"},
		"image can't be pulled": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, UnavailableReplicas: 1}),
			pod(corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{State: corev1.ContainerState{
				Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "no such image"}}}}}), "pod p: ImagePullBackOff: no such image"},
		"no node": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, UnavailableReplicas: 1}),
			pod(corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "not enough memory"}}}),
			"pod p has no node: not enough memory"},
		"node lost": {set(appsv1.StatefulSetStatus{ObservedGeneration: 2, Replicas: 1, CurrentRevision: "b", UpdateRevision: "b"}),
			pod(corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}, {Type: corev1.ContainersReady, Status: corev1.ConditionTrue}}}),
			"0 of 1 pods of this version are ready. The node n1 of pod p doesn't answer"},
		"set runs":        {set(appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 1, CurrentRevision: "b", UpdateRevision: "b"}), nil, ""},
		"set still moves": {set(appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 1, CurrentRevision: "a", UpdateRevision: "b"}), nil, "1 of 1 pods of this version are ready"},
		"job runs":        {job(batchv1.JobStatus{Ready: ptr.To(int32(1))}), nil, ""},
		"job is done":     {job(batchv1.JobStatus{Succeeded: 1}), nil, ""},
		"job failed": {job(batchv1.JobStatus{Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Message: "too many retries"}}}),
			nil, "too many retries"},
	} {
		t.Run(name, func(t *testing.T) {
			objs := []client.Object{c.workload}
			if c.pod != nil {
				objs = append(objs, c.pod)
			}
			cl := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(objs...).Build()
			got, err := workloadProblem(t.Context(), cl, client.ObjectKeyFromObject(c.workload), c.workload.DeepCopyObject().(client.Object))
			if err != nil || got != c.want {
				t.Errorf("got %q, %v, want %q", got, err, c.want)
			}
		})
	}
}
