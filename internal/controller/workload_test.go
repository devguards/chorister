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
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// The namespaces of domains enforce the Pod Security level "restricted". Here the API
// server itself judges the pods, because no controller makes them in envtest.
var _ = Describe("Workloads in a restricted namespace", func() {
	It("are let in by the cluster", func() {
		ns := homeOf("restricted", "pods")
		Expect(k8sClient.Patch(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, client.RawPatch(types.MergePatchType,
			[]byte(`{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}`)))).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns}})).To(Succeed())
		named := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: ns} }
		compute := func(name, variant string) client.Object {
			return &choristerv1alpha1.ChoCompute{ObjectMeta: named(name), Spec: choristerv1alpha1.ChoComputeSpec{
				Application: "restricted", Domain: "pods", Image: "i:1", Variant: variant, Schedule: "0 0 * * *", RunAsUser: ptr.To(int64(7))}}
		}
		cache := func(name string, ha bool) client.Object {
			return &choristerv1alpha1.ChoCache{ObjectMeta: named(name), Spec: choristerv1alpha1.ChoCacheSpec{Application: "restricted", Domain: "pods", Size: "small", HA: ha}}
		}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: named("queue"), Spec: choristerv1alpha1.ChoQueueSpec{Application: "restricted", Domain: "pods", Type: "nats"}}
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
	cond, _ := workloadCondition(&appsv1.Deployment{}, `pod p: InvalidImageName: Failed to apply default image tag "bob:hunter2@reg.example.com/app": invalid reference format`, nil)
	if strings.Contains(cond.Message, "hunter2") || !strings.Contains(cond.Message, `"***@reg.example.com/app"`) {
		t.Error(cond.Message)
	}
}

// The scheduler only says that "1 node(s) didn't match PersistentVolume's node affinity". That there is no such node
// any more, and which one it was, nobody can guess from that.
func TestVolumeOnALostMachine(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "db-0", Namespace: "n", Labels: map[string]string{"app": "db"}},
		Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "tmp"}, {Name: "data", VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-db-0"}}}}},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "0/2 nodes are available"}}}}
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data-db-0", Namespace: "n"}, Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "pv"}}
	volume := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv"}, Spec: corev1.PersistentVolumeSpec{NodeAffinity: &corev1.VolumeNodeAffinity{
		Required: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchExpressions: []corev1.NodeSelectorRequirement{
			{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"m2"}}}}}}}}}
	node := func(name string) client.Object {
		return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-" + name, Labels: map[string]string{corev1.LabelHostname: name}}}
	}
	for want, objs := range map[string][]client.Object{
		"pod db-0 has no node: its data is on the machine m2, which isn't in the cluster any more. It is there again if that machine comes back with the same name. " +
			`If it doesn't, see "When a machine is lost for good" in docs/restore-a-database.md`: {pod, claim, volume, node("m1")},
		"pod db-0 has no node: 0/2 nodes are available":  {pod, claim, volume, node("m1"), node("m2")},
		"pod db-0 has no node: 0/2 nodes are available ": {pod, claim, node("m1")},
	} {
		cl := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(objs...).Build()
		if got, err := podProblem(t.Context(), cl, "n", pod.Labels, 0, 1); err != nil || got != strings.TrimSpace(want) {
			t.Errorf("got %q, %v, want %q", got, err, want)
		}
	}
}

// What somebody deleted is there as long as a finalizer keeps it. What came in its place isn't what was lost.
func TestWhenDeletedDataGoes(t *testing.T) {
	const key = "PersistentVolumeClaim/shop-pay/data"
	now := metav1.Now()
	for name, c := range map[string]struct {
		uid, state, want string
		deleted          *metav1.Time
		finalizers       []string
	}{
		"in use":                 {"u", volumeDeleted, "when no pod uses it any more", &now, []string{claimInUse}},
		"kept by something else": {"u", volumeDeleted, "when these finalizers are off: kubernetes.io/pvc-protection, example.com/x", &now, []string{claimInUse, "example.com/x"}},
		"another one":            {"v", volumeDeleted, "", &now, []string{claimInUse}},
		"not deleted":            {"u", volumeDeleted, "", nil, []string{claimInUse}},
		"without its volume":     {"u", volumeLost, "", &now, []string{claimInUse}},
	} {
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "shop-pay", UID: types.UID(c.uid), DeletionTimestamp: c.deleted, Finalizers: c.finalizers}}
		cl := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(claim).Build()
		if got, err := goesWhen(t.Context(), cl, key, choristerv1alpha1.PromotedVolume{UID: "u"}, c.state); err != nil || got != c.want {
			t.Errorf("%s: got %q, %v, want %q", name, got, err, c.want)
		}
	}
	if got, err := goesWhen(t.Context(), fake.NewClientBuilder().WithScheme(scheme.Scheme).Build(), key, choristerv1alpha1.PromotedVolume{UID: "u"}, volumeDeleted); err != nil || got != "" {
		t.Errorf("gone: got %q, %v", got, err)
	}
}

// One of two instances got a new volume because its machine was lost for good. The other one has all the data.
func TestDataOfADatabaseWithTwoInstances(t *testing.T) {
	const claim = "PersistentVolumeClaim/shop-pay/pay-main-data-pay-main-"
	ours := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(ours), choristerv1alpha1.AddToScheme(ours)); err != nil {
		t.Fatal(err)
	}
	for want, c := range map[string]struct {
		ha      bool
		missing []string
	}{
		"":                                   {true, []string{"1"}},
		ruleName(claim+"1") + " was deleted": {false, []string{"1"}}, // what is left of a second instance can be old
		ruleName(claim+"0") + " was deleted; " + ruleName(claim+"1") + " was deleted": {true, []string{"0", "1"}},
	} {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "home"}}
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}}}
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: ns.Name}, Spec: choristerv1alpha1.ChoDatabaseSpec{HA: c.ha}}
		app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{
			{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: "main"}, Request: "p1"}}}}
		app.Status.Volumes, app.Status.Missing = map[string]choristerv1alpha1.PromotedVolume{}, map[string]string{}
		for _, instance := range []string{"0", "1"} {
			app.Status.Volumes[claim+instance] = choristerv1alpha1.PromotedVolume{Component: kindDatabase + "/shop-pay/main", UID: "u", Request: "p1"}
		}
		for _, instance := range c.missing {
			app.Status.Missing[claim+instance] = volumeDeleted
		}
		cl := fake.NewClientBuilder().WithScheme(ours).WithObjects(app, ns).Build()
		if got, _, err := lostData(t.Context(), cl, db); err != nil || got != want {
			t.Errorf("ha %v, lost %v: got %q, %v, want %q", c.ha, c.missing, got, err, want)
		}
	}
}

func TestWorkloadProblem(t *testing.T) {
	meta := metav1.ObjectMeta{Name: "w", Namespace: "n", UID: "u", Generation: 2}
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
	const refused = `is forbidden: exceeded quota: domain-quota, requested: limits.cpu=5, used: limits.cpu=0, limited: limits.cpu=4`
	event := func(minute int, reason, kind, uid, says string) client.Object {
		return &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("e%d%s%s", minute, kind, uid), Namespace: "n"}, Reason: reason, Message: says,
			InvolvedObject: corev1.ObjectReference{Kind: kind, Name: "w", UID: types.UID(uid)}, LastTimestamp: metav1.NewTime(time.Date(2026, 12, 27, 9, minute, 0, 0, time.UTC))}
	}
	pod := func(s corev1.PodStatus) client.Object {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "n", Labels: labels}, Spec: corev1.PodSpec{NodeName: "n1"}, Status: s}
	}
	for name, c := range map[string]struct {
		workload, pod client.Object
		want          string
		events        []client.Object
	}{
		"rolled out":          {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}), nil, "", nil},
		"status of old spec":  {deploy(appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}), nil, "1 of 1 pods of this version are ready", nil},
		"old pod still there": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1, UnavailableReplicas: 1}), nil, "0 of 1 pods of this version are ready", nil},
		"pods refused": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Conditions: []appsv1.DeploymentCondition{
			{Type: appsv1.DeploymentReplicaFailure, Status: corev1.ConditionTrue, Message: "violates PodSecurity"}}}), nil, "violates PodSecurity", nil},
		"pods refused, each time with another name": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Conditions: []appsv1.DeploymentCondition{
			{Type: appsv1.DeploymentReplicaFailure, Status: corev1.ConditionTrue, Message: `pods "w-5d8f-x7k2p" ` + refused}}}), nil, "a pod " + refused, nil},
		"pod of a set refused": {set(appsv1.StatefulSetStatus{ObservedGeneration: 2}), nil,
			"0 of 1 pods of this version are ready. Kubernetes couldn't make one when it tried last: create Pod w-0 in StatefulSet w failed error: a pod " + refused, []client.Object{
				event(1, "FailedCreate", "StatefulSet", "u", "something else"),
				event(2, "FailedCreate", "StatefulSet", "u", `create Pod w-0 in StatefulSet w failed error: pods "w-0" `+refused),
				event(3, "FailedCreate", "StatefulSet", "one of before", "not about this one"),
				event(4, "FailedCreate", "Job", "u", "not about this one")}},
		"pod of a set refused before": {set(appsv1.StatefulSetStatus{ObservedGeneration: 2}), nil, "0 of 1 pods of this version are ready", []client.Object{
			event(2, "FailedCreate", "StatefulSet", "u", "refused"), event(3, "SuccessfulCreate", "StatefulSet", "u", "create Pod w-0 in StatefulSet w successful")}},
		"set has its pod now": {set(appsv1.StatefulSetStatus{ObservedGeneration: 2, Replicas: 1}), nil, "0 of 1 pods of this version are ready", []client.Object{
			event(2, "FailedCreate", "StatefulSet", "u", "refused")}},
		"pod of a job refused": {job(batchv1.JobStatus{}), nil, "0 of 1 pods of this version are ready. Kubernetes couldn't make one when it tried last: Error creating: a pod " + refused,
			[]client.Object{event(2, "FailedCreate", "Job", "u", `Error creating: pods "w-abcde" `+refused)}},
		"image can't be pulled": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, UnavailableReplicas: 1}),
			pod(corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{State: corev1.ContainerState{
				Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "no such image"}}}}}), "pod p: ImagePullBackOff: no such image", nil},
		"no node": {deploy(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, UnavailableReplicas: 1}),
			pod(corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "not enough memory"}}}),
			"pod p has no node: not enough memory", nil},
		"node lost": {set(appsv1.StatefulSetStatus{ObservedGeneration: 2, Replicas: 1, CurrentRevision: "b", UpdateRevision: "b"}),
			pod(corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}, {Type: corev1.ContainersReady, Status: corev1.ConditionTrue}}}),
			"0 of 1 pods of this version are ready. The node n1 of pod p doesn't answer", nil},
		"set runs":        {set(appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 1, CurrentRevision: "b", UpdateRevision: "b"}), nil, "", nil},
		"set still moves": {set(appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 1, CurrentRevision: "a", UpdateRevision: "b"}), nil, "1 of 1 pods of this version are ready", nil},
		"job runs":        {job(batchv1.JobStatus{Ready: ptr.To(int32(1))}), nil, "", nil},
		"job is done":     {job(batchv1.JobStatus{Succeeded: 1}), nil, "", nil},
		"job failed": {job(batchv1.JobStatus{Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Message: "too many retries"}}}),
			nil, "too many retries", nil},
	} {
		t.Run(name, func(t *testing.T) {
			objs := append([]client.Object{c.workload}, c.events...)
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
