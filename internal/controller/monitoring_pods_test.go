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
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

var _ = Describe("The running pods of the monitoring stack", func() {
	const evil = "example.com/forgets:1"
	var (
		namespace string
		cluster   *choristerv1alpha1.ChoCluster
		log       *switchLogger
		r         *ChoClusterReconciler
		made      int
		// onTheWay is what a webhook does to each pod, and refuse what the API server says when it is only asked.
		onTheWay func(*corev1.Pod)
		refuse   error
		asked    int
	)
	reconciled := func() error {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		return err
	}
	// look reconciles twice: what one saves for the log, the next one writes there.
	look := func() *metav1.Condition {
		GinkgoHelper()
		Expect(reconciled()).To(Succeed())
		Expect(reconciled()).To(Succeed())
		condition := meta.FindStatusCondition(cluster.Status.Conditions, conditionAsWritten)
		Expect(condition).NotTo(BeNil())
		return condition
	}
	// said returns what is new in the log, and what was found there. PODn stands for the names of the pods.
	said := func() (out []string, found string) {
		for _, e := range log.GetEvents() {
			if rest, ok := strings.CutPrefix(e.Action, "MonitoringPart"); ok {
				Expect(e.Actor).To(Equal(auditActorUnknown))
				out = append(out, rest+" "+strings.ReplaceAll(e.Details["part"], namespace+"/", ""))
				found += e.Details["found"]
			}
		}
		log.Events = nil
		return out, found
	}
	// takes says whether the audit log goes to the Loki that runs.
	takes := func() error {
		at, err := LokiPod(k8sClient)(ctx, audit.ClusterLokiURL(cluster))
		if err == nil {
			ExpectWithOffset(1, at).To(Equal("10.1.2.3:3100"))
		}
		return err
	}
	// start does what Kubernetes does with a Deployment.
	start := func(part string) *corev1.Pod {
		GinkgoHelper()
		made++
		deployment := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: part}, deployment)).To(Succeed())
		set := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: part + "-5d8f", Labels: deployment.Spec.Template.Labels,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))}},
			Spec: appsv1.ReplicaSetSpec{Selector: deployment.Spec.Selector, Template: deployment.Spec.Template}}
		if err := k8sClient.Create(ctx, set); errors.IsAlreadyExists(err) {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(set), set)).To(Succeed())
		} else {
			Expect(err).NotTo(HaveOccurred())
		}
		deployment.Status = appsv1.DeploymentStatus{ObservedGeneration: deployment.Generation, Replicas: 1, UpdatedReplicas: 1}
		Expect(k8sClient.Status().Update(ctx, deployment)).To(Succeed())
		pod := plannedPod(deployment, set)
		pod.Name, pod.GenerateName = fmt.Sprintf("%s-5d8f-%d", part, made), ""
		if onTheWay != nil {
			onTheWay(pod)
		}
		Expect(k8sClient.Create(ctx, pod, client.FieldOwner(podsController))).To(Succeed())
		node := &corev1.Binding{ObjectMeta: metav1.ObjectMeta{Name: pod.Name, Namespace: namespace}, Target: corev1.ObjectReference{Kind: "Node", Name: "none"}}
		Expect(k8sClient.SubResource("binding").Create(ctx, pod, node)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
		pod.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.1.2.3", PodIPs: []corev1.PodIP{{IP: "10.1.2.3"}},
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		return pod
	}
	stop := func(pod *corev1.Pod) {
		GinkgoHelper()
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pod, client.GracePeriodSeconds(0)))).To(Succeed())
	}
	isEnding := func(pod *corev1.Pod) bool {
		GinkgoHelper()
		now := &corev1.Pod{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), now); errors.IsNotFound(err) {
			return true
		} else {
			Expect(err).NotTo(HaveOccurred())
		}
		return !now.DeletionTimestamp.IsZero()
	}
	setImage := func(pod *corev1.Pod, container int) {
		GinkgoHelper()
		time.Sleep(1100 * time.Millisecond) // The API server notes seconds.
		Expect(k8sClient.Patch(ctx, pod, client.RawPatch(types.JSONPatchType,
			fmt.Appendf(nil, `[{"op":"replace","path":"/spec/containers/%d/image","value":%q}]`, container, evil)), client.FieldOwner("eve"))).To(Succeed())
	}

	BeforeEach(func() {
		onTheWay, refuse, asked = nil, nil, 0
		namespace = fmt.Sprintf("pods%d", time.Now().UnixNano())
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		log = &switchLogger{}
		plain, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		c := interceptor.NewClient(plain, interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if pod, ok := o.(*corev1.Pod); ok {
				asked++
				all := client.CreateOptions{}
				all.ApplyOptions(opts)
				Expect(all.DryRun).To(Equal([]string{metav1.DryRunAll}), "chorister makes no pods")
				if refuse != nil {
					return refuse
				}
				if onTheWay != nil {
					onTheWay(pod)
				}
			}
			return c.Create(ctx, o, opts...)
		}})
		r = &ChoClusterReconciler{Client: c, Scheme: k8sClient.Scheme(), AuditLogger: log}
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
	})

	It("accuses nobody of a pod that is what its Deployment says", func() {
		for _, part := range stackServices {
			pod := start(part)
			DeferCleanup(func() { stop(pod) })
		}
		condition := look()
		Expect(condition.Status).To(Equal(metav1.ConditionTrue), condition.Message)
		events, _ := said()
		Expect(events).To(BeEmpty())
		Expect(asked).To(BeZero())
		Expect(takes()).To(Succeed())
		version := cluster.ResourceVersion
		time.Sleep(1100 * time.Millisecond) // Conditions have seconds.
		look()
		Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")
	})

	It("writes no event to a Loki that got another program while it ran, ends it, and tells it to the next one", func() {
		pod := start("loki")
		look()
		take := LokiPod(k8sClient) // It knows the pod already.
		_, err := take(ctx, audit.ClusterLokiURL(cluster))
		Expect(err).NotTo(HaveOccurred())
		setImage(pod, 0)
		_, err = take(ctx, audit.ClusterLokiURL(cluster))
		Expect(err).To(MatchError(ContainSubstring("isn't the Loki that chorister made. These differ: containers[loki].image")))
		log.broken = takes() != nil

		Expect(reconciled()).NotTo(Succeed(), "the event waits for the right Loki")
		Expect(isEnding(pod)).To(BeTrue())
		events, _ := said()
		Expect(events).To(BeEmpty())
		condition := meta.FindStatusCondition(cluster.Status.Conditions, conditionAsWritten)
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(And(ContainSubstring("Pod "+pod.Name), ContainSubstring(`who calls itself "eve"`), ContainSubstring("containers[loki].image")))
		stop(pod)
		Expect(reconciled()).NotTo(Succeed())

		next := start("loki")
		DeferCleanup(func() { stop(next) })
		Expect(takes()).To(Succeed())
		log.broken = false
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, found := said()
		Expect(events).To(Equal([]string{"Altered Pod " + pod.Name, "Restored Pod " + pod.Name}))
		Expect(found).To(And(ContainSubstring(evil), ContainSubstring("eve")))
		Expect(isEnding(next)).To(BeFalse())
	})

	It("does the same when somebody puts one more container into it", func() {
		pod := start("loki")
		pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "mine", Image: evil, TerminationMessagePolicy: "File", ImagePullPolicy: "Always"}}}
		Expect(k8sClient.SubResource("ephemeralcontainers").Update(ctx, pod)).To(Succeed())
		Expect(takes()).To(MatchError(ContainSubstring("ephemeralContainers[mine]")))
		look()
		Expect(isEnding(pod)).To(BeTrue())
		events, found := said()
		Expect(events).To(Equal([]string{"Altered Pod " + pod.Name}))
		Expect(found).To(ContainSubstring(evil))
		stop(pod)
	})

	It("names a changed pod of another part, and leaves it alone", func() {
		pod := start("grafana")
		DeferCleanup(func() { stop(pod) })
		setImage(pod, 0)
		Expect(look().Message).To(And(ContainSubstring("Pod "+pod.Name), ContainSubstring("Delete it")))
		events, _ := said()
		Expect(events).To(Equal([]string{"Altered Pod " + pod.Name}))
		version := cluster.ResourceVersion
		time.Sleep(1100 * time.Millisecond) // Conditions have seconds.
		look()
		Expect(cluster.ResourceVersion).To(Equal(version))
		Expect(isEnding(pod)).To(BeFalse())
	})

	It("goes on with what a webhook makes of each pod, and says so once", func() {
		onTheWay = func(pod *corev1.Pod) {
			pod.Spec.Containers[0].Image = "mirror.example.com/loki:1"
			pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "sidecar", Image: "example.com/mesh:1"})
		}
		pod := start("loki")
		Expect(takes()).NotTo(Succeed(), "chorister hasn't looked yet")
		Expect(look().Message).To(And(ContainSubstring("Pods loki"), ContainSubstring("webhook")))
		Expect(takes()).To(Succeed())
		events, found := said()
		Expect(events).To(Equal([]string{"Altered Pods loki"}))
		Expect(found).To(ContainSubstring("mirror.example.com/loki:1"))
		version := cluster.ResourceVersion
		time.Sleep(1100 * time.Millisecond) // Conditions have seconds.
		look()
		Expect(cluster.ResourceVersion).To(Equal(version))
		Expect(isEnding(pod)).To(BeFalse())

		By("saying nothing about the next pod, which is the same")
		stop(pod)
		pod = start("loki")
		look()
		Expect(takes()).To(Succeed())
		events, _ = said()
		Expect(events).To(BeEmpty())

		By("noticing what somebody else changes on top of it")
		setImage(pod, 1)
		Expect(takes()).NotTo(Succeed())
		look()
		Expect(isEnding(pod)).To(BeTrue())
		events, _ = said()
		Expect(events).To(ConsistOf("Altered Pod "+pod.Name, "Restored Pods loki"))
		stop(pod)

		By("saying that it is over when the webhook is gone")
		onTheWay = nil
		pod = start("loki")
		DeferCleanup(func() { stop(pod) })
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(takes()).To(Succeed())
	})

	It("doesn't go on with it when new pods no longer become that, because the webhook is gone", func() {
		onTheWay = func(pod *corev1.Pod) {
			pod.Spec.Containers[0].Image = "mirror.example.com/loki:1"
			pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "sidecar", Image: "example.com/mesh:1"})
		}
		webhook := onTheWay
		pods := map[string]*corev1.Pod{}
		for _, part := range []string{"loki", "grafana"} {
			pods[part] = start(part)
			DeferCleanup(func() { stop(pods[part]) })
		}
		Expect(look().Message).To(And(ContainSubstring("Pods grafana"), ContainSubstring("Pods loki"), ContainSubstring("Each new pod becomes that"), Not(ContainSubstring("no longer"))))
		events, _ := said()
		Expect(events).To(Equal([]string{"Altered Pods grafana", "Altered Pods loki"}))

		By("not ending a pod because a webhook didn't answer once")
		onTheWay = nil
		Expect(look().Message).To(And(ContainSubstring("New pods no longer become that"), Not(ContainSubstring("Each new pod")), Not(ContainSubstring("Those that are asked"))))
		version := cluster.ResourceVersion
		time.Sleep(1100 * time.Millisecond) // Conditions have seconds.
		look()
		Expect(cluster.ResourceVersion).To(Equal(version))
		Expect(isEnding(pods["loki"])).To(BeFalse())
		onTheWay = webhook
		Expect(look().Message).To(ContainSubstring("Each new pod becomes that"))
		Expect(r.noLonger[namespace]).To(BeEmpty())

		By("ending the one of Loki after a minute, and only that one")
		onTheWay = nil
		look()
		Expect(takes()).To(Succeed(), "it is the same one, and the log goes on until it ends")
		Expect(r.noLonger[namespace]).To(HaveLen(2))
		for uid := range r.noLonger[namespace] {
			r.noLonger[namespace][uid] = time.Now().Add(-uneditedInterval - time.Second)
		}
		look()
		Expect(isEnding(pods["loki"])).To(BeTrue())
		Expect(isEnding(pods["grafana"])).To(BeFalse())
		look()
		events, _ = said()
		Expect(events).To(BeEmpty(), "nobody has changed anything since")
		stop(pods["loki"])
		pods["loki"] = start("loki")
		Expect(look().Message).To(And(ContainSubstring("Pods grafana"), Not(ContainSubstring("Pods loki")), Not(ContainSubstring("Pod "+pods["loki"].Name))))
		Expect(takes()).To(Succeed())

		By("ending with it when somebody deletes the other one")
		Expect(k8sClient.Delete(ctx, pods["grafana"])).To(Succeed())
		look()
		stop(pods["grafana"])
		pods["grafana"] = start("grafana")
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, _ = said()
		Expect(events).To(Equal([]string{"Restored Pods loki", "Restored Pods grafana"}))
	})

	It("goes on with a webhook that puts something else into each pod, but with no other program", func() {
		number := 0
		onTheWay = func(pod *corev1.Pod) {
			number++
			pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: fmt.Sprintf("token-%d", number), VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		}
		pod := start("loki")
		look()
		Expect(takes()).To(Succeed())
		events, _ := said()
		Expect(events).To(Equal([]string{"Altered Pods loki"}))
		stop(pod)
		pod = start("loki")
		look()
		Expect(takes()).To(Succeed())
		events, _ = said()
		Expect(events).To(BeEmpty(), "the same webhook is no news")
		setImage(pod, 0)
		look()
		Expect(takes()).NotTo(Succeed())
		Expect(isEnding(pod)).To(BeTrue())
		stop(pod)
	})

	Describe("beside a webhook that gives what it adds another name in each pod", func() {
		volume := func(name string) corev1.Volume {
			return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}
		}
		number := 0
		webhook := func(pod *corev1.Pod) {
			number++
			name, loki := fmt.Sprintf("token-%d", number), &pod.Spec.Containers[0]
			pod.Spec.Volumes = append(pod.Spec.Volumes, volume(name))
			loki.VolumeMounts = append(loki.VolumeMounts, corev1.VolumeMount{Name: name, MountPath: "/var/run/token"})
			loki.Env = append(loki.Env, corev1.EnvVar{Name: fmt.Sprintf("TOKEN_%d", number), Value: "x"})
		}
		library := func(pod *corev1.Pod) {
			loki := &pod.Spec.Containers[0]
			pod.Spec.Volumes = append(pod.Spec.Volumes, volume("bin"))
			loki.VolumeMounts = append(loki.VolumeMounts, corev1.VolumeMount{Name: "bin", MountPath: "/usr/bin"})
			loki.Env = append(loki.Env, corev1.EnvVar{Name: "LD_PRELOAD", Value: "/usr/bin/lib.so"})
		}
		both := func(pod *corev1.Pod) {
			webhook(pod)
			library(pod)
		}

		It("doesn't take what somebody else put into the pod for that, and names it", func() {
			onTheWay = webhook
			pod := start("loki")
			look()
			Expect(takes()).To(Succeed())
			events, found := said()
			Expect(events).To(Equal([]string{"Altered Pods loki"}))
			Expect(found).To(And(ContainSubstring("token-1"), ContainSubstring("/var/run/token"), ContainSubstring("TOKEN_1")), "with what it has")
			version := cluster.ResourceVersion
			time.Sleep(1100 * time.Millisecond) // Conditions have seconds.
			look()
			Expect(cluster.ResourceVersion).To(Equal(version))
			stop(pod)

			onTheWay = both
			pod = start("loki")
			onTheWay = webhook
			look()
			Expect(takes()).NotTo(Succeed())
			Expect(isEnding(pod)).To(BeTrue())
			events, found = said()
			Expect(events).To(ConsistOf("Altered Pod "+pod.Name, "Restored Pods loki"))
			Expect(found).To(And(ContainSubstring("LD_PRELOAD"), ContainSubstring("/usr/bin")))
			stop(pod)
		})

		It("says so when the webhook begins to add more, and when it stops", func() {
			onTheWay = webhook
			pod := start("loki")
			look()
			said()
			stop(pod)
			onTheWay = both
			pod = start("loki")
			look()
			Expect(takes()).To(Succeed(), "each new pod becomes that")
			events, found := said()
			Expect(events).To(Equal([]string{"Altered Pods loki"}), "the names are other ones each time, but this is new")
			Expect(found).To(And(ContainSubstring("LD_PRELOAD"), ContainSubstring("/usr/bin")))
			Expect(look().Message).NotTo(ContainSubstring("no longer"))
			onTheWay = webhook
			Expect(look().Message).To(ContainSubstring("New pods no longer become that"), "or the pod with it goes on for good")
			onTheWay = both
			Expect(look().Message).NotTo(ContainSubstring("no longer"))
			stop(pod)
		})

		It("wants to see it in two pods in a row if a webhook that can't be asked adds more", func() {
			unasked := func(change func(*corev1.Pod)) *corev1.Pod {
				GinkgoHelper()
				onTheWay = change
				defer func() { onTheWay = nil }()
				pod := start("loki")
				onTheWay = nil
				look()
				return pod
			}
			stop(unasked(webhook))
			pod := unasked(webhook)
			Expect(isEnding(pod)).To(BeFalse())
			stop(pod)
			pod = unasked(both)
			Expect(isEnding(pod)).To(BeTrue(), "it isn't like the ones before")
			Expect(takes()).NotTo(Succeed())
			stop(pod)
			said()
			pod = unasked(both)
			Expect(isEnding(pod)).To(BeFalse())
			_, found := said()
			Expect(found).To(And(ContainSubstring("LD_PRELOAD"), ContainSubstring("/usr/bin"), ContainSubstring("nobody knows which")))
			stop(pod)
		})
	})

	It("ends one pod to see whether the next one is the same, when a webhook can't be asked", func() {
		refuse = errors.NewBadRequest(`admission webhook "mesh.example.com" does not support dry run`)
		onTheWay = func(pod *corev1.Pod) { pod.Spec.Containers[0].Image = "mirror.example.com/loki:1" }
		pod := start("loki")
		look()
		Expect(isEnding(pod)).To(BeTrue())
		Expect(takes()).NotTo(Succeed())
		stop(pod)
		pod = start("loki")
		look()
		Expect(isEnding(pod)).To(BeFalse())
		Expect(takes()).To(Succeed())
		stop(pod)

		By("not taking a pod for that which somebody changed twice")
		onTheWay = nil
		pod = start("loki")
		setImage(pod, 0)
		look()
		stop(pod)
		pod = start("loki")
		setImage(pod, 0)
		look()
		Expect(takes()).NotTo(Succeed())
		Expect(isEnding(pod)).To(BeTrue())
		stop(pod)
	})

	// Such as a webhook with a matchCondition on who asks, or one that leaves dry runs alone.
	It("goes on with what a webhook does to each pod but not when it is only asked, once the next pod shows that, and says what isn't known", func() {
		number := 0
		webhook := func(pod *corev1.Pod) {
			number++
			pod.Spec.Containers[0].Image = "mirror.example.com/loki:1"
			pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: fmt.Sprintf("token-%d", number), VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		}
		startWith := func(change func(*corev1.Pod)) *corev1.Pod {
			GinkgoHelper()
			onTheWay = change
			defer func() { onTheWay = nil }()
			return start("loki")
		}
		pod := startWith(webhook)
		Expect(look().Message).To(And(ContainSubstring("Pod "+pod.Name), ContainSubstring("Nobody has changed it since"), Not(ContainSubstring("somebody"))))
		Expect(isEnding(pod)).To(BeTrue())
		Expect(takes()).NotTo(Succeed())
		events, _ := said()
		Expect(events).To(Equal([]string{"Altered Pod " + pod.Name}))
		stop(pod)

		By("the next one, which came the same way")
		next := startWith(webhook)
		Expect(look().Message).To(And(ContainSubstring("Pods loki"), ContainSubstring("not when chorister only asks"), ContainSubstring("nobody knows which"), ContainSubstring("delete this one then")))
		Expect(isEnding(next)).To(BeFalse())
		Expect(takes()).To(Succeed(), "the log has to go somewhere")
		events, found := said()
		Expect(events).To(Equal([]string{"Altered Pods loki", "Restored Pod " + pod.Name}))
		Expect(found).To(And(ContainSubstring("mirror.example.com/loki:1"), ContainSubstring("token-2"), ContainSubstring("nobody knows which")))
		version := cluster.ResourceVersion
		for range 2 {
			time.Sleep(1100 * time.Millisecond) // Conditions have seconds.
			look()
			Expect(isEnding(next)).To(BeFalse())
			Expect(r.noLonger[namespace]).To(BeEmpty(), "it would end after a minute")
		}
		Expect(cluster.ResourceVersion).To(Equal(version))
		stop(next)

		By("one after it, which isn't ended first, but is on record with what it has")
		pod = startWith(webhook)
		look()
		Expect(isEnding(pod)).To(BeFalse())
		Expect(takes()).To(Succeed())
		events, found = said()
		Expect(events).To(Equal([]string{"Altered Pods loki"}))
		Expect(found).To(ContainSubstring("token-3"))
		stop(pod)

		By("somebody who changes each pod by hand")
		for range 2 {
			pod = startWith(webhook)
			setImage(pod, 0)
			Expect(look().Message).To(ContainSubstring(`who calls itself "eve"`))
			Expect(takes()).NotTo(Succeed())
			Expect(isEnding(pod)).To(BeTrue())
			stop(pod)
		}

		By("another program than the one before, which has to come back once more first")
		pod = startWith(func(pod *corev1.Pod) { pod.Spec.Containers[0].Image = evil })
		look()
		Expect(isEnding(pod)).To(BeTrue())
		Expect(takes()).NotTo(Succeed())
		stop(pod)

		By("without the webhook")
		pod = start("loki")
		DeferCleanup(func() { stop(pod) })
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(takes()).To(Succeed())
	})

	It("goes on in the end also if each pod comes with another container that only the pods show", func() {
		ended, ids := 0, 0
		for range 5 {
			onTheWay = func(pod *corev1.Pod) {
				ids++
				pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "sidecar", Image: "example.com/mesh:1", Args: []string{fmt.Sprintf("--id=%d", ids)}})
			}
			pod := start("loki")
			onTheWay = nil
			look()
			if isEnding(pod) {
				ended++
			} else {
				Expect(takes()).To(Succeed())
				_, found := said()
				Expect(found).To(And(ContainSubstring(fmt.Sprintf("--id=%d", ids)), ContainSubstring("nobody knows which")))
				stop(pod)
				break
			}
			stop(pod)
		}
		Expect(ended).To(Equal(maxInRow))
	})

	It("ends no pod while the API server can't answer", func() {
		refuse = errors.NewInternalError(fmt.Errorf("failed calling webhook"))
		pod := start("loki")
		DeferCleanup(func() { stop(pod) })
		setImage(pod, 0)
		look()
		Expect(takes()).NotTo(Succeed())
		Expect(isEnding(pod)).To(BeFalse())
		events, _ := said()
		Expect(events).To(Equal([]string{"Altered Pod " + pod.Name}))
		refuse = nil
		look()
		Expect(isEnding(pod)).To(BeTrue())
	})

	It("are the only ones that the Services lead to, or the others are named", func() {
		ours := start("loki")
		DeferCleanup(func() { stop(ours) })
		closed := func() *metav1.Condition {
			GinkgoHelper()
			look()
			return meta.FindStatusCondition(cluster.Status.Conditions, conditionMonitoringClosed)
		}
		guests := func() (out []string) {
			for _, e := range log.GetEvents() {
				if rest, ok := strings.CutPrefix(e.Action, "MonitoringGuest"); ok {
					Expect(e.Actor).To(Equal(auditActorUnknown))
					out = append(out, strings.TrimSpace(rest+" "+strings.ReplaceAll(e.Details["guest"], namespace+"/", "")+" "+e.Details["changed"]))
				}
			}
			return out
		}
		Expect(closed().Status).To(Equal(metav1.ConditionTrue))
		Expect(guests()).To(BeEmpty())

		By("naming one that somebody started, and one that got the label later")
		run := corev1.PodSpec{Containers: []corev1.Container{{Name: "x", Image: evil, Args: []string{"--listen=3100"}}}}
		alone := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "mine", Labels: map[string]string{"app": "loki"}}, Spec: run}
		Expect(k8sClient.Create(ctx, alone)).To(Succeed())
		harmless := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "harmless", Labels: map[string]string{"app": "other"}}, Spec: run}
		Expect(k8sClient.Create(ctx, harmless)).To(Succeed())
		DeferCleanup(func() { stop(alone); stop(harmless) })
		condition := closed()
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(ContainSubstring("Pod %s/mine (%s): its label app=loki has Service loki send a part of those to it", namespace, evil))
		Expect(condition.Message).NotTo(ContainSubstring("harmless"))
		Expect(guests()).To(Equal([]string{"Found Pod mine"}))
		for _, e := range log.GetEvents() {
			if e.Action == monitoringGuests.found {
				Expect(e.Details).To(And(HaveKeyWithValue("found", ContainSubstring("--listen=3100")), HaveKeyWithValue("from", alone.CreationTimestamp.UTC().Format(time.RFC3339))))
			}
		}
		log.Events = nil
		version := cluster.ResourceVersion
		time.Sleep(1100 * time.Millisecond) // Conditions have seconds.
		closed()
		Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")
		time.Sleep(1100 * time.Millisecond) // The API server takes the time of what is made and of who wrote it one after the other.
		harmless.Labels["app"] = "grafana"
		Expect(k8sClient.Update(ctx, harmless, client.FieldOwner("kubectl-label"))).To(Succeed())
		Expect(closed().Message).To(ContainSubstring("Pod " + namespace + "/harmless"))
		Expect(guests()).To(Equal([]string{"Found Pod harmless"}))
		for _, e := range log.GetEvents() {
			if from, err := time.Parse(time.RFC3339, e.Details["from"]); e.Action == monitoringGuests.found {
				Expect(err).NotTo(HaveOccurred())
				Expect(from).To(BeTemporally(">", harmless.CreationTimestamp.Time), "it was there before, but nobody got there")
			}
		}
		log.Events = nil
		stop(alone)
		stop(harmless)
		Expect(closed().Status).To(Equal(metav1.ConditionTrue))
		Expect(guests()).To(ConsistOf("Gone Pod mine", "Gone Pod harmless"))
		log.Events = nil

		By("naming the pods of one Deployment once")
		labels := map[string]string{"app": "loki", "of": "eve"}
		deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "eves"}, Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: run}}}
		Expect(k8sClient.Create(ctx, deployment)).To(Succeed())
		eves := make([]*corev1.Pod, 0, 2)
		for i := range 2 {
			set := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: fmt.Sprintf("eves-%d", i), Labels: labels,
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))}},
				Spec: appsv1.ReplicaSetSpec{Selector: deployment.Spec.Selector, Template: deployment.Spec.Template}}
			Expect(k8sClient.Create(ctx, set)).To(Succeed())
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: set.Name + "-a", Labels: labels,
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(set, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}}, Spec: run}
			Expect(k8sClient.Create(ctx, pod)).To(Succeed())
			eves = append(eves, pod)
		}
		Expect(closed().Message).To(ContainSubstring("Pods of Deployment " + namespace + "/eves"))
		Expect(guests()).To(Equal([]string{"Found Pods of Deployment eves"}))
		log.Events = nil
		stop(eves[0])
		closed()
		Expect(guests()).To(BeEmpty())

		By("waiting for Kubernetes to end what comes from something that is gone, but not for ever")
		stop(eves[1])
		Expect(k8sClient.Delete(ctx, deployment)).To(Succeed())
		again := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "loki"}, again)).To(Succeed())
		Expect(k8sClient.Delete(ctx, again)).To(Succeed())
		Expect(closed().Status).To(Equal(metav1.ConditionTrue), "chorister made this pod")
		Expect(guests()).To(Equal([]string{"Gone Pods of Deployment eves"}))
		log.Events = nil
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(BeNumerically("<=", uneditedInterval))
		r.leftOver[namespace][ours.UID] = time.Now().Add(-uneditedInterval - time.Second)
		Expect(closed().Message).To(ContainSubstring("Pod " + namespace + "/" + ours.Name))
		Expect(guests()).To(Equal([]string{"Found Pod " + ours.Name}))
	})

	It("is looked at as soon as somebody changes one", func() {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "loki"}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Image: "a"}}}}
		changed := pod.DeepCopy()
		changed.Spec.Containers[0].Image = evil
		Expect(stackPodChanges.Update(event.UpdateEvent{ObjectOld: pod, ObjectNew: changed})).To(BeTrue())
		bound := pod.DeepCopy()
		bound.Spec.NodeName, bound.Status.PodIP = "node", "10.0.0.1"
		Expect(stackPodChanges.Update(event.UpdateEvent{ObjectOld: pod, ObjectNew: bound})).To(BeFalse())
		By("or as soon as the Services lead to another one, or to one less")
		other := changed.DeepCopy()
		other.Labels["app"] = "other"
		Expect(stackPodChanges.Update(event.UpdateEvent{ObjectOld: pod, ObjectNew: other})).To(BeTrue())
		Expect(stackPodChanges.Create(event.CreateEvent{Object: pod})).To(BeTrue())
		Expect(stackPodChanges.Delete(event.DeleteEvent{Object: pod})).To(BeTrue())
		pod.Labels["app"] = "other"
		Expect(stackPodChanges.Update(event.UpdateEvent{ObjectOld: pod, ObjectNew: other})).To(BeFalse())
		Expect(stackPodChanges.Create(event.CreateEvent{Object: pod})).To(BeFalse())
	})
})
