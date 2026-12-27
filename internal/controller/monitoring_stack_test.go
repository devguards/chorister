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
	"net"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
)

// A look at the ChoCluster, and what it told the audit log about the monitoring stack.
var _ = Describe("What others change of the monitoring stack", func() {
	var (
		namespace string
		cluster   *choristerv1alpha1.ChoCluster
		log       *switchLogger
		r         *ChoClusterReconciler
	)
	eve := client.FieldOwner("eve")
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
	// said returns what is new in the log, and what was found there.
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
	get := func(object client.Object, name string) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, object)).To(Succeed())
	}
	change := func(object client.Object, name, patch string) {
		GinkgoHelper()
		get(object, name)
		Expect(k8sClient.Patch(ctx, object, client.RawPatch(types.StrategicMergePatchType, []byte(patch)), eve)).To(Succeed())
	}
	// later makes the minute pass in which chorister looks whether something stays right.
	later := func() {
		GinkgoHelper()
		for i := range cluster.Status.Altered {
			cluster.Status.Altered[i].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
		}
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
	}

	BeforeEach(func() {
		namespace = fmt.Sprintf("stack%d", time.Now().UnixNano())
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		log = &switchLogger{}
		r = &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, _ := said()
		Expect(events).To(BeEmpty())
		version := cluster.ResourceVersion
		look()
		Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")
	})

	It("is put right, with values and writer in the log, though the note of chorister is still there", func() {
		change(&appsv1.Deployment{}, "loki", `{"spec":{"template":{"spec":{"containers":[{"name":"loki","command":["/bin/forget"],"env":[{"name":"TOKEN","value":"hunter2"}]},{"name":"reader","image":"busybox:1"}]}}}}`)
		condition := look()
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(And(ContainSubstring("audit log"), ContainSubstring("Deployment loki"), ContainSubstring(`"eve"`)))
		events, found := said()
		Expect(events).To(Equal([]string{"Altered Deployment loki"}))
		Expect(found).To(And(ContainSubstring("/bin/forget"), ContainSubstring("containers[reader]"), ContainSubstring("eve"), ContainSubstring("env[TOKEN]")))
		Expect(found).NotTo(ContainSubstring("hunter2"))
		loki := &appsv1.Deployment{}
		get(loki, "loki")
		Expect(loki.Spec.Template.Spec.Containers).To(HaveLen(2), "Loki, and what says how full its disk is")
		Expect(loki.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())

		later()
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, _ = said()
		Expect(events).To(Equal([]string{"Restored Deployment loki"}))
	})

	DescribeTable("is noticed in every part", func(object client.Object, name, patch, field string) {
		change(object, name, patch)
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
		events, found := said()
		Expect(events).To(HaveLen(1))
		Expect(events[0]).To(HaveSuffix(" " + name))
		Expect(found).To(ContainSubstring(field))
		before := object.DeepCopyObject().(client.Object)
		get(object, name)
		Expect(object.GetResourceVersion()).NotTo(Equal(before.GetResourceVersion()), "it is right again")
		fields, err := alteredFields(before, object)
		Expect(err).NotTo(HaveOccurred())
		Expect(fields).NotTo(BeEmpty())
	},
		Entry("a Grafana that runs something else", &appsv1.Deployment{}, "grafana", `{"spec":{"template":{"spec":{"containers":[{"name":"grafana","image":"evil:1"}]}}}}`, "evil:1"),
		Entry("without the note", &appsv1.Deployment{}, "mimir", `{"metadata":{"annotations":{"chorister.dev/written":null}},"spec":{"template":{"metadata":{"annotations":{"chorister.dev/pod-hash":null}},"spec":{"containers":[{"name":"mimir","args":["-x"]}]}}}}`, "args"),
		Entry("a Loki that doesn't run", &appsv1.Deployment{}, "loki", `{"spec":{"replicas":0}}`, "replicas"),
		Entry("a Service that leads elsewhere", &corev1.Service{}, "loki", `{"spec":{"selector":{"app":"mine"}}}`, "selector"),
	)

	It("accuses nobody of a restart, another version of chorister or another setting", func() {
		change(&appsv1.Deployment{}, "loki", `{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"2026-12-27T00:00:00Z"}}}}}`)
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		cluster.Spec.Observability.Versions = &choristerv1alpha1.ObservabilityVersions{Loki: "3.4.0"}
		cluster.Spec.Observability.Retention = &choristerv1alpha1.RetentionSpec{Logs: "3y", Metrics: "10d"}
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, _ := said()
		Expect(events).To(BeEmpty())
		loki := &appsv1.Deployment{}
		get(loki, "loki")
		Expect(loki.Spec.Template.Spec.Containers[0].Image).To(ContainSubstring("3.4.0"))
	})

	It("tells who took a label off its namespace, or put one there that rules go by", func() {
		of := func(eventsOf []audit.Event) (out []map[string]string) {
			for _, e := range eventsOf {
				if e.Action == actionPutRight {
					out = append(out, e.Details)
				}
			}
			log.Events = nil
			return out
		}
		ns := func() *corev1.Namespace {
			GinkgoHelper()
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
			return ns
		}
		Expect(of(log.GetEvents())).To(BeEmpty())
		now := ns()
		now.Labels[clusterLabelComponent], now.Labels[labelSandbox] = "backup", "x"
		now.Labels["team"], now.Labels[podSecurityKey+"enforce"] = "ops", "privileged"
		Expect(k8sClient.Update(ctx, now, eve)).To(Succeed())
		look()
		Expect(ns().Labels).To(And(HaveKeyWithValue(clusterLabelComponent, compiler.MonitoringComponent), Not(HaveKey(labelSandbox)),
			HaveKeyWithValue("team", "ops"), HaveKeyWithValue(podSecurityKey+"enforce", "privileged")), "the last two are for administrators")
		events := of(log.GetEvents())
		Expect(events).To(HaveLen(1))
		Expect(events[0]).To(And(HaveKeyWithValue("changed", "Namespace "+namespace+" was changed. chorister puts it back"), HaveKeyWithValue("client", HavePrefix("eve at ")),
			HaveKeyWithValue("values.Namespace."+namespace, And(ContainSubstring("backup"), ContainSubstring(labelSandbox)))))

		By("one that is gone, while the status can't be saved: the policies come back all the same")
		now = ns()
		delete(now.Labels, clusterLabelManagedBy)
		Expect(k8sClient.Update(ctx, now, eve)).To(Succeed())
		policy := &networkingv1.NetworkPolicy{}
		get(policy, compiler.LokiPolicy)
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		plain, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		r.Client = interceptor.NewClient(plain, interceptor.Funcs{SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return fmt.Errorf("no status now")
		}})
		Expect(reconciled()).NotTo(Succeed())
		get(policy, compiler.LokiPolicy)
		r.Client = k8sClient
		look()
		Expect(ns().Labels).To(HaveKeyWithValue(clusterLabelManagedBy, "chocluster"))
		events = of(log.GetEvents())
		Expect(events).To(HaveLen(1))
		Expect(events[0]).NotTo(HaveKey("client"))

		By("a move to a namespace that somebody made for it, and back")
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace + "-b"}}, eve)).To(Succeed())
		for _, to := range []string{namespace + "-b", namespace} {
			cluster.Spec.Observability.MonitoringNamespace = to
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			look()
		}
		Expect(of(log.GetEvents())).To(BeEmpty())
	})

	It("tells that somebody deleted a part, or put another one there that can't become the right one", func() {
		alloy, loki := &appsv1.Deployment{}, &appsv1.Deployment{}
		get(alloy, "alloy")
		Expect(k8sClient.Delete(ctx, alloy)).To(Succeed())
		get(loki, "loki")
		Expect(k8sClient.Delete(ctx, loki)).To(Succeed())
		loki.ObjectMeta = metav1.ObjectMeta{Namespace: namespace, Name: "loki", Annotations: loki.Annotations, Labels: loki.Labels}
		loki.Spec.Selector.MatchLabels["mine"], loki.Spec.Template.Labels["mine"] = "yes", "yes"
		Expect(k8sClient.Create(ctx, loki, eve)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
		events, found := said()
		Expect(events).To(ConsistOf("Altered Deployment loki", "Altered Deployment alloy"))
		Expect(found).To(ContainSubstring("somebody who deleted it"))
		get(alloy, "alloy")
		get(loki, "loki")
		Expect(loki.Spec.Selector.MatchLabels).NotTo(HaveKey("mine"))
	})

	It("repairs Loki first and tells it then, if the log can't take anything before", func() {
		log.broken = true
		change(&appsv1.Deployment{}, "loki", `{"spec":{"template":{"spec":{"containers":[{"name":"loki","command":["/bin/forget"]}]}}}}`)
		cluster.Spec.Observability.Retention = &choristerv1alpha1.RetentionSpec{Metrics: "10d"} // something for the log
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(reconciled()).NotTo(Succeed())
		loki := &appsv1.Deployment{}
		get(loki, "loki")
		Expect(loki.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
		Expect(cluster.Status.Written).To(ContainElement(HaveField("Name", "mimir")), "it isn't forgotten")
		log.broken = false
		look()
		events, found := said()
		Expect(events).To(Equal([]string{"Altered Deployment loki"}))
		Expect(found).To(ContainSubstring("/bin/forget"))
	})

	// restarts is what another pod of a part starts for.
	restarts := func(name string) string {
		GinkgoHelper()
		deployment := &appsv1.Deployment{}
		get(deployment, name)
		return deployment.Spec.Template.Annotations[podHashAnnotation]
	}

	It("starts Loki and Grafana again if somebody changed their files, because they read them only then", func() {
		loki, grafana := restarts("loki"), restarts("grafana")
		for name, patch := range map[string]string{
			lokiConfigMap:    `{"data":{"loki.yaml":"limits_config: {retention_stream: [{period: 1d}]}\nstorage: {secret_access_key: hunter2}\n"}}`,
			grafanaConfigMap: `{"data":{"datasources.yaml":"apiVersion: 1\n"}}`,
		} {
			change(&corev1.ConfigMap{}, name, patch)
		}
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
		events, found := said()
		Expect(events).To(ConsistOf("Altered ConfigMap "+lokiConfigMap, "Altered ConfigMap "+grafanaConfigMap))
		Expect(found).To(ContainSubstring("period: 1d"))
		Expect(found).NotTo(ContainSubstring("hunter2"))
		config := &corev1.ConfigMap{}
		get(config, lokiConfigMap)
		Expect(config.Data[lokiConfigFile]).To(ContainSubstring("period: 730d"))
		Expect(restarts("loki")).NotTo(Equal(loki))
		Expect(restarts("grafana")).NotTo(Equal(grafana))

		loki = restarts("loki")
		later()
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(restarts("loki")).To(Equal(loki), "once is enough")
	})

	It("keeps the audit log as long as promised, also if somebody deletes the files of Loki", func() {
		cluster.Spec.Observability.Retention = &choristerv1alpha1.RetentionSpec{Logs: "9y"}
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		look()
		cluster.Spec.Observability.Retention.Logs = "14d"
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		config := &corev1.ConfigMap{}
		get(config, lokiConfigMap)
		Expect(k8sClient.Delete(ctx, config)).To(Succeed())
		look()
		events, _ := said()
		Expect(events).To(Equal([]string{"Altered ConfigMap " + lokiConfigMap}))
		config = &corev1.ConfigMap{}
		get(config, lokiConfigMap)
		Expect(config.Data[lokiConfigFile]).To(ContainSubstring("period: 3285d"))
	})

	It("keeps the audit log as long as an administrator asks in the ConfigMap, and says so once", func() {
		asked := func(value string) map[string]string {
			GinkgoHelper()
			change(&corev1.ConfigMap{}, lokiConfigMap, fmt.Sprintf(`{"metadata":{"annotations":{"chorister.dev/audit-retention":%s}}}`, value))
			look()
			look()
			var out []audit.Event
			for _, e := range log.GetEvents() {
				if e.Action == "AuditRetentionAsked" {
					out = append(out, e)
				}
			}
			log.Events = nil
			Expect(out).To(HaveLen(1))
			config := &corev1.ConfigMap{}
			get(config, lokiConfigMap)
			Expect(config.Annotations).To(HaveKeyWithValue(auditRetentionAnnotation, out[0].Details["now"]))
			Expect(config.Data[lokiConfigFile]).To(ContainSubstring("period: " + out[0].Details["now"]))
			if value != "null" { // Kubernetes doesn't keep who takes something away.
				Expect(out[0].Details["by"]).To(ContainSubstring("eve"))
			}
			return out[0].Details
		}
		Expect(asked(`"9y"`)).To(And(HaveKeyWithValue("was", "730d"), HaveKeyWithValue("now", "3285d")))
		Expect(asked(`"3y"`)).To(And(HaveKeyWithValue("was", "3285d"), HaveKeyWithValue("now", "1095d")))
		Expect(asked(`"1d"`)).To(And(HaveKeyWithValue("asked", "1d"), HaveKeyWithValue("now", "730d")), "never less than two years")
		Expect(asked(`null`)).To(And(HaveKeyWithValue("asked", notThere), HaveKeyWithValue("now", "730d")))
	})

	It("lets no event into a Loki that somebody changed, and none wait for a webhook that always does", func() {
		take := func() error {
			return AuditRoom(k8sClient, k8sClient, func(context.Context, string) (net.Conn, error) { return nil, fmt.Errorf("no disk here") })(ctx, audit.ClusterLokiURL(cluster))
		}
		rolledOut := func() {
			GinkgoHelper()
			loki := &appsv1.Deployment{}
			get(loki, "loki")
			loki.Status = appsv1.DeploymentStatus{ObservedGeneration: loki.Generation, Replicas: 1, UpdatedReplicas: 1}
			Expect(k8sClient.Status().Update(ctx, loki)).To(Succeed())
		}
		Expect(take()).To(Succeed())
		change(&appsv1.Deployment{}, "loki", `{"spec":{"template":{"spec":{"containers":[{"name":"loki","command":["/bin/forget"]}]}}}}`)
		Expect(take()).To(MatchError(ContainSubstring("somebody else changed Deployment loki")))
		look()
		Expect(take()).To(MatchError(ContainSubstring("still runs")))
		rolledOut()
		Expect(take()).To(Succeed(), "the event about it, too")
		change(&corev1.Service{}, "loki", `{"spec":{"selector":{"app":"mine"}}}`)
		Expect(take()).To(MatchError(ContainSubstring("somebody else changed Service loki")))
		look()
		Expect(take()).To(Succeed())

		By("going on when what chorister wrote never stays as it was")
		plain, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		r.Client = interceptor.NewClient(plain, interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			if d, ok := o.(*appsv1.Deployment); ok && d.Name == "loki" {
				d.Spec.Template.Spec.HostNetwork = true
			}
			return c.Update(ctx, o, opts...)
		}})
		later()
		change(&appsv1.Deployment{}, "loki", `{"spec":{"template":{"spec":{"hostNetwork":true}}}}`)
		look()
		rolledOut()
		Expect(take()).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionFalse))
	})

	It("says so when somebody wrote the record of it", func() {
		change(&appsv1.Deployment{}, "loki", `{"spec":{"template":{"spec":{"containers":[{"name":"loki","command":["/bin/forget"]}]}}}}`)
		loki := &appsv1.Deployment{}
		get(loki, "loki")
		for i := range cluster.Status.Written {
			if one := &cluster.Status.Written[i]; one.Kind == "Deployment" && one.Name == "loki" {
				one.Declared, one.Version = "other", fmt.Sprint(loki.Generation)
			}
		}
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		look()
		Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "ClusterRecordRefused"),
			HaveField("Details", HaveKeyWithValue("reason", ContainSubstring("what it wrote of the monitoring stack"))))))
		get(loki, "loki")
		Expect(loki.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
	})

	It("accuses nobody of what an earlier version of chorister wrote, which kept no record", func() {
		for _, name := range []string{"loki", "mimir", "alloy", "grafana"} {
			deployment := &appsv1.Deployment{}
			get(deployment, name)
			deployment.Annotations = nil
			deployment.Spec.Template.Annotations[podHashAnnotation] = "of-before"
			deployment.Spec.Template.Spec.Containers[0].Args = []string{"-of-before"}
			Expect(k8sClient.Update(ctx, deployment)).To(Succeed())
		}
		cluster.Status.Written, cluster.Status.Altered, cluster.Status.Monitoring = nil, nil, nil
		sealRecord(cluster)
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, _ := said()
		Expect(events).To(BeEmpty())
		loki := &appsv1.Deployment{}
		get(loki, "loki")
		Expect(loki.Spec.Template.Spec.Containers[0].Args).NotTo(ContainElement("-of-before"))
	})

	It("accuses nobody when the stack moves to another namespace", func() {
		cluster.Spec.Observability.MonitoringNamespace = namespace + "-b"
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, _ := said()
		Expect(events).To(BeEmpty())
	})

	It("accuses nobody who takes it away while it is switched off", func() {
		cluster.Spec.Observability.Enabled = ptr.To(false)
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(reconciled()).To(Succeed())
		Expect(meta.FindStatusCondition(cluster.Status.Conditions, conditionAsWritten)).To(BeNil())
		alloy := &appsv1.Deployment{}
		get(alloy, "alloy")
		Expect(k8sClient.Delete(ctx, alloy)).To(Succeed())
		cluster.Spec.Observability.Enabled = nil
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		events, _ := said()
		Expect(events).To(BeEmpty())
	})

	It("is put right at once, because a change wakes chorister", func() {
		deployment := func(change func(*appsv1.Deployment)) client.Object {
			d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{clusterLabelManagedBy: "chocluster"}, Generation: 1}}
			change(d)
			return d
		}
		same := deployment(func(*appsv1.Deployment) {})
		for _, after := range []client.Object{
			deployment(func(d *appsv1.Deployment) { d.Generation = 2 }),
			deployment(func(d *appsv1.Deployment) { d.Labels = nil }),
			deployment(func(d *appsv1.Deployment) { d.Status.ReadyReplicas = 1 }),
		} {
			Expect(stackChanges.Update(event.UpdateEvent{ObjectOld: same, ObjectNew: after})).To(BeTrue())
		}
		Expect(stackChanges.Update(event.UpdateEvent{ObjectOld: same, ObjectNew: same})).To(BeFalse())
		Expect(stackChanges.Delete(event.DeleteEvent{Object: same})).To(BeTrue())
		Expect(stackChanges.Delete(event.DeleteEvent{Object: &appsv1.Deployment{}})).To(BeFalse())
	})
})
