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
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
)

var _ = Describe("What others put into the namespace of the monitoring stack", func() {
	It("is on record and on the ChoCluster until it is gone", func() {
		namespace := fmt.Sprintf("guests%d", time.Now().UnixNano())
		log := &switchLogger{}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		r := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		look := func() *metav1.Condition {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			condition := meta.FindStatusCondition(cluster.Status.Conditions, conditionMonitoringClosed)
			Expect(condition).NotTo(BeNil())
			return condition
		}
		said := func() []string {
			out := []string{}
			for _, e := range log.GetEvents() {
				if rest, ok := strings.CutPrefix(e.Action, "MonitoringGuest"); ok {
					Expect(e.Actor).To(Equal(auditActorUnknown))
					out = append(out, strings.TrimSpace(rest+" "+strings.ReplaceAll(e.Details["guest"], namespace+"/", "")+" "+e.Details["changed"]))
				}
			}
			log.Events = nil
			return out
		}

		look()
		Expect(look().Status).To(Equal(metav1.ConditionTrue), "chorister's own policies are there now")
		Expect(said()).To(BeEmpty())

		grafana := metav1.LabelSelector{MatchLabels: map[string]string{"app": "grafana"}}
		policy := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "to-loki", Labels: map[string]string{clusterLabelManagedBy: "chocluster"}},
			Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "loki"}},
				Ingress: []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &grafana}}}}},
		}
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())
		binding := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "eve"},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admin"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}}}
		Expect(k8sClient.Create(ctx, binding)).To(Succeed())
		condition := look()
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(And(ContainSubstring("NetworkPolicy "+namespace+"/to-loki"), ContainSubstring("RoleBinding "+namespace+"/eve")))
		Expect(log.GetEvents()[0].Details["found"]).To(ContainSubstring("grafana"), "what it opens")
		Expect(said()).To(Equal([]string{"Found NetworkPolicy to-loki", "Found RoleBinding eve"}))
		version := cluster.ResourceVersion
		look()
		Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")

		policy.Spec.Ingress[0].From = nil
		Expect(k8sClient.Update(ctx, policy)).To(Succeed())
		look()
		Expect(said()).To(Equal([]string{"Found NetworkPolicy to-loki true"}))

		By("naming a RoleBinding again when somebody changes its Role")
		role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "reads"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}
		Expect(k8sClient.Create(ctx, role)).To(Succeed())
		reader := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "reader"},
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "reads"}, Subjects: binding.Subjects}
		Expect(k8sClient.Create(ctx, reader)).To(Succeed())
		look()
		Expect(said()).To(Equal([]string{"Found RoleBinding reader"}))
		role.Rules[0].Resources = []string{"secrets"}
		Expect(k8sClient.Update(ctx, role)).To(Succeed())
		look()
		Expect(log.GetEvents()[0].Details["found"]).To(ContainSubstring(`"resources":["secrets"]`))
		Expect(said()).To(Equal([]string{"Found RoleBinding reader true"}))
		Expect(k8sClient.Delete(ctx, reader)).To(Succeed())
		look()
		Expect(said()).To(Equal([]string{"Gone RoleBinding reader"}))

		By("counting it while it is being deleted and something keeps it")
		for _, o := range []client.Object{policy, binding} {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			o.SetFinalizers([]string{"mine.example.com/keep"})
			Expect(k8sClient.Update(ctx, o)).To(Succeed())
			Expect(k8sClient.Delete(ctx, o)).To(Succeed())
		}
		condition = look()
		Expect(said()).To(BeEmpty())
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(ContainSubstring("/eve (it was deleted, but it is still there and counts, because of the finalizer mine.example.com/keep)"))
		for _, o := range []client.Object{policy, binding} {
			Expect(k8sClient.Patch(ctx, o, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
		}

		By("not deleting it")
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(said()).To(Equal([]string{"Gone NetworkPolicy to-loki", "Gone RoleBinding eve"}))
		Expect(r.clustersOfGuest(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace}})).To(HaveLen(1))
		Expect(r.clustersOfGuest(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "elsewhere"}})).To(BeEmpty())
	})

	It("names an EndpointSlice that leads elsewhere, and none of Kubernetes", func() {
		namespace := fmt.Sprintf("aside%d", time.Now().UnixNano())
		log := &switchLogger{}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		r := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		look := func() *metav1.Condition {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			return meta.FindStatusCondition(cluster.Status.Conditions, conditionMonitoringClosed)
		}
		about := func() (found []audit.Event) {
			for _, e := range log.GetEvents() {
				if strings.HasPrefix(e.Details["guest"], "EndpointSlice ") {
					found = append(found, e)
				}
			}
			log.Events = nil
			return found
		}
		slice := func(name, service, by string, family discoveryv1.AddressType, address string) *discoveryv1.EndpointSlice {
			GinkgoHelper()
			s := &discoveryv1.EndpointSlice{
				ObjectMeta:  metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{discoveryv1.LabelServiceName: service, discoveryv1.LabelManagedBy: by}},
				AddressType: family, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{address}}}, Ports: []discoveryv1.EndpointPort{{Port: ptr.To[int32](3100)}},
			}
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			return s
		}
		look()
		own := slice("loki-abc", "loki", "endpointslice-controller.k8s.io", discoveryv1.AddressTypeIPv4, "10.9.8.1")
		slice("loki-def", "loki", "endpointslice-controller.k8s.io", discoveryv1.AddressTypeIPv6, "fd00::1")
		slice("theirs", "another", "me", discoveryv1.AddressTypeIPv4, "10.9.8.3")
		own.Endpoints[0].Addresses[0] = "10.9.8.2" // another pod
		Expect(k8sClient.Update(ctx, own)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(about()).To(BeEmpty())

		sneaky := slice("sneaky", "loki", "me", discoveryv1.AddressTypeIPv4, "10.9.8.66")
		condition := look()
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(ContainSubstring("EndpointSlice " + namespace + "/sneaky, which leads a part of what is for Service loki to 10.9.8.66:3100"))
		found := about()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Action).To(Equal("MonitoringGuestFound"))
		Expect(found[0].Details).To(And(HaveKeyWithValue("guest", "EndpointSlice "+namespace+"/sneaky"),
			HaveKeyWithValue("from", sneaky.CreationTimestamp.UTC().Format(time.RFC3339)),
			HaveKeyWithValue("found", And(ContainSubstring(`"leadsTo":"10.9.8.66:3100"`), ContainSubstring(`"service":"loki"`), ContainSubstring("controller.test at ")))))
		look()
		Expect(about()).To(BeEmpty())

		sneaky.Endpoints[0].Addresses[0] = "10.9.8.67"
		Expect(k8sClient.Update(ctx, sneaky)).To(Succeed())
		look()
		found = about()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Details).To(And(HaveKeyWithValue("changed", "true"), HaveKeyWithValue("found", ContainSubstring("10.9.8.67"))))

		Expect(k8sClient.Delete(ctx, sneaky)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue), "chorister leaves it, and so doesn't delete it")
		found = about()
		Expect(found).To(HaveLen(1))
		Expect(found[0].Action).To(Equal("MonitoringGuestGone"))

		By("waking for those, also when somebody takes the label off or puts it on")
		gone, plain := event.UpdateEvent{ObjectOld: sneaky, ObjectNew: own}, event.UpdateEvent{ObjectOld: own, ObjectNew: own}
		Expect([]bool{sliceChanges.Create(event.CreateEvent{Object: sneaky}), sliceChanges.Update(gone), sliceChanges.Update(plain)}).To(Equal([]bool{true, true, false}))
		Expect(WatchedSlices().Matches(labels.Set(sneaky.Labels))).To(BeTrue())
		Expect(WatchedSlices().Matches(labels.Set{discoveryv1.LabelServiceName: "chorister-webhook-service"})).To(BeTrue())
	})

	It("tells what others did to what chorister itself put there", func() {
		namespace := fmt.Sprintf("ours%d", time.Now().UnixNano())
		log := &switchLogger{}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		r := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		look := func() {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			Expect(err).NotTo(HaveOccurred())
		}
		said := func() []string {
			out := []string{}
			for _, e := range log.GetEvents() {
				if e.Action == "NetworkRulesChanged" || strings.HasPrefix(e.Action, "GrafanaLogin") {
					Expect(e.Actor).To(Equal(auditActorUnknown))
					Expect(e.Details["namespace"]).To(Equal(namespace))
					out = append(out, e.Action+" "+strings.ReplaceAll(e.Details["changed"], namespace+"/", ""))
				}
			}
			log.Events = nil
			return out
		}
		loki := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: compiler.LokiPolicy}}
		login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: grafanaLoginSecret}}
		read := func(obj client.Object) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		}
		look()
		look()
		Expect(said()).To(BeEmpty(), "chorister made them itself")
		read(loki)
		rightSpec := loki.Spec.DeepCopy()
		read(cluster)
		version := cluster.ResourceVersion
		look()
		read(cluster)
		Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")

		loki.Spec.Ingress[0].From = nil
		Expect(k8sClient.Update(ctx, loki)).To(Succeed())
		look()
		Expect(log.GetEvents()[0].Details["found.NetworkPolicy."+compiler.LokiPolicy]).NotTo(ContainSubstring("cho-system"), "what somebody made of it")
		Expect(said()).To(Equal([]string{"NetworkRulesChanged NetworkPolicy loki was changed. chorister put it back"}))
		read(loki)
		Expect(loki.Spec).To(Equal(*rightSpec))

		By("closing the audit log although nobody can write into it")
		log.broken = true
		Expect(k8sClient.Delete(ctx, loki)).To(Succeed())
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		Expect(err).To(HaveOccurred())
		read(loki)
		log.broken = false
		look()
		Expect(said()).To(Equal([]string{"NetworkRulesChanged NetworkPolicy loki was deleted. chorister put it back"}))

		By("telling that the login of Grafana was deleted")
		read(login)
		password := string(login.Data["password"])
		Expect(k8sClient.Delete(ctx, login)).To(Succeed())
		look()
		read(login)
		Expect(string(login.Data["password"])).NotTo(Equal(password))
		Expect(log.GetEvents()).NotTo(ContainElement(HaveField("Details", ContainElement(ContainSubstring(string(login.Data["password"]))))))
		Expect(said()).To(Equal([]string{"GrafanaLoginDeleted Secret grafana-login was deleted. chorister makes another password and starts Grafana again"}))
		look()
		Expect(said()).To(BeEmpty())
	})

	It("makes a new login for Grafana as soon as the old one is deleted", func() {
		namespace := fmt.Sprintf("login%d", time.Now().UnixNano())
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		noName := true // Another test may have used the names of these controllers.
		options := ctrl.Options{Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0"}
		options.Controller.SkipNameValidation = &noName
		mgr, err := ctrl.NewManager(cfg, options)
		Expect(err).NotTo(HaveOccurred())
		Expect((&ChoClusterReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme(), AuditLogger: &switchLogger{}}).SetupWithManager(mgr)).To(Succeed())
		running, stop := context.WithCancel(ctx)
		stopped := make(chan error, 1)
		go func() { stopped <- mgr.Start(running) }()
		DeferCleanup(func() { stop(); Expect(<-stopped).To(Succeed()) })
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })

		login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: grafanaLoginSecret}}
		there := func() error { return k8sClient.Get(ctx, client.ObjectKeyFromObject(login), login) }
		Eventually(there, 20*time.Second).Should(Succeed())
		uid := login.UID
		Eventually(func() []string {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			return auditedFacts(cluster.Status.Audited)
		}, 10*time.Second).Should(ContainElement(loginFact + string(uid)))
		time.Sleep(time.Second) // Work that is still waiting would hide a missing watch.
		Expect(k8sClient.Delete(ctx, login)).To(Succeed())
		// Without a watch, the next look comes after 30 seconds, as nothing runs here.
		Eventually(there, 10*time.Second).Should(Succeed())
		Expect(login.UID).NotTo(Equal(uid))
	})
})
