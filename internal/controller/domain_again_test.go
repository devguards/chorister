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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// A namespace takes between seconds and minutes to go. If the domain is put back into the application in that time, chorister must not
// begin in the old one: what goes with it would look as if somebody else had taken it away.
var _ = Describe("A domain that comes back while its namespace goes", func() {
	const home = "again-web"
	It("waits for its new namespace, and accuses nobody", func() {
		log := audit.NewMemoryLogger()
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "again", Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@example.com"}, Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}, {Name: "pay"}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "again-dana", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "again", Domain: "web", Identity: "dana@example.com", Role: "viewer"}}
		Expect(k8sClient.Create(ctx, member)).To(Succeed())
		look := func() {
			r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).NotTo(HaveOccurred())
			m := &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			_, err = m.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
		}
		actions := func() (all []string) {
			for _, e := range log.GetEvents() {
				all = append(all, e.Action)
			}
			return all
		}
		look()
		look()
		Expect(meta.IsStatusConditionTrue(member.Status.Conditions, "Ready")).To(BeTrue())

		By("taking the domain out")
		web := app.Spec.Domains[0]
		app.Spec.Domains = app.Spec.Domains[1:]
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		look()
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, keyOf("", home), ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).NotTo(BeNil())
		first, before := ns.UID, len(log.GetEvents())

		By("putting it back while its namespace is still going, with what is in there")
		app.Spec.Domains = append(app.Spec.Domains, web)
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		look()
		look()
		ready := meta.FindStatusCondition(app.Status.Conditions, "Ready")
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Reason).To(Equal("NamespaceGoes"))
		Expect(ready.Message).To(ContainSubstring("Namespace again-web of domain web is being deleted"))
		Expect(app.Status.DomainNamespaces).To(Equal(map[string]string{"pay": "again-pay"}))
		Expect(meta.FindStatusCondition(member.Status.Conditions, "Ready").Reason).To(Equal("WaitingForNamespace"))

		By("letting it go")
		Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(home))).To(Succeed())
		look()
		Expect(k8sClient.Get(ctx, keyOf("", home), ns)).To(Succeed())
		ns.Spec.Finalizers = nil // Nobody does that here but us.
		Expect(k8sClient.SubResource("finalize").Update(ctx, ns)).To(Succeed())
		look()
		look()
		Expect(k8sClient.Get(ctx, keyOf("", home), ns)).To(Succeed())
		Expect(ns.UID).NotTo(Equal(first))
		Expect(k8sClient.Get(ctx, keyOf(home, "default-deny"), &networkingv1.NetworkPolicy{})).To(Succeed())
		Expect(meta.IsStatusConditionTrue(app.Status.Conditions, "Ready")).To(BeTrue())
		Expect(meta.IsStatusConditionTrue(member.Status.Conditions, "Ready")).To(BeTrue())
		Expect(actions()[before:]).To(Equal([]string{"ApplicationChanged", "MembershipGranted"}), "nobody took anything away, and access came once")
	})

	// Nobody may read in the log that something is gone while it still runs or counts there.
	DescribeTable("calls nothing gone that is still in there", func(name string, begin func(app *choristerv1alpha1.ChoApplication)) {
		log := audit.NewMemoryLogger()
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@example.com"}, Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}, {Name: "pay"}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		home, seen := name+"-web", 0
		look := func() (news []string) {
			GinkgoHelper()
			for range 2 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			for _, e := range log.GetEvents()[seen:] {
				if e.Domain == "web" && e.Action != actionNamespaceGone && (strings.HasSuffix(e.Action, "Found") || strings.HasSuffix(e.Action, "Gone")) {
					news = append(news, e.Action)
				}
			}
			seen = len(log.GetEvents())
			return news
		}
		condition := func(kind string) string {
			c := meta.FindStatusCondition(app.Status.Conditions, kind)
			return string(c.Status) + " " + c.Message
		}
		look()

		By("having something of somebody else in there")
		stays := []string{"example.com/stays"}
		bare := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: home, Finalizers: stays}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: "other:1"}}}}
		restrictPod(&bare.Spec, nil)
		limit := &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: home, Finalizers: stays}}
		policy := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: home, Finalizers: stays}, Spec: networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{}}}}
		binding := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "eve", Namespace: home, Finalizers: stays}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "eve"}}}
		// A Deployment goes at once, and its pods stop later.
		labels := map[string]string{"app": "tool"}
		tool := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "tool", Namespace: home}, Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: *bare.Spec.DeepCopy()}}}
		Expect(k8sClient.Create(ctx, tool)).To(Succeed())
		replicas := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "tool-1", Namespace: home, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(tool, appsv1.SchemeGroupVersion.WithKind("Deployment"))}},
			Spec: appsv1.ReplicaSetSpec{Selector: tool.Spec.Selector, Template: tool.Spec.Template}}
		Expect(k8sClient.Create(ctx, replicas)).To(Succeed())
		worker := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "tool-1-x", Namespace: home, Finalizers: stays, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(replicas, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}}, Spec: *bare.Spec.DeepCopy()}
		web := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: home, Finalizers: stays}, Spec: choristerv1alpha1.ChoComputeSpec{Application: name, Domain: "web", Image: "other:1"}}
		all := []client.Object{bare, worker, limit, policy, binding, web}
		for _, o := range all {
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
		}
		web.Status.Altered = []choristerv1alpha1.AlteredObject{{Kind: "Deployment", Name: "web", Fields: []string{"spec.replicas"}, By: "eve", Since: metav1.Now(), Written: metav1.Now()}}
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		Expect(look()).To(ConsistOf("UnexplainedPodsFound", "UnexplainedPodsFound", actionForeignFound, "ForeignRoleBindingFound", "UnpromotedComponentFound", "AlteredObjectFound", onlyLimits.found))

		By("seeing its namespace begin to go")
		begin(app)
		still := func() {
			GinkgoHelper()
			Expect(look()).To(BeEmpty())
			Expect(condition(onlyComponents.condition)).To(And(HavePrefix("False"), ContainSubstring("Pod "+home+"/bare"), ContainSubstring("Pods of Deployment "+home+"/tool")))
			Expect(condition(onlyLimits.condition)).To(And(HavePrefix("False"), ContainSubstring(home+"/mine")))
			Expect(condition(conditionNetworkIsolated)).To(And(HavePrefix("False"), ContainSubstring(home+"/mine")))
			Expect(condition(onlyMemberships.condition)).To(And(HavePrefix("False"), ContainSubstring(home+"/eve")))
			Expect(condition(onlyPromoted.condition)).To(And(HavePrefix("False"), ContainSubstring(home+"/web"), ContainSubstring("spec.replicas")))
		}
		still()

		By("deleting what is in there, without it going at once")
		for _, o := range all {
			Expect(k8sClient.Delete(ctx, o)).To(Succeed())
		}
		still()
		Expect(k8sClient.Delete(ctx, tool)).To(Succeed())
		Expect(k8sClient.Delete(ctx, replicas)).To(Succeed())
		still()
		r = &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log} // a new start
		still()

		By("letting go of it")
		for _, o := range all {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(o), o)).To(Succeed())
			o.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, o)).To(Succeed())
			_ = k8sClient.Delete(ctx, o, client.GracePeriodSeconds(0)) // A pod waits for a kubelet otherwise.
		}
		Expect(look()).To(ConsistOf("UnexplainedPodsGone", "UnexplainedPodsGone", actionForeignGone, "ForeignRoleBindingGone", "UnpromotedComponentGone", "AlteredObjectGone", onlyLimits.gone))
		Expect(condition(onlyComponents.condition)).To(HavePrefix("True"))
		Expect(look()).To(BeEmpty())
	},
		Entry("when somebody deletes the namespace", "goes", func(app *choristerv1alpha1.ChoApplication) {
			Expect(k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-web"}})).To(Succeed())
		}),
		Entry("when the domain leaves the application", "leaves", func(app *choristerv1alpha1.ChoApplication) {
			app.Spec.Domains = app.Spec.Domains[1:]
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
		}),
	)
})
