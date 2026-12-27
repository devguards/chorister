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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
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
})
