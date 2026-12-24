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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
)

func keyOf(namespace, name string) types.NamespacedName {
	return types.NamespacedName{Namespace: namespace, Name: name}
}

var _ = Describe("Sandbox isolation", func() {
	newSandbox := func(app, name string) *choristerv1alpha1.ChoSandbox {
		sandbox := &choristerv1alpha1.ChoSandbox{
			ObjectMeta: metav1.ObjectMeta{Name: app + "-" + name, Namespace: "default"},
			Spec:       choristerv1alpha1.ChoSandboxSpec{Application: app, Domain: "pay", Name: name, Owner: "a@example.com"},
		}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		return sandbox
	}
	reconcileWith := func(logger audit.Logger, sandbox *choristerv1alpha1.ChoSandbox) error {
		r := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: logger}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
		return err
	}
	reconcileSandbox := func(sandbox *choristerv1alpha1.ChoSandbox) error {
		return reconcileWith(audit.NewNoopLogger(), sandbox)
	}
	pod := func(namespace string, hostNetwork bool) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "hostnet", Namespace: namespace},
			Spec:       corev1.PodSpec{HostNetwork: hostNetwork, Containers: []corev1.Container{{Name: "c", Image: "busybox"}}},
		}
	}

	It("repairs a sandbox from an earlier version and names pods that get around it", func() {
		// What earlier versions left behind: no Pod Security labels and a widened default-deny.
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "sbrep-pay-sandbox-al", Labels: map[string]string{
			labelApplication: "sbrep", labelDomain: "pay", labelSandbox: "al",
		}}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns.Name}})).To(Succeed())
		Expect(k8sClient.Create(ctx, pod(ns.Name, true))).To(Succeed())
		Expect(k8sClient.Create(ctx, &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: ns.Name},
			Spec:       networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{{}}},
		})).To(Succeed())

		sandbox := newSandbox("sbrep", "al")
		Expect(reconcileSandbox(sandbox)).To(Succeed())

		same := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf(ns.Name, "allow-same-namespace"), same)).To(Succeed())
		Expect(same.Spec.Ingress[0].From).To(Equal([]networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}))

		deny := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, keyOf(ns.Name, "default-deny"), deny)).To(Succeed())
		Expect(deny.Spec.PolicyTypes).To(ConsistOf(networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress))
		Expect(deny.Spec.Egress).To(HaveLen(1))
		Expect(deny.Spec.Egress[0].Ports).To(HaveLen(2))

		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		ready := meta.FindStatusCondition(sandbox.Status.Conditions, "Ready")
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Message).To(ContainSubstring("hostnet"))

		Expect(k8sClient.Delete(ctx, pod(ns.Name, true), client.GracePeriodSeconds(0))).To(Succeed())
		Expect(k8sClient.Create(ctx, pod(ns.Name, true))).To(MatchError(ContainSubstring("violates PodSecurity")))
		Expect(reconcileSandbox(sandbox)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		Expect(meta.FindStatusCondition(sandbox.Status.Conditions, "Ready").Status).To(Equal(metav1.ConditionTrue))
	})

	It("closes a sandbox again even while the audit log is down", func() {
		sandbox := newSandbox("sbaud", "al")
		Expect(reconcileSandbox(sandbox)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		sandbox.Spec.Owner = "b@example.com" // Something to record, so that the log is needed.
		Expect(k8sClient.Update(ctx, sandbox)).To(Succeed())

		deny := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: "sbaud-pay-sandbox-al"}}
		Expect(k8sClient.Delete(ctx, deny)).To(Succeed())
		Expect(reconcileWith(audit.NewFailingLogger(errors.New("loki is down")), sandbox)).To(MatchError(ContainSubstring("audit write failed")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(deny), deny)).To(Succeed())
	})

	It("does not take over or delete a production domain with the same namespace name", func() {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "sbcol-pay-sandbox-x", Labels: map[string]string{
			labelApplication: "sbcol", labelDomain: "pay-sandbox-x",
		}}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())

		sandbox := newSandbox("sbcol", "x")
		Expect(reconcileSandbox(sandbox)).To(MatchError(ContainSubstring("already belongs to something else")))
		Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		Expect(reconcileSandbox(sandbox)).To(Succeed())

		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: ns.Name}, ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).To(BeNil())
		Expect(ns.Labels).NotTo(HaveKey(labelSandbox))
	})
})

var _ = Describe("Application isolation", func() {
	newApp := func(name string, domains ...choristerv1alpha1.DomainSpec) *choristerv1alpha1.ChoApplication {
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
				},
				Domains: domains,
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		return app
	}
	reconcileApp := func(app *choristerv1alpha1.ChoApplication) error {
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		if getErr := k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app); getErr != nil {
			return getErr
		}
		return err
	}
	policyNames := func(namespace string) []string {
		list := &networkingv1.NetworkPolicyList{}
		Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
		names := make([]string, 0, len(list.Items))
		for i := range list.Items {
			names = append(names, list.Items[i].Name)
		}
		return names
	}

	It("closes the path of an undeclared service and keeps the others open", func() {
		// An earlier version opened every pod of the supplier with this policy.
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "svc-auth"}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{
			Name: "allow-ingress-from-consumers-8080", Namespace: "svc-auth",
			Labels: map[string]string{labelApplication: "svc", compiler.LabelNetpolType: "supplies-ingress"},
		}})).To(Succeed())

		app := newApp("svc",
			choristerv1alpha1.DomainSpec{Name: "pay", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"api"}, Port: 8080}}},
			choristerv1alpha1.DomainSpec{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"db"}, Port: 8080}}},
			choristerv1alpha1.DomainSpec{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
		)
		Expect(reconcileApp(app)).To(Succeed())

		Expect(policyNames("svc-pay")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-egress-to-auth-8080"))
		Expect(policyNames("svc-web")).To(ConsistOf("default-deny", "allow-same-namespace"))
		Expect(policyNames("svc-auth")).To(ConsistOf("default-deny", "allow-same-namespace", "allow-ingress-from-pay-8080"))

		valid := meta.FindStatusCondition(app.Status.Conditions, "Valid")
		Expect(valid).NotTo(BeNil())
		Expect(valid.Status).To(Equal(metav1.ConditionFalse))
		Expect(valid.Message).To(ContainSubstring(`add "db" to the supplies of "auth" or remove it from the consumes of "web"`))
	})
})
