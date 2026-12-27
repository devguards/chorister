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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("What chorister puts right", func() {
	const kubectl = client.FieldOwner("kubectl-edit")
	var (
		run int
		log *switchLogger
		own client.WithWatch // chorister's account, which the admission rules let through
		c   client.WithWatch // what the controllers use
		app *choristerv1alpha1.ChoApplication
	)
	reconciled := func(obj client.Object) error {
		var r reconcile.Reconciler = &ChoApplicationReconciler{Client: SavesStatus(c), Scheme: c.Scheme(), AuditLogger: log}
		if _, ok := obj.(*choristerv1alpha1.ChoSandbox); ok {
			r = &ChoSandboxReconciler{Client: SavesStatus(c), Scheme: c.Scheme(), AuditLogger: log}
		}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		return err
	}
	settle := func(obj client.Object) {
		GinkgoHelper()
		for range 4 {
			Expect(reconciled(obj)).To(Succeed())
		}
		version := obj.GetResourceVersion()
		Expect(reconciled(obj)).To(Succeed())
		Expect(obj.GetResourceVersion()).To(Equal(version), "or it would wake the controller for ever")
	}
	// said returns the details of the events since the last call.
	said := func() []map[string]string {
		var out []map[string]string
		for _, e := range log.GetEvents() {
			if e.Action == actionPutRight {
				Expect(e.Actor).To(Equal(auditActorUnknown))
				out = append(out, e.Details)
			}
		}
		log.Events = nil
		return out
	}
	BeforeEach(func() {
		run++
		log = &switchLogger{}
		as := rest.CopyConfig(cfg)
		as.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:cho-system:chorister-controller-manager",
			Groups: []string{"system:serviceaccounts:cho-system", "system:masters"},
			Extra:  map[string][]string{"authentication.kubernetes.io/pod-name": {"chorister-0"}}}
		var err error
		own, err = client.NewWithWatch(as, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		c = own
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("right%d", run), Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}}}}
	})

	Describe("the labels of a namespace", func() {
		const enforce, version = "pod-security.kubernetes.io/enforce", "pod-security.kubernetes.io/enforce-version"
		ns := func(name string) *corev1.Namespace {
			GinkgoHelper()
			ns := &corev1.Namespace{}
			Expect(own.Get(ctx, client.ObjectKey{Name: name}, ns)).To(Succeed())
			return ns
		}
		label := func(name string, with map[string]string, options ...client.UpdateOption) {
			GinkgoHelper()
			ns := ns(name)
			for k, v := range with {
				if ns.Labels[k] = v; v == "" {
					delete(ns.Labels, k)
				}
			}
			Expect(own.Update(ctx, ns, options...)).To(Succeed())
		}

		It("come back, and the log says who changed them to what", func() {
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			name := app.Name + "-pay"
			Expect(ns(name).Labels).To(And(HaveKeyWithValue(enforce, "restricted"), HaveKeyWithValue(version, "latest"),
				HaveKeyWithValue("pod-security.kubernetes.io/warn-version", "latest"), HaveKeyWithValue("pod-security.kubernetes.io/audit-version", "latest")))
			Expect(said()).To(BeEmpty())

			By("old rules under the same level")
			label(name, map[string]string{version: "v1.20"}, kubectl)
			settle(app)
			Expect(ns(name).Labels).To(HaveKeyWithValue(version, "latest"))
			events := said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(And(HaveKeyWithValue("changed", "Namespace "+name+" was changed. chorister puts it back"),
				HaveKeyWithValue("namespace", name), HaveKey("from"), HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")),
				HaveKeyWithValue("altered.Namespace."+name, "metadata.labels["+version+"]"),
				HaveKeyWithValue("values.Namespace."+name, And(ContainSubstring("latest"), ContainSubstring("v1.20")))))

			By("no level, and a label that makes the admission rules take it for a sandbox")
			label(name, map[string]string{enforce: "", labelSandbox: "x"}, kubectl)
			settle(app)
			Expect(ns(name).Labels).To(And(HaveKeyWithValue(enforce, "restricted"), Not(HaveKey(labelSandbox))))
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]["altered.Namespace."+name]).To(And(ContainSubstring(enforce), ContainSubstring(labelSandbox)))

			By("changed and changed back")
			label(name, map[string]string{enforce: "privileged"}, kubectl)
			label(name, map[string]string{enforce: "restricted"}, kubectl)
			settle(app)
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]["changed"]).To(ContainSubstring("changed it back"))

			By("what chorister doesn't declare is nothing to tell of")
			label(name, map[string]string{"team": "a", LabelRevision: "b"}, client.FieldOwner("someone"))
			settle(app)
			Expect(ns(name).Labels).To(And(HaveKeyWithValue("team", "a"), HaveKeyWithValue(LabelRevision, "b")))
			Expect(said()).To(BeEmpty())
		})

		It("blames nobody when chorister stops between two steps, and forgets nothing", func() {
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			name := app.Name + "-pay"
			label(name, map[string]string{enforce: "privileged"}, kubectl)
			fail, after := true, false
			c = interceptor.NewClient(own, interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				if _, ok := o.(*corev1.Namespace); ok && fail {
					fail = false
					if after {
						Expect(c.Update(ctx, o, options...)).To(Succeed())
					}
					return fmt.Errorf("chorister stops")
				}
				return c.Update(ctx, o, options...)
			}})
			Expect(reconciled(app)).To(MatchError(ContainSubstring("chorister stops")))
			settle(app)
			Expect(said()).To(HaveLen(1), "once, although it tried twice")
			Expect(ns(name).Labels).To(HaveKeyWithValue(enforce, "restricted"))

			label(name, map[string]string{enforce: "baseline"}, kubectl)
			fail, after = true, true
			Expect(reconciled(app)).To(MatchError(ContainSubstring("chorister stops")))
			settle(app)
			Expect(said()).To(HaveLen(1))
		})

		It("come back in a sandbox too", func() {
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-al", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: app.Name, Domain: "pay", Name: "al", Owner: "a@example.com"}}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
			settle(sandbox)
			Expect(said()).To(BeEmpty())
			label(sandbox.Status.Namespace, map[string]string{version: "v1.20"}, kubectl)
			settle(sandbox)
			events := said()
			Expect(events).To(HaveLen(1))
			Expect(strings.Contains(events[0]["changed"], sandbox.Status.Namespace)).To(BeTrue())
			Expect(ns(sandbox.Status.Namespace).Labels).To(HaveKeyWithValue(version, "latest"))

			By("a status that can't be saved, which must not keep the network open")
			label(sandbox.Status.Namespace, map[string]string{version: "v1.20"}, kubectl)
			policies := &networkingv1.NetworkPolicyList{}
			Expect(own.List(ctx, policies, client.InNamespace(sandbox.Status.Namespace))).To(Succeed())
			there := len(policies.Items)
			Expect(there).To(BeNumerically(">", 0))
			Expect(own.Delete(ctx, &policies.Items[0])).To(Succeed())
			c = interceptor.NewClient(own, interceptor.Funcs{SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
				return fmt.Errorf("no status now")
			}})
			Expect(reconciled(sandbox)).To(MatchError(ContainSubstring("no status now")))
			Expect(own.List(ctx, policies, client.InNamespace(sandbox.Status.Namespace))).To(Succeed())
			Expect(policies.Items).To(HaveLen(there))
			c = own
			settle(sandbox)
			Expect(said()).To(HaveLen(1))
			Expect(ns(sandbox.Status.Namespace).Labels).To(HaveKeyWithValue(version, "latest"))
		})
	})
})
