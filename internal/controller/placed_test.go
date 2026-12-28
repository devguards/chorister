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
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Somebody deletes a namespace of chorister and at once makes another with its name, while the cache still has the one of before.
// envtest has no controller of namespaces: these specs delete what is in it and take its finalizer off.
var _ = Describe("What chorister writes into a namespace", func() {
	kinds := []schema.GroupVersionKind{
		networkingv1.SchemeGroupVersion.WithKind("NetworkPolicy"), {Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"},
		corev1.SchemeGroupVersion.WithKind("ResourceQuota"), corev1.SchemeGroupVersion.WithKind("LimitRange"), corev1.SchemeGroupVersion.WithKind(kindSecret),
		roleKind, roleBindingKind, appsv1.SchemeGroupVersion.WithKind(kindDeployment),
	}
	// in lists what is in a namespace, with its version.
	in := func(namespace string, each func(*unstructured.Unstructured)) (all []string) {
		GinkgoHelper()
		for _, kind := range kinds {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(kind.GroupVersion().WithKind(kind.Kind + "List"))
			Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
			for i := range list.Items {
				o := &list.Items[i]
				all = append(all, o.GetKind()+" "+o.GetName()+" "+string(o.GetUID())+" "+o.GetResourceVersion())
				if each != nil {
					each(o)
				}
			}
		}
		return all
	}
	// another replaces a namespace by one of somebody else, who has a rule under a name that chorister uses. It returns the cache that lags behind.
	another := func(namespace string) (stale staleNamespace, theirs *corev1.Namespace) {
		GinkgoHelper()
		old := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, old)).To(Succeed())
		stale = staleNamespace{k8sClient, old.DeepCopy()}
		Expect(k8sClient.Delete(ctx, old)).To(Succeed())
		in(namespace, func(o *unstructured.Unstructured) {
			Expect(k8sClient.Delete(ctx, o)).To(Succeed())
		})
		Expect(in(namespace, nil)).To(BeEmpty())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(old), old)).To(Succeed())
		old.Spec.Finalizers = nil
		Expect(k8sClient.SubResource("finalize").Update(ctx, old)).To(Succeed())
		theirs = &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: map[string]string{"team": "theirs"}}}
		Expect(k8sClient.Create(ctx, theirs)).To(Succeed())
		// For a moment the API server can still take it for the one that is being deleted.
		Eventually(func() error {
			return k8sClient.Create(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: namespace},
				Spec: networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{}}}})
		}, "10s", "50ms").Should(Succeed())
		return stale, theirs
	}
	untouched := func(theirs *corev1.Namespace, all []string) {
		GinkgoHelper()
		now := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(theirs), now)).To(Succeed())
		Expect(now).To(Equal(theirs))
		Expect(in(theirs.Name, nil)).To(Equal(all))
	}
	actions := func(log *switchLogger) (all []string) {
		for _, e := range log.GetEvents() {
			all = append(all, e.Action)
		}
		log.Events = nil
		return all
	}
	run := 0
	newApp := func() *choristerv1alpha1.ChoApplication {
		GinkgoHelper()
		run++
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("placed%d", run), Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
					Quotas: &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("4")}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}, {Name: "web"}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, app))).To(Succeed()) })
		return app
	}

	It("doesn't get into one that somebody else made with the name of a domain's", func() {
		app, log := newApp(), &switchLogger{}
		apps := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		look := func() (err error) {
			_, err = apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			return err
		}
		for range 4 {
			Expect(look()).To(Succeed())
		}
		namespace := app.Name + "-pay"
		Expect(len(in(namespace, nil))).To(BeNumerically(">", 3))
		log.Events = nil
		stale, theirs := another(namespace)
		all := in(namespace, nil)
		apps.Client, apps.APIReader = stale, k8sClient
		for range 3 {
			Expect(errors.IsConflict(look())).To(BeTrue())
			untouched(theirs, all)
		}
		Expect(actions(log)).To(BeEmpty(), "what was in the one before went with it")
		apps.Client = k8sClient
		for range 3 {
			_ = look()
			untouched(theirs, all)
		}
		Expect(actions(log)).To(ConsistOf(actionNamespaceGone, reasonNamespaceRefused))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(meta.IsStatusConditionFalse(app.Status.Conditions, "Ready")).To(BeTrue())

		By("and when the application goes")
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		apps.Client = stale
		_ = look()
		untouched(theirs, all)
		apps.Client = k8sClient
		for range 3 {
			_ = look()
		}
		untouched(theirs, all)
	})

	It("doesn't get into one that somebody else made with the name of a sandbox's", func() {
		log := &switchLogger{}
		sandboxes := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "placed-dana", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "placed", Domain: "api", Name: "dana", Owner: "dana@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		look := func() (err error) {
			_, err = sandboxes.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
			return err
		}
		for range 4 {
			Expect(look()).To(Succeed())
		}
		namespace := ownership.ForSandbox(sandbox).Namespace
		Expect(in(namespace, nil)).To(HaveLen(3))
		log.Events = nil
		stale, theirs := another(namespace)
		all := in(namespace, nil)
		sandboxes.Client = stale
		for range 3 {
			Expect(errors.IsConflict(look())).To(BeTrue())
			untouched(theirs, all)
		}
		Expect(actions(log)).To(BeEmpty())
		sandboxes.Client = k8sClient
		for range 3 {
			_ = look()
			untouched(theirs, all)
		}
		Expect(actions(log)).To(ConsistOf(actionSandboxGone, "SandboxRefused"))
		Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		for range 3 {
			_ = look()
		}
		untouched(theirs, all)
		Expect(errors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox))).To(BeTrue(), "its deletion ends")
	})

	It("doesn't keep the deletion of a sandbox whose namespace somebody else made anew just then", func() {
		log := &switchLogger{}
		sandboxes := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "placed-erin", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "placed", Domain: "api", Name: "erin", Owner: "erin@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		look := func() {
			_, _ = sandboxes.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
		}
		for range 4 {
			look()
		}
		Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		stale, theirs := another(ownership.ForSandbox(sandbox).Namespace)
		all := in(theirs.Name, nil)
		sandboxes.Client = stale
		look()
		untouched(theirs, all)
		sandboxes.Client = k8sClient
		for range 3 {
			look()
		}
		untouched(theirs, all)
		Expect(errors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox))).To(BeTrue())
	})

	for _, moment := range []string{"before the log says so", "before the log says so, and the cache doesn't know", "after the log says so"} {
		for _, isCopy := range []bool{false, true} {
			It(fmt.Sprintf("isn't said to be deleted by chorister when somebody else made another %s (with chorister's annotation: %v)", moment, isCopy), func() {
				log := &switchLogger{}
				app := newApp()
				app.Spec.Domains = app.Spec.Domains[:1]
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
				namespace := app.Name + "-pay"
				direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme(), Mapper: k8sClient.RESTMapper()})
				Expect(err).NotTo(HaveOccurred())
				var theirs, behind *corev1.Namespace
				replace := func() {
					GinkgoHelper()
					var stale staleNamespace
					stale, theirs = another(namespace)
					if isCopy {
						theirs.Annotations = map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}
						Expect(k8sClient.Update(ctx, theirs)).To(Succeed())
					}
					behind = stale.old
				}
				goes := false
				live := interceptor.NewClient(direct, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
					if goes && theirs == nil && strings.HasPrefix(moment, "before") { // The question whether there is something to lose comes last.
						replace()
					}
					return c.List(ctx, list, options...)
				}})
				cached := interceptor.NewClient(direct, interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
						if ns, ok := o.(*corev1.Namespace); ok && behind != nil && key.Name == namespace && strings.Contains(moment, "cache") {
							behind.DeepCopyInto(ns)
							return nil
						}
						return c.Get(ctx, key, o, options...)
					},
					Delete: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.DeleteOption) error {
						if _, ok := o.(*corev1.Namespace); ok && theirs == nil {
							replace()
						}
						return c.Delete(ctx, o, options...)
					},
				})
				apps := &ChoApplicationReconciler{Client: cached, APIReader: live, Scheme: k8sClient.Scheme(), AuditLogger: log}
				look := func() {
					GinkgoHelper()
					_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
					Expect(err == nil || errors.IsConflict(err)).To(BeTrue(), "%v", err)
				}
				for range 4 {
					look()
				}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				own := app.Status.NamespaceUIDs["pay"]
				Expect(own).NotTo(BeEmpty())
				log.Events = nil
				Expect(k8sClient.Delete(ctx, app)).To(Succeed())
				goes = true
				look()
				Expect(theirs).NotTo(BeNil())
				behind = nil // The cache knows it a moment later.
				for range 4 {
					look()
				}
				said := []string{}
				for _, e := range log.GetEvents() {
					if strings.HasPrefix(e.Action, "DomainNamespace") {
						said = append(said, e.Action+" by "+e.Actor)
						if e.Action == actionNamespaceGone {
							Expect(e.Details).To(And(HaveKeyWithValue("uid", own), HaveKeyWithValue("state", missingReplaced)))
						}
					}
				}
				expected := []string{"DomainNamespaceGone by unknown"}
				if moment == "after the log says so" {
					expected = append([]string{"DomainNamespaceDeleted by unknown"}, expected...)
				}
				Expect(errors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app))).To(BeTrue(), "its deletion ends")
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(theirs), theirs)).To(Succeed())
				if isCopy { // It says that it is chorister's, so it goes with the application, and that is on record.
					expected = append(expected, "DomainNamespaceDeleted by unknown")
				}
				Expect(theirs.DeletionTimestamp != nil).To(Equal(isCopy))
				Expect(said).To(Equal(expected))
			})
		}
	}

	It("is taken back when somebody made the other one just before chorister wrote", func() {
		app := newApp()
		apps := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: &switchLogger{}}
		look := func() (err error) {
			_, err = apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			return err
		}
		for range 4 {
			Expect(look()).To(Succeed())
		}
		namespace := app.Name + "-pay"
		Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(namespace))).To(Succeed())
		base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme(), Mapper: k8sClient.RESTMapper()})
		Expect(err).NotTo(HaveOccurred())
		var theirs *corev1.Namespace
		var all []string
		wrote := 0
		apps.Client = interceptor.NewClient(base, interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
			if o.GetNamespace() == namespace && theirs == nil {
				_, theirs = another(namespace)
				Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(namespace))).To(Succeed())
				all = in(namespace, nil)
			}
			err := c.Create(ctx, o, options...)
			if o.GetNamespace() == namespace && err == nil {
				wrote++
			}
			return err
		}})
		for range 3 {
			_ = look()
		}
		Expect(wrote).To(Equal(1))
		untouched(theirs, all)
	})

	It("doesn't get into one that the component isn't in any more", func() {
		app := newApp()
		apps := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: &switchLogger{}}
		for range 4 {
			_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).NotTo(HaveOccurred())
		}
		namespace := app.Name + "-pay"
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: namespace},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: app.Name, Domain: "pay", Image: "busybox:1.36"}}
		Expect(k8sClient.Create(ctx, compute)).To(Succeed())
		secret := func(name string) *corev1.Secret {
			return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
		}
		Expect(newMaker(k8sClient, compute).Create(ctx, secret("one"))).To(Succeed())
		Expect(k8sClient.Delete(ctx, compute.DeepCopy())).To(Succeed())
		_, theirs := another(namespace)
		all := in(namespace, nil)
		err := newMaker(k8sClient, compute).Create(ctx, secret("two"))
		Expect(errors.IsConflict(err)).To(BeTrue())
		Expect(err).To(MatchError(ContainSubstring("the ChoCompute api isn't there any more")))
		untouched(theirs, all)
	})

	It("gives nobody rights in one that somebody else made", func() {
		app, log := newApp(), &switchLogger{}
		apps := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		for range 4 {
			_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).NotTo(HaveOccurred())
		}
		_, theirs := another(app.Name + "-pay")
		all := in(theirs.Name, nil)
		stale := staleNamespace{k8sClient, theirs.DeepCopy()}
		stale.old.UID, stale.old.Annotations = "before", map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "pay", Identity: "ben@example.com", Role: "developer"}}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, m))).To(Succeed()) })
		members := &ChoDomainMembershipReconciler{Client: stale, APIReader: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		for range 3 {
			_, _ = members.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
		}
		untouched(theirs, all)
		roles := &rbacv1.RoleList{}
		Expect(k8sClient.List(ctx, roles, client.InNamespace("default"))).To(Succeed())
		Expect(slices.ContainsFunc(roles.Items, func(r rbacv1.Role) bool { return r.Name == "membership-"+m.Name+"-promotions" })).To(BeTrue(), "it got as far as that")
	})
})
