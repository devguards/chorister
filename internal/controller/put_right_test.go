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
	goerrors "errors"
	"fmt"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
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
		switch obj.(type) {
		case *choristerv1alpha1.ChoSandbox:
			r = &ChoSandboxReconciler{Client: SavesStatus(c), Scheme: c.Scheme(), AuditLogger: log}
		case *choristerv1alpha1.ChoDomainMembership:
			r = &ChoDomainMembershipReconciler{Client: SavesStatus(c), Scheme: c.Scheme(), AuditLogger: log}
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

			By("the same program again, which has written the level last, for a label of somebody's own")
			time.Sleep(2 * time.Second) // The API server notes seconds.
			label(name, map[string]string{"cost": "a"}, kubectl)
			settle(app)
			Expect(said()).To(BeEmpty())
			By("a tool that declares the same level as chorister")
			same := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Namespace",
				"metadata": map[string]any{"name": name, "labels": map[string]any{enforce: "restricted"}}}}
			Expect(own.Apply(ctx, client.ApplyConfigurationFromUnstructured(same), client.FieldOwner("argocd"))).To(Succeed())
			settle(app)
			Expect(said()).To(BeEmpty())
			By("and is changed and changed back once more")
			label(name, map[string]string{enforce: "privileged"}, kubectl)
			label(name, map[string]string{enforce: "restricted"}, kubectl)
			settle(app)
			Expect(said()).To(HaveLen(1))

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

	Describe("the limits of a domain", func() {
		var namespace string
		quota := func() *corev1.ResourceQuota {
			GinkgoHelper()
			q := &corev1.ResourceQuota{}
			Expect(own.Get(ctx, client.ObjectKey{Namespace: namespace, Name: domainQuotaName}, q)).To(Succeed())
			return q
		}
		defaults := func() *corev1.LimitRange {
			GinkgoHelper()
			l := &corev1.LimitRange{}
			Expect(own.Get(ctx, client.ObjectKey{Namespace: namespace, Name: domainLimitRangeName}, l)).To(Succeed())
			return l
		}
		declare := func(quotas *choristerv1alpha1.QuotaPolicy) {
			GinkgoHelper()
			app.Spec.Policy.Quotas = quotas
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
		}
		BeforeEach(func() {
			// The API server writes the first as 2, and rounds the storage up.
			app.Spec.Policy.Quotas = &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{
				CPU: resource.MustParse("2000m"), Memory: resource.MustParse("2048Mi"), Storage: resource.MustParse("10.0001")}}
			namespace = app.Name + "-pay"
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			Expect(said()).To(BeEmpty())
		})

		It("come back, and the log says who changed them to what", func() {
			By("more CPU than declared")
			q := quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			settle(app)
			Expect(quota().Spec.Hard[corev1.ResourceLimitsCPU]).To(Equal(resource.MustParse("2")))
			events := said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(And(HaveKeyWithValue("changed", "ResourceQuota "+namespace+"/"+domainQuotaName+" was changed. chorister puts it back"),
				HaveKeyWithValue("namespace", namespace), HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")),
				HaveKeyWithValue("values.ResourceQuota."+domainQuotaName, And(ContainSubstring("limits.cpu"), ContainSubstring(`\"200\"`), ContainSubstring(`\"2\"`)))))

			By("two who change different things, and somebody who only labels it")
			q = quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			first := lastWrite(q).Time.UTC().Format(time.RFC3339)
			aPast()
			q = quota()
			q.Spec.Hard[corev1.ResourcePods] = resource.MustParse("3")
			Expect(own.Update(ctx, q, client.FieldOwner("eve"))).To(Succeed())
			aPast()
			q = quota()
			q.Labels["note"] = harmless
			Expect(own.Update(ctx, q, client.FieldOwner("innocent"))).To(Succeed())
			settle(app)
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(And(HaveKeyWithValue("from", first), HaveKeyWithValue("client", And(HavePrefix("kubectl-edit at "+first+" (spec.hard.limits.cpu); eve at "), HaveSuffix(" (spec.hard.pods)")))))

			By("no limit at all for the memory: nothing says who took that out, and the last note is chorister's")
			q = quota()
			delete(q.Spec.Hard, corev1.ResourceLimitsMemory)
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			settle(app)
			Expect(quota().Spec.Hard).To(HaveKey(corev1.ResourceLimitsMemory))
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(And(HaveKeyWithValue("altered.ResourceQuota."+domainQuotaName, "spec.hard.limits.memory"), Not(HaveKey("client")), Not(HaveKey("from"))))

			By("another default for the containers that name none")
			l := defaults()
			l.Spec.Limits[0].Default[corev1.ResourceMemory] = resource.MustParse("64Gi")
			Expect(own.Update(ctx, l, kubectl)).To(Succeed())
			settle(app)
			Expect(defaults().Spec.Limits[0].Default[corev1.ResourceMemory]).To(Equal(resource.MustParse("512Mi")))
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(HaveKeyWithValue("values.LimitRange."+domainLimitRangeName, And(ContainSubstring("64Gi"), ContainSubstring("512Mi"))))

			By("a quota that somebody deleted and made again so that it counts almost nothing")
			q = quota()
			delete(q.Spec.Hard, corev1.ResourceRequestsStorage) // Such a one can't have that.
			Expect(own.Delete(ctx, q)).To(Succeed())
			Expect(own.Create(ctx, &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: q.Name, Namespace: q.Namespace, Labels: q.Labels},
				Spec: corev1.ResourceQuotaSpec{Hard: q.Spec.Hard, Scopes: []corev1.ResourceQuotaScope{corev1.ResourceQuotaScopeTerminating}}}, kubectl)).To(Succeed())
			_ = reconciled(app) // Nobody can change the scopes of a quota, so chorister makes it anew.
			settle(app)
			Expect(quota().Spec.Scopes).To(BeEmpty())
			events = said()
			Expect(events).NotTo(BeEmpty())
			Expect(events[0]).To(HaveKeyWithValue("altered.ResourceQuota."+domainQuotaName, ContainSubstring("spec.scopes")))

			By("one that is gone")
			Expect(own.Delete(ctx, defaults())).To(Succeed())
			settle(app)
			defaults()
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(HaveKeyWithValue("changed", "LimitRange "+namespace+"/"+domainLimitRangeName+" was deleted. chorister makes it again"))
		})

		// A webhook that writes something else into the quota, and chorister that stops when it would save what it wrote.
		var webhook, stops bool
		between := func() {
			webhook, stops = false, false
			wrote := false
			change := func(o client.Object) {
				if q, ok := o.(*corev1.ResourceQuota); ok {
					if wrote = stops; webhook {
						q.Spec.Hard[corev1.ResourcePods] = resource.MustParse("7")
					}
				}
			}
			c = interceptor.NewClient(own, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
					change(o)
					return c.Create(ctx, o, options...)
				},
				Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
					change(o)
					return c.Update(ctx, o, options...)
				},
				SubResourceUpdate: func(ctx context.Context, c client.Client, _ string, o client.Object, options ...client.SubResourceUpdateOption) error {
					if wrote {
						return fmt.Errorf("chorister stops")
					}
					return c.Status().Update(ctx, o, options...)
				},
			})
		}
		// died lets chorister look once, and stop after it wrote.
		died := func() {
			GinkgoHelper()
			stops = true
			Expect(reconciled(app)).To(MatchError(ContainSubstring("chorister stops")))
			between()
		}
		onItsWay := And(HaveKeyWithValue("changed", ContainSubstring("something changed it again on its way")), Not(HaveKey("client")), Not(HaveKey("from")))
		perhaps := And(HaveKeyWithValue("client", MatchRegexp("^"+perhapsOurs+" at 20.*Z$")), HaveKeyWithValue("from", HavePrefix("20")),
			HaveKeyWithValue("changed", ContainSubstring("was changed")))
		quiet := func() {
			GinkgoHelper()
			before := app.GetResourceVersion()
			for range 2 {
				aPast()
				Expect(reconciled(app)).To(Succeed())
			}
			Expect(app.GetResourceVersion()).To(Equal(before))
			Expect(said()).To(BeEmpty())
		}

		It("say that a name and a time can't be relied on if chorister itself wrote them after that", func() {
			exactClocks()
			made := quota().CreationTimestamp.Time
			aPast()
			aPast()
			declare(&choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("3"), Memory: resource.MustParse("2Gi"), Storage: resource.MustParse("10")}})
			settle(app)
			Expect(said()).To(BeEmpty())
			wrote := lastWrite(quota()).Time.Time
			says := wrote.Add(-time.Second)
			Expect(says).To(BeTemporally(">=", made))
			aPast()
			q := quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			forged(q, string(kubectl), says)
			Expect(own.Update(ctx, q, client.FieldOwner("mallory"))).To(Succeed())
			settle(app)
			Expect(said()).To(ConsistOf(And(Not(HaveKey("from")), HaveKeyWithValue("client", "innocent at "+says.UTC().Format(time.RFC3339)+
				" (before chorister itself wrote this, at "+wrote.UTC().Format(time.RFC3339)+", so neither the name nor the time can be relied on)"))))
		})

		It("name nobody for what changes them on their way into the cluster", func() {
			between()
			webhook = true
			q := quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			settle(app)
			Expect(said()).To(ConsistOf(HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), onItsWay))
			quiet()
			By("something else is declared")
			between()
			settle(app)
			aPast()
			webhook = true
			declare(&choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("8")}})
			settle(app)
			Expect(said()).To(ConsistOf(onItsWay))
		})

		It("say that it can have been chorister itself, if it stopped before it could save what a webhook had made of them", func() {
			between()
			webhook = true
			q := quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			aPast()
			died()
			webhook = true
			settle(app)
			Expect(said()).To(ConsistOf(HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), And(perhaps, HaveKeyWithValue("altered.ResourceQuota."+domainQuotaName, "spec.hard.pods")), onItsWay))
			quiet()

			By("the webhook is gone, chorister stops after it wrote it as declared, and then something else is declared")
			aPast()
			webhook = false
			died()
			declare(&choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("8")}})
			settle(app)
			Expect(said()).To(ConsistOf(perhaps))
			quiet()

			By("somebody else after chorister had stopped there")
			webhook = true
			q = quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			aPast()
			died()
			aPast()
			q = quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("300")
			Expect(own.Update(ctx, q, client.FieldOwner("eve"))).To(Succeed())
			settle(app)
			events := said()
			Expect(events).To(HaveLen(2))
			Expect(events[1]["client"]).To(HavePrefix("eve at "))
		})

		It("are on record too if whoever changes them takes the name of chorister's program", func() {
			ours := client.FieldOwner(ourName())
			nobody := And(HaveKeyWithValue("client", HavePrefix("somebody "+underOurName)), HaveKeyWithValue("changed", ContainSubstring("was changed")))
			set := func(cpu string) {
				GinkgoHelper()
				q := quota()
				q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse(cpu)
				Expect(own.Update(ctx, q, ours)).To(Succeed())
			}
			set("200")
			settle(app)
			Expect(said()).To(ConsistOf(nobody))
			By("changed and changed back")
			time.Sleep(1100 * time.Millisecond) // The API server notes seconds.
			set("200")
			set("2")
			settle(app)
			Expect(said()).To(ConsistOf(And(nobody, HaveKeyWithValue("changed", ContainSubstring("changed it back")))))
			By("somebody's own label")
			q := quota()
			q.Labels["team"] = "a"
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			settle(app)
			Expect(said()).To(BeEmpty())
			By("one that was there before chorister made it")
			declare(nil)
			settle(app)
			Expect(own.Create(ctx, &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: domainQuotaName, Namespace: namespace, Labels: map[string]string{labelApplication: app.Name}},
				Spec: corev1.ResourceQuotaSpec{Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("0")}}}, ours)).To(Succeed())
			settle(app)
			Expect(said()).To(ConsistOf(HaveKeyWithValue("changed", ContainSubstring("chorister has no record that it made it"))))
		})

		It("come back too while a finalizer keeps what somebody deleted, and limit nothing once they aren't declared", func() {
			const keep = "example.com/keep"
			free := func(o client.Object) {
				GinkgoHelper()
				o.SetFinalizers(nil)
				Expect(own.Update(ctx, o)).To(Succeed())
			}
			q, l := quota(), defaults()
			q.Finalizers, l.Finalizers = []string{keep}, []string{keep}
			for _, o := range []client.Object{q, l} {
				Expect(own.Update(ctx, o, kubectl)).To(Succeed())
				Expect(own.Delete(ctx, o)).To(Succeed())
			}
			settle(app)
			Expect(said()).To(BeEmpty(), "they say what they should, and the log has the deletion when they are gone")

			By("more than declared")
			q, l = quota(), defaults()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			l.Spec.Limits[0].Default[corev1.ResourceMemory] = resource.MustParse("64Gi")
			Expect(own.Update(ctx, l, kubectl)).To(Succeed())
			settle(app)
			Expect(quota().Spec.Hard[corev1.ResourceLimitsCPU]).To(Equal(resource.MustParse("2")))
			Expect(defaults().Spec.Limits[0].Default[corev1.ResourceMemory]).To(Equal(resource.MustParse("512Mi")))
			events := said()
			Expect(events).To(HaveLen(2))
			for _, details := range events {
				Expect(details).To(And(HaveKeyWithValue("changed", HaveSuffix(" was changed. chorister puts it back")), HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")),
					HaveKeyWithValue(heldDetail, ContainSubstring(keep))))
			}

			By("another declaration")
			declare(&choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("4"), Memory: resource.MustParse("2Gi")}})
			settle(app)
			Expect(quota().Spec.Hard[corev1.ResourceLimitsCPU]).To(Equal(resource.MustParse("4")))
			Expect(said()).To(BeEmpty())

			By("one that is gone at last")
			free(quota())
			settle(app)
			quota()
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(HaveKeyWithValue("changed", "ResourceQuota "+namespace+"/"+domainQuotaName+" was deleted. chorister makes it again"))

			By("nothing is declared: chorister deletes one, and somebody had deleted the other")
			q = quota()
			q.Finalizers = []string{keep}
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			declare(nil)
			settle(app)
			Expect(quota().Spec.Hard).To(BeEmpty())
			Expect(defaults().Spec.Limits).To(BeEmpty())
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(HaveKeyWithValue("changed", "LimitRange "+namespace+"/"+domainLimitRangeName+" was deleted. It isn't declared any more, so chorister takes out what it limits"))

			By("and somebody lets it allow no pods")
			q = quota()
			q.Spec.Hard = corev1.ResourceList{corev1.ResourcePods: resource.MustParse("0")}
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			settle(app)
			Expect(quota().Spec.Hard).To(BeEmpty())
			events = said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(And(HaveKeyWithValue("changed", HaveSuffix(" was changed. It isn't declared any more, so chorister takes out what it limits")),
				HaveKeyWithValue("client", HavePrefix("kubectl-edit at "))))

			free(quota())
			free(defaults())
			settle(app)
			Expect(said()).To(BeEmpty())
			for key := range app.Status.Audited.Objects {
				Expect(key).To(HavePrefix("Namespace/"))
			}
		})

		It("accuse nobody because the API server writes an amount in another way", func() {
			for _, d := range []struct{ cpu, memory, storage string }{
				{"3", "1G", ""}, {"0.1255", "1000000001", "1.5Gi"}, {"1.5", "62.5Ki", "100M"}, {"1500m", "1500Mi", "1e3"}, {"", "3Gi", "0.0001"},
			} {
				var quota choristerv1alpha1.DomainQuota
				for text, amount := range map[string]*resource.Quantity{d.cpu: &quota.CPU, d.memory: &quota.Memory, d.storage: &quota.Storage} {
					if text != "" {
						*amount = resource.MustParse(text)
					}
				}
				declare(&choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &quota})
				settle(app)
				Expect(said()).To(BeEmpty(), "%v", d)
				for key, entry := range app.Status.Audited.Objects {
					Expect(entry).NotTo(HaveSuffix(isAltered), key)
				}
			}
			By("and a change after that is on record as before")
			l := defaults()
			l.Spec.Limits[0].Default[corev1.ResourceMemory] = resource.MustParse("64G")
			Expect(own.Update(ctx, l, kubectl)).To(Succeed())
			settle(app)
			Expect(said()).To(HaveLen(1))
		})

		It("accuse nobody when something else is declared, or nothing", func() {
			declare(&choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("8")}})
			settle(app)
			Expect(quota().Spec.Hard).To(HaveLen(2))
			declare(nil)
			settle(app)
			Expect(errors.IsNotFound(own.Get(ctx, client.ObjectKey{Namespace: namespace, Name: domainQuotaName}, &corev1.ResourceQuota{}))).To(BeTrue())
			Expect(errors.IsNotFound(own.Get(ctx, client.ObjectKey{Namespace: namespace, Name: domainLimitRangeName}, &corev1.LimitRange{}))).To(BeTrue())
			Expect(said()).To(BeEmpty())
			for key := range app.Status.Audited.Objects {
				Expect(key).To(HavePrefix("Namespace/"))
			}
			declare(&choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("8")}})
			settle(app)
			quota()
			Expect(said()).To(BeEmpty())
		})

		It("are on record too when somebody changed them just before they aren't declared any more", func() {
			q := quota()
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			l := defaults()
			delete(l.Labels, labelApplication)
			Expect(own.Update(ctx, l, kubectl)).To(Succeed())
			declare(nil)
			stops := true
			c = interceptor.NewClient(own, interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.DeleteOption) error {
				err := c.Delete(ctx, o, options...)
				if _, ok := o.(*corev1.ResourceQuota); ok && stops && err == nil {
					stops = false
					return fmt.Errorf("chorister stops")
				}
				return err
			}})
			Expect(reconciled(app)).To(MatchError(ContainSubstring("chorister stops")))
			settle(app)
			events := said()
			Expect(events).To(HaveLen(2))
			Expect(events[0]).To(And(HaveKeyWithValue("changed", "ResourceQuota "+namespace+"/"+domainQuotaName+" was changed. It isn't declared any more, so chorister deletes it"),
				HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), HaveKeyWithValue("values.ResourceQuota."+domainQuotaName, ContainSubstring(`\"200\"`))))
			Expect(events[1]["changed"]).To(HaveSuffix("was changed. It isn't declared any more, and doesn't say any more that it is from chorister, so chorister leaves it"))
			Expect(events[1]).To(And(HaveKeyWithValue("altered.LimitRange."+domainLimitRangeName, ContainSubstring(labelApplication)), Not(HaveKey("client"))))
			defaults()
		})

		It("are on record too when somebody took something out of them before that", func() {
			q := quota()
			delete(q.Spec.Hard, corev1.ResourceLimitsMemory)
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			declare(nil)
			settle(app)
			events := said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(And(HaveKeyWithValue("changed", HavePrefix("ResourceQuota "+namespace+"/"+domainQuotaName+" was changed. ")), Not(HaveKey("client"))))
		})

		It("name whoever puts one there that chorister never made", func() {
			declare(nil)
			settle(app)
			Expect(own.Create(ctx, &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: domainQuotaName, Namespace: namespace, Labels: map[string]string{labelApplication: app.Name}},
				Spec: corev1.ResourceQuotaSpec{Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("0")}}}, kubectl)).To(Succeed())
			settle(app)
			Expect(errors.IsNotFound(own.Get(ctx, client.ObjectKey{Namespace: namespace, Name: domainQuotaName}, &corev1.ResourceQuota{}))).To(BeTrue())
			events := said()
			Expect(events).To(HaveLen(1))
			Expect(events[0]).To(HaveKeyWithValue("changed", "ResourceQuota "+namespace+"/"+domainQuotaName+
				" was there, and chorister has no record that it made it. It isn't declared, so chorister deletes it"))
		})

		It("are not called deleted when their namespace goes", func() {
			Expect(own.Delete(ctx, quota())).To(Succeed())
			ns := &corev1.Namespace{}
			Expect(own.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
			Expect(own.Delete(ctx, ns)).To(Succeed())
			// The whole look stops before it gets here, unless the cache doesn't know yet that the namespace goes.
			r := &ChoApplicationReconciler{Client: SavesStatus(own), Scheme: own.Scheme(), AuditLogger: log}
			Expect(r.ensureResourceQuota(ctx, app, namespace)).To(MatchError(ContainSubstring("being terminated")))
			Expect(app.Status.Audited.Pending).To(BeEmpty())
		})
	})

	Describe("after an update from a version that kept less on record", func() {
		// Such as b64a5a2: no time of chorister's last note, nothing about quotas, default limits, access and Secrets, and no labels.
		before := func(obj client.Object) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			switch obj.(type) {
			case *choristerv1alpha1.ChoApplication, *choristerv1alpha1.ChoSandbox, *choristerv1alpha1.ChoDomainMembership:
				objects := (*auditSubjectOf(obj).audited).Objects
				for key, entry := range objects {
					if objects[key], _, _ = strings.Cut(entry, "@"); !strings.HasPrefix(key, kindNamespace+"/") {
						delete(objects, key)
					}
				}
			}
			records := recordsIn(obj)
			*records = slices.DeleteFunc(*records, func(r choristerv1alpha1.WrittenObject) bool { return r.Kind == kindSecret })
			for i := range *records {
				(*records)[i].Labels = nil
			}
			sealRecord(obj)
			Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed())
		}
		declare := func(cpu string) {
			GinkgoHelper()
			app.Spec.Policy.Quotas = &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse(cpu), Memory: resource.MustParse("2Gi")}}
		}
		quota := func(domain string) *corev1.ResourceQuota {
			GinkgoHelper()
			q := &corev1.ResourceQuota{}
			Expect(own.Get(ctx, client.ObjectKey{Namespace: app.Name + "-" + domain, Name: domainQuotaName}, q)).To(Succeed())
			return q
		}
		BeforeEach(func() {
			declare("2")
			app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: "web"})
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			Expect(said()).To(BeEmpty())
		})

		It("accuses nobody, also if something else is declared at once", func() {
			sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-pay-dana", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: app.Name, Domain: "pay", Name: "dana", Owner: "dana@example.com"}}
			member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-olga", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "pay", Identity: "olga@example.com", Role: "org-admin"}}
			for _, o := range []client.Object{sandbox, member} {
				Expect(k8sClient.Create(ctx, o)).To(Succeed())
				settle(o)
			}
			home := ownership.ForSandbox(sandbox).Namespace
			compute, cache, queue := newCompute("long-running", nil), &choristerv1alpha1.ChoCache{ObjectMeta: named("carts")}, &choristerv1alpha1.ChoQueue{ObjectMeta: named("mails")}
			compute.Spec.Application, compute.Spec.Domain = app.Name, "pay"
			cache.Spec = choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "pay", Size: "small"}
			queue.Spec = choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "pay", Type: "nats", Size: "small"}
			parts := map[client.Object]reconcile.Reconciler{compute: &ChoComputeReconciler{Client: c, Scheme: c.Scheme()},
				cache: &ChoCacheReconciler{Client: c, Scheme: c.Scheme()}, queue: &ChoQueueReconciler{Client: c, Scheme: c.Scheme()}}
			look := func(part client.Object, by reconcile.Reconciler) {
				GinkgoHelper()
				for range 3 {
					_, err := by.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(part)})
					Expect(err).NotTo(HaveOccurred())
				}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(part), part)).To(Succeed())
				Expect(*alteredIn(part)).To(BeEmpty())
			}
			for part, by := range parts {
				part.SetNamespace(home)
				Expect(k8sClient.Create(ctx, part)).To(Succeed())
				look(part, by)
			}

			for _, o := range []client.Object{app, sandbox, member, compute, cache, queue} {
				before(o)
			}
			declare("4")
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			compute.Spec.Image = "example.com/web:2"
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			for _, o := range []client.Object{app, sandbox, member} {
				settle(o)
			}
			Expect(said()).To(BeEmpty())
			for _, domain := range []string{"pay", "web"} {
				Expect(quota(domain).Spec.Hard[corev1.ResourceLimitsCPU]).To(Equal(resource.MustParse("4")))
			}
			for part, by := range parts {
				look(part, by)
			}
			Expect(app.Status.Audited.Objects).To(HaveEach(ContainSubstring("@")), "from now on the time counts")

			By("nothing limits the domains any more")
			before(app)
			app.Spec.Policy.Quotas = nil
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			Expect(said()).To(BeEmpty())
			Expect(app.Status.Audited.Objects).To(HaveLen(2), "only the namespaces")
		})

		It("still says who changed something meanwhile", func() {
			before(app)
			q := quota("web")
			q.Spec.Hard[corev1.ResourceLimitsCPU] = resource.MustParse("200")
			Expect(own.Update(ctx, q, kubectl)).To(Succeed())
			ns := &corev1.Namespace{}
			Expect(own.Get(ctx, client.ObjectKey{Name: app.Name + "-pay"}, ns)).To(Succeed())
			ns.Labels["pod-security.kubernetes.io/enforce"] = "privileged"
			Expect(own.Update(ctx, ns, kubectl)).To(Succeed())
			settle(app)
			Expect(said()).To(ConsistOf(
				And(HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), HaveKeyWithValue("changed", HavePrefix("ResourceQuota "+q.Namespace+"/"))),
				And(HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), HaveKeyWithValue("changed", HavePrefix("Namespace "+ns.Name+" ")))))
		})
	})

	Describe("the access of a membership", func() {
		var (
			member      *choristerv1alpha1.ChoDomainMembership
			sandbox     *choristerv1alpha1.ChoSandbox
			inDomain    = client.ObjectKey{}
			inSandbox   = client.ObjectKey{}
			promotions  = client.ObjectKey{}
			readBinding = func(key client.ObjectKey) *rbacv1.RoleBinding {
				GinkgoHelper()
				b := &rbacv1.RoleBinding{}
				Expect(own.Get(ctx, key, b)).To(Succeed())
				return b
			}
			readRole = func() *rbacv1.Role {
				GinkgoHelper()
				role := &rbacv1.Role{}
				Expect(own.Get(ctx, promotions, role)).To(Succeed())
				return role
			}
		)
		mallory := rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "mallory@example.com"}
		all := rbacv1.PolicyRule{APIGroups: []string{"chorister.dev"}, Resources: []string{"*"}, Verbs: []string{"*"}}
		BeforeEach(func() {
			app.Spec.Policy.Promotion.AllowedRoles = []string{"domain-admin"}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			settle(app)
			sandbox = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-al", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: app.Name, Domain: "pay", Name: "al", Owner: "al@example.com"}}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
			settle(sandbox)
			member = &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-al", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "pay", Identity: "al@example.com", Role: "developer"}}
			Expect(k8sClient.Create(ctx, member)).To(Succeed())
			settle(member)
			name := "membership-" + member.Name
			inDomain = client.ObjectKey{Namespace: app.Name + "-pay", Name: name + "-prod"}
			inSandbox = client.ObjectKey{Namespace: sandbox.Status.Namespace, Name: name}
			promotions = client.ObjectKey{Namespace: "default", Name: name + "-promotions"}
			Expect(said()).To(BeEmpty())
		})
		AfterEach(func() {
			c = own
			Expect(client.IgnoreNotFound(own.Delete(ctx, member))).To(Succeed())
			_, err := (&ChoDomainMembershipReconciler{Client: SavesStatus(c), Scheme: c.Scheme(), AuditLogger: log}).Reconcile(ctx,
				reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			Expect(err).NotTo(HaveOccurred())
		})

		It("comes back, and the log says who gave what to whom", func() {
			By("a wider Role for promotions, which every member with it would have")
			role := readRole()
			rules := role.Rules
			role.Rules = append(role.Rules, all)
			Expect(own.Update(ctx, role, kubectl)).To(Succeed())
			settle(member)
			Expect(readRole().Rules).To(Equal(rules))
			events := said()
			Expect(events).To(HaveLen(1))
			at := "Role." + promotions.Name
			Expect(events[0]).To(And(HaveKeyWithValue("changed", "Role "+promotions.String()+" was changed. chorister puts it back"),
				HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), HaveKeyWithValue("altered."+at, "rules"),
				HaveKeyWithValue("values."+at, ContainSubstring(`\"*\"`))))

			By("somebody else in a RoleBinding, in each namespace")
			for _, key := range []client.ObjectKey{inDomain, inSandbox, promotions} {
				binding := readBinding(key)
				binding.Subjects = append(binding.Subjects, mallory)
				Expect(own.Update(ctx, binding, kubectl)).To(Succeed())
				settle(member)
				Expect(readBinding(key).Subjects).To(HaveLen(1))
				events = said()
				Expect(events).To(HaveLen(1), key.String())
				Expect(events[0]).To(And(HaveKeyWithValue("changed", "RoleBinding "+key.String()+" was changed. chorister puts it back"),
					HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), HaveKeyWithValue("altered.RoleBinding."+key.Name, ContainSubstring("subjects")),
					HaveKeyWithValue("values.RoleBinding."+key.Name, ContainSubstring("mallory@example.com"))))
			}

			By("deleted")
			Expect(own.Delete(ctx, readBinding(inDomain))).To(Succeed())
			Expect(own.Delete(ctx, readRole())).To(Succeed())
			settle(member)
			readBinding(inDomain)
			readRole()
			Expect(said()).To(ConsistOf(
				HaveKeyWithValue("changed", "RoleBinding "+inDomain.String()+" was deleted. chorister makes it again"),
				HaveKeyWithValue("changed", "Role "+promotions.String()+" was deleted. chorister makes it again")))

			By("deleted by Kubernetes for an owner that somebody wrote there")
			trapped := readBinding(inDomain)
			trap(own, trapped)
			Expect(own.Delete(ctx, trapped)).To(Succeed())
			seesDeletions.Delete(event.DeleteEvent{Object: trapped})
			settle(member)
			readBinding(inDomain)
			Expect(said()).To(ConsistOf(And(HaveKeyWithValue("changed", "RoleBinding "+inDomain.String()+" was deleted. chorister makes it again"),
				HaveKeyWithValue("client", HavePrefix("kubectl-edit at ")), HaveKeyWithValue("altered.RoleBinding."+inDomain.Name, ownersPath))))

			By("changed and changed back, before chorister looked")
			role = readRole()
			role.Rules = append(role.Rules, all)
			Expect(own.Update(ctx, role, kubectl)).To(Succeed())
			role.Rules = rules
			Expect(own.Update(ctx, role, kubectl)).To(Succeed())
			settle(member)
			Expect(said()).To(ConsistOf(HaveKeyWithValue("changed", ContainSubstring("changed it back"))))

			By("a note of somebody's own, which gives nothing")
			time.Sleep(2 * time.Second) // The API server notes seconds.
			role = readRole()
			role.Labels["team"] = "a"
			Expect(own.Update(ctx, role, kubectl)).To(Succeed())
			settle(member)
			Expect(said()).To(BeEmpty())
		})

		It("is on record too when it ends before chorister looked, and its end accuses nobody", func() {
			role, binding := readRole(), readBinding(inDomain)
			role.Rules = append(role.Rules, all)
			Expect(own.Update(ctx, role, kubectl)).To(Succeed())
			binding.Subjects = append(binding.Subjects, mallory)
			Expect(own.Update(ctx, binding, kubectl)).To(Succeed())
			Expect(own.Delete(ctx, member)).To(Succeed())
			_, err := (&ChoDomainMembershipReconciler{Client: SavesStatus(c), Scheme: c.Scheme(), AuditLogger: log}).Reconcile(ctx,
				reconcile.Request{NamespacedName: client.ObjectKeyFromObject(member)})
			Expect(err).NotTo(HaveOccurred())
			Expect(errors.IsNotFound(own.Get(ctx, promotions, &rbacv1.Role{}))).To(BeTrue())
			Expect(said()).To(ConsistOf(
				And(HaveKeyWithValue("changed", "Role "+promotions.String()+" was changed. It isn't due any more, so chorister takes it away"),
					HaveKeyWithValue("values.Role."+promotions.Name, ContainSubstring(`\"*\"`))),
				And(HaveKeyWithValue("changed", "RoleBinding "+inDomain.String()+" was changed. It isn't due any more, so chorister takes it away"),
					HaveKeyWithValue("values.RoleBinding."+inDomain.Name, ContainSubstring("mallory@example.com")))))
		})

		It("accuses nobody of what chorister does", func() {
			By("another role")
			Expect(own.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
			member.Spec.Role = "domain-admin"
			Expect(own.Update(ctx, member)).To(Succeed())
			settle(member)
			Expect(readBinding(inSandbox).RoleRef.Name).To(Equal("admin"))

			By("another role, and chorister stops after each step")
			for _, role := range []string{"developer", "viewer", "domain-admin"} {
				Expect(own.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
				member.Spec.Role = role
				Expect(own.Update(ctx, member)).To(Succeed())
				for stopAt := 1; ; stopAt++ {
					step := 0
					stops := func() error {
						if step++; step >= stopAt {
							return fmt.Errorf("chorister stops")
						}
						return nil
					}
					c = interceptor.NewClient(own, interceptor.Funcs{
						Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
							return goerrors.Join(c.Create(ctx, o, options...), stops())
						},
						Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
							return goerrors.Join(c.Update(ctx, o, options...), stops())
						},
						Delete: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.DeleteOption) error {
							return goerrors.Join(c.Delete(ctx, o, options...), stops())
						},
						SubResourceUpdate: func(ctx context.Context, c client.Client, _ string, o client.Object, options ...client.SubResourceUpdateOption) error {
							if step >= stopAt {
								return fmt.Errorf("chorister stops")
							}
							return c.Status().Update(ctx, o, options...)
						},
					})
					err := reconciled(member)
					unsaidAccess.Clear() // It starts again.
					if err == nil {
						break
					}
					Expect(stopAt).To(BeNumerically("<", 20))
				}
				c = own
				settle(member)
			}
			Expect(said()).To(BeEmpty())

			By("another owner of the sandbox, whose controller is the first to look")
			Expect(own.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
			sandbox.Spec.Owner = "bo@example.com"
			Expect(own.Update(ctx, sandbox)).To(Succeed())
			settle(sandbox)
			Expect(errors.IsNotFound(own.Get(ctx, inSandbox, &rbacv1.RoleBinding{}))).To(BeTrue())
			settle(member)
			Expect(said()).To(BeEmpty())
			Expect(member.Status.Audited.Objects).NotTo(HaveKey("RoleBinding/" + inSandbox.String()))
		})

		It("says that it can have been chorister itself, if it stopped after it made one again and before it could save that", func() {
			var stops, webhook bool
			made := false
			c = interceptor.NewClient(own, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
					if role, ok := o.(*rbacv1.Role); ok && webhook {
						role.Rules = append(role.Rules, all)
					}
					made = stops
					return c.Create(ctx, o, options...)
				},
				SubResourceUpdate: func(ctx context.Context, c client.Client, _ string, o client.Object, options ...client.SubResourceUpdateOption) error {
					if made {
						return fmt.Errorf("chorister stops")
					}
					return c.Status().Update(ctx, o, options...)
				},
			})
			dies := func() {
				GinkgoHelper()
				Expect(own.Delete(ctx, readRole())).To(Succeed())
				aPast()
				stops = true
				Expect(reconciled(member)).To(MatchError(ContainSubstring("chorister stops")))
				stops, made, webhook = false, false, false
				unsaidAccess.Clear() // It starts again.
				aPast()
			}
			deleted := HaveKeyWithValue("changed", "Role "+promotions.String()+" was deleted. chorister makes it again")
			By("something else is declared then")
			dies()
			Expect(own.Get(ctx, client.ObjectKeyFromObject(member), member)).To(Succeed())
			member.Spec.Role = "domain-admin"
			Expect(own.Update(ctx, member)).To(Succeed())
			settle(member)
			Expect(said()).To(ConsistOf(deleted))
			By("a webhook had changed it")
			webhook = true
			dies()
			settle(member)
			Expect(said()).To(ConsistOf(deleted, And(HaveKeyWithValue("client", HavePrefix(perhapsOurs)), HaveKeyWithValue("altered.Role."+promotions.Name, "rules"))))
			By("nobody stops, and somebody takes chorister's name")
			role := readRole()
			role.Rules = append(role.Rules, all)
			Expect(own.Update(ctx, role, client.FieldOwner(ourName()))).To(Succeed())
			settle(member)
			Expect(said()).To(ConsistOf(HaveKeyWithValue("client", HavePrefix("somebody "+underOurName))))
			By("it was deleted so often that the log has the last times later")
			for range maxRepeats + 1 {
				Expect(own.Delete(ctx, readRole())).To(Succeed())
				settle(member)
			}
			Expect(said()).NotTo(BeEmpty())
			dies()
			member.Spec.Role = "viewer"
			Expect(own.Update(ctx, member)).To(Succeed())
			settle(member)
			Expect(said()).To(BeEmpty())
			for _, repeated := range member.Status.Audited.Repeated {
				Expect(repeated.Held).NotTo(ContainSubstring("was changed"))
			}
		})

		It("goes on being taken away while nothing can be saved, and the log has it later", func() {
			binding := readBinding(promotions)
			binding.Subjects = append(binding.Subjects, mallory)
			Expect(own.Update(ctx, binding, kubectl)).To(Succeed())
			c = interceptor.NewClient(own, interceptor.Funcs{SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
				return fmt.Errorf("no status now")
			}})
			for range 3 {
				Expect(reconciled(member)).To(MatchError(ContainSubstring("no status now")))
			}
			Expect(errors.IsNotFound(own.Get(ctx, promotions, &rbacv1.RoleBinding{}))).To(BeTrue())
			c = own
			settle(member)
			Expect(readBinding(promotions).Subjects).To(HaveLen(1))
			Expect(said()).To(ConsistOf(HaveKeyWithValue("changed", "RoleBinding "+promotions.String()+" was changed. chorister puts it back")))
		})

		It("wakes chorister", func() {
			Expect(membershipOfAccess(readRole())).To(Equal(client.ObjectKeyFromObject(member)))
		})
	})
})
