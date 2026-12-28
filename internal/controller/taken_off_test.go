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
	"maps"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	gomegatypes "github.com/onsi/gomega/types"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Here somebody writes past the admission rules, which keep everybody but chorister from the owner of a namespace.
var _ = Describe("The owner on the namespace of a domain", func() {
	var (
		run  int
		log  *switchLogger
		apps *ChoApplicationReconciler
		app  *choristerv1alpha1.ChoApplication
	)
	look := func() error {
		GinkgoHelper()
		_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		return err
	}
	settle := func(says gomegatypes.GomegaMatcher) {
		GinkgoHelper()
		for range 4 {
			Expect(look()).To(says)
		}
	}
	// settled checks that nothing is written while nothing changes.
	settled := func() {
		GinkgoHelper()
		version := app.ResourceVersion
		nextSecond()
		_ = look()
		Expect(app.ResourceVersion).To(Equal(version))
	}
	events := func() (all []audit.Event) {
		all, log.Events = log.GetEvents(), nil
		return all
	}
	said := func() []string {
		all := events()
		out := make([]string, 0, len(all))
		for _, e := range all {
			out = append(out, e.Action+" "+e.Domain)
		}
		return out
	}
	pay := func() *corev1.Namespace {
		GinkgoHelper()
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: app.Name + "-pay"}, ns)).To(Succeed())
		return ns
	}
	owned := func(owner string) {
		GinkgoHelper()
		change := client.RawPatch(types.MergePatchType, fmt.Appendf(nil, `{"metadata":{"annotations":{%q:%q}}}`, ownership.Annotation, owner))
		if owner == "" {
			change = client.RawPatch(types.MergePatchType, fmt.Appendf(nil, `{"metadata":{"annotations":{%q:null}}}`, ownership.Annotation))
		}
		Expect(k8sClient.Patch(ctx, pay(), change, client.FieldOwner("kubectl-annotate"))).To(Succeed())
	}
	policies := func() (names []string) {
		GinkgoHelper()
		list := &networkingv1.NetworkPolicyList{}
		Expect(k8sClient.List(ctx, list, client.InNamespace(app.Name+"-pay"))).To(Succeed())
		for i := range list.Items {
			names = append(names, list.Items[i].Name)
		}
		return names
	}

	BeforeEach(func() {
		run++
		log = &switchLogger{}
		apps = &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("owner%d", run), Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"a@example.com"},
				Policy:  choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}, {Name: "web"}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		settle(Succeed())
		// Two things that are on record, and stay there while nobody looks.
		Expect(k8sClient.Create(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "open", Namespace: app.Name + "-pay"}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: app.Name + "-pay"},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "pay", Type: "nats", Size: "small"}})).To(Succeed())
		settle(Succeed())
		Expect(said()).To(ContainElements(actionForeignFound+" pay", onlyPromoted.found+" pay"))
	})
	AfterEach(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, app))).To(Succeed())
	})

	conditions := func() map[string]metav1.ConditionStatus {
		all := map[string]metav1.ConditionStatus{}
		for _, one := range []string{conditionNetworkIsolated, conditionAsPromoted, onlyMemberships.condition, onlyComponents.condition, onlyLimits.condition} {
			all[one] = meta.FindStatusCondition(app.Status.Conditions, one).Status
		}
		return all
	}

	It("comes back when somebody took it off", func() {
		foreign, before, said := maps.Clone(networkRulesOf(app).Foreign), policies(), conditions()
		ns := pay()
		delete(ns.Annotations, ownership.Annotation)
		delete(ns.Labels, ownership.LabelDomain)
		Expect(k8sClient.Update(ctx, ns)).To(Succeed())
		settle(Succeed())
		all := events()
		Expect(all).To(HaveLen(1), "nothing in there is gone, and nobody changed anything else")
		Expect(all[0].Action).To(Equal(actionPutRight))
		Expect(all[0].Domain).To(Equal("pay"))
		Expect(all[0].Details).To(HaveKeyWithValue("changed", "Namespace "+ns.Name+" was changed. chorister puts it back"))
		Expect(all[0].Details["values.Namespace."+ns.Name]).To(And(ContainSubstring("metadata.annotations[chorister.dev/owner]"),
			ContainSubstring("metadata.labels[chorister.dev/domain]")))
		Expect(all[0].Details).NotTo(HaveKey("client"), "the API server doesn't note who takes something away")
		Expect(pay().Annotations).To(HaveKeyWithValue(ownership.Annotation, ownership.ApplicationOwner(app)))
		Expect(pay().Labels).To(HaveKeyWithValue(ownership.LabelDomain, "pay"))
		Expect(networkRulesOf(app).Foreign).To(Equal(foreign))
		Expect(policies()).To(Equal(before))
		Expect(conditions()).To(Equal(said))
		settled()

		By("and the cache doesn't know that yet")
		apps.Client, apps.APIReader = withoutOwner{k8sClient, ns.Name}, k8sClient
		settle(Succeed())
		Expect(events()).To(BeEmpty())
		settled()
	})

	DescribeTable("isn't written on a namespace that somebody else made while the cache still has the one of before", func(kept bool) {
		old := pay()
		Expect(k8sClient.Delete(ctx, old)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(old), old)).To(Succeed())
		stale := old.DeepCopy()
		stale.DeletionTimestamp, stale.Status.Phase = nil, corev1.NamespaceActive
		delete(stale.Labels, ownership.LabelDomain)
		if !kept {
			delete(stale.Annotations, ownership.Annotation)
		}
		old.Spec.Finalizers = nil // envtest has no controller of namespaces.
		Expect(k8sClient.SubResource("finalize").Update(ctx, old)).To(Succeed())
		theirs := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: old.Name, Labels: map[string]string{"team": "theirs"}}}
		Expect(k8sClient.Create(ctx, theirs)).To(Succeed())
		apps.Client, apps.APIReader = staleNamespace{k8sClient, stale}, k8sClient
		_ = look()
		Expect(pay()).To(Equal(theirs))
		apps.Client = k8sClient
		for range 3 {
			_ = look()
		}
		Expect(pay()).To(Equal(theirs))
		Expect(meta.FindStatusCondition(app.Status.Conditions, "Ready").Status).To(Equal(metav1.ConditionFalse))
	},
		Entry("with the owner", true),
		Entry("without the owner", false),
	)

	It("doesn't come back on the word of a status that chorister didn't write, or of an older version", func() {
		app.Status.NamespaceSeals["pay"] = app.Status.NamespaceSeals["web"]
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		owned("")
		settle(MatchError(And(ContainSubstring("Put it back: kubectl annotate namespace "+app.Name+"-pay chorister.dev/owner=ChoApplication/default/"+app.Name),
			ContainSubstring("chorister found it so at "))))
		Expect(said()).To(Equal([]string{"NamespaceRefused pay"}))
		Expect(pay().Annotations).NotTo(HaveKey(ownership.Annotation))

		By("somebody puts it back")
		owned(ownership.ApplicationOwner(app))
		settle(Succeed())
		Expect(said()).To(Equal([]string{actionSeenAgain + " pay"}))
		Expect(isVouched(app, "pay")).To(BeTrue())
		settled()
	})

	It("is a matter for people when it names somebody else", func() {
		foreign, before, trusted := maps.Clone(networkRulesOf(app).Foreign), policies(), conditions()
		owned("ChoApplication/team/other")
		settle(MatchError(ContainSubstring(`changed its annotation chorister.dev/owner to "ChoApplication/team/other"`)))
		Expect(said()).To(Equal([]string{"NamespaceRefused pay"}), "nobody looked, so nothing is gone")
		Expect(networkRulesOf(app).Foreign).To(Equal(foreign))
		Expect(policies()).To(Equal(before))
		for name, status := range conditions() {
			Expect(status).To(Equal(metav1.ConditionUnknown), name)
		}
		ready := meta.FindStatusCondition(app.Status.Conditions, "Ready")
		Expect(ready.Reason).To(Equal(reasonNamespaceRefused))
		Expect(ready.Message).To(ContainSubstring("kubectl annotate --overwrite namespace " + app.Name + "-pay chorister.dev/owner=ChoApplication/default/" + app.Name))
		settled()

		By("what changed meanwhile is found when it is right again")
		deny := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: app.Name + "-pay", Name: "default-deny"}, deny)).To(Succeed())
		deny.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
		Expect(k8sClient.Update(ctx, deny)).To(Succeed())
		settle(HaveOccurred())
		Expect(said()).To(BeEmpty())
		owned(ownership.ApplicationOwner(app))
		settle(Succeed())
		Expect(said()).To(Equal([]string{actionRulesChanged + " pay", actionSeenAgain + " pay"}))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(deny), deny)).To(Succeed())
		Expect(deny.Spec.Ingress).To(BeEmpty())
		Expect(conditions()).To(Equal(trusted))
		settled()
	})

	It("isn't put back for a domain that left, and its namespace stays with a word", func() {
		owned("")
		app.Spec.Domains = app.Spec.Domains[1:]
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		settle(Succeed())
		var left []map[string]string
		for _, e := range events() {
			Expect(e.Action).NotTo(HaveSuffix("Gone"))
			if e.Action == reasonNamespaceRefused {
				left = append(left, e.Details)
			}
		}
		Expect(left).To(HaveLen(1))
		Expect(left[0]["left"]).To(ContainSubstring("It leaves it as it is, with all that is in it"))
		Expect(pay().DeletionTimestamp).To(BeNil())
		Expect(networkRulesOf(app).Foreign).To(BeEmpty())
		settled()
	})
})

// withoutOwner is a cache in which this namespace has lost its owner.
type withoutOwner struct {
	client.Client
	name string
}

func (c withoutOwner) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := c.Client.Get(ctx, key, obj, opts...)
	if ns, ok := obj.(*corev1.Namespace); ok && ns.Name == c.name {
		delete(ns.Annotations, ownership.Annotation)
	}
	return err
}

func (c withoutOwner) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := c.Client.List(ctx, list, opts...)
	if namespaces, ok := list.(*corev1.NamespaceList); ok {
		for i := range namespaces.Items {
			if namespaces.Items[i].Name == c.name {
				delete(namespaces.Items[i].Annotations, ownership.Annotation)
			}
		}
	}
	return err
}

// staleNamespace is a cache that has old for the namespace with its name.
type staleNamespace struct {
	client.Client
	old *corev1.Namespace
}

func (c staleNamespace) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if ns, ok := obj.(*corev1.Namespace); ok && key.Name == c.old.Name {
		c.old.DeepCopyInto(ns)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c staleNamespace) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := c.Client.List(ctx, list, opts...)
	if namespaces, ok := list.(*corev1.NamespaceList); ok {
		for i := range namespaces.Items {
			if namespaces.Items[i].Name == c.old.Name {
				c.old.DeepCopyInto(&namespaces.Items[i])
			}
		}
	}
	return err
}
