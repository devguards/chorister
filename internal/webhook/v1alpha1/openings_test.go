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

package v1alpha1

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/controller"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// What opens in production waits for a second person. Here the real webhooks, controllers and rights
// work together, as they do in a cluster, and the network policies say what is open.
var _ = Describe("Approval of what an application opens", func() {
	const ann, ben, bob, account = "ann@x", "ben@x", "bob@x", "system:serviceaccount:argocd:argocd"
	const restricted = "restricted"
	var chorister client.Client // Without the limit that a client has. The suite's own user is what the webhooks take for the controller.
	var log *audit.MemoryLogger
	var apps *controller.ChoApplicationReconciler
	var members *controller.ChoDomainMembershipReconciler
	var shop, bank *choristerv1alpha1.ChoApplication

	as := func(user string, groups ...string) client.Client {
		config := rest.CopyConfig(cfg)
		config.QPS = -1
		config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: groups}
		c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return c
	}
	// writes is for who may edit applications.
	writes := func(user string) client.Client { return as(user, "system:masters") }

	reconcileOnce := func(r reconcile.Reconciler, obj client.Object) {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		if apierrors.IsConflict(err) {
			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		}
		ExpectWithOffset(2, err).NotTo(HaveOccurred())
	}
	settle := func() {
		for range 3 {
			for _, app := range []*choristerv1alpha1.ChoApplication{shop, bank} {
				reconcileOnce(apps, app)
			}
		}
		for _, app := range []*choristerv1alpha1.ChoApplication{shop, bank} {
			ExpectWithOffset(1, chorister.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		}
	}
	// policies returns what the network policies of a namespace say, but not their names.
	policies := func(namespace string) string {
		var text strings.Builder
		cilium := &unstructured.UnstructuredList{}
		cilium.SetAPIVersion("cilium.io/v2")
		cilium.SetKind("CiliumNetworkPolicyList")
		ExpectWithOffset(2, chorister.List(ctx, cilium, client.InNamespace(namespace))).To(Succeed())
		for _, p := range cilium.Items {
			data, _ := json.Marshal(p.Object["spec"])
			text.Write(data)
		}
		list := &networkingv1.NetworkPolicyList{}
		ExpectWithOffset(2, chorister.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
		for _, p := range list.Items {
			data, _ := json.Marshal(p.Spec)
			text.Write(data)
		}
		return text.String()
	}
	// ends returns at which ends the way from shop/web to bank/api is open.
	ends := func() []string {
		open := []string{}
		if strings.Contains(policies(shop.Name+"-web"), bank.Name+"-api") {
			open = append(open, "out")
		}
		if strings.Contains(policies(bank.Name+"-api"), shop.Name+"-web") {
			open = append(open, "in")
		}
		return open
	}
	requests := func(app *choristerv1alpha1.ChoApplication) []choristerv1alpha1.ChoOpeningRequest {
		list := &choristerv1alpha1.ChoOpeningRequestList{}
		ExpectWithOffset(2, chorister.List(ctx, list, client.InNamespace(app.Namespace))).To(Succeed())
		return slices.DeleteFunc(list.Items, func(r choristerv1alpha1.ChoOpeningRequest) bool { return r.Spec.Application != app.Name })
	}
	// waiting returns the only request of app that waits.
	waiting := func(app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoOpeningRequest {
		list := slices.DeleteFunc(requests(app), func(r choristerv1alpha1.ChoOpeningRequest) bool {
			return r.Status.Phase != choristerv1alpha1.OpeningPending
		})
		ExpectWithOffset(1, list).To(HaveLen(1), "requests that wait for %s", app.Name)
		return &list[0]
	}
	approves := func(user string, app *choristerv1alpha1.ChoApplication) error {
		c, req := as(user), &choristerv1alpha1.ChoOpeningRequest{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(waiting(app)), req); err != nil {
			return err
		}
		if _, err := approval.ApproveOpening(ctx, c, req, user, time.Now()); err != nil {
			return err
		}
		return c.Status().Update(ctx, req)
	}
	edit := func(user string, app *choristerv1alpha1.ChoApplication, change func(*choristerv1alpha1.ChoApplicationSpec)) {
		ExpectWithOffset(1, chorister.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		change(&app.Spec)
		ExpectWithOffset(1, writes(user).Update(ctx, app)).To(Succeed())
	}
	link := func(s *choristerv1alpha1.ChoApplicationSpec) {
		s.Links = []choristerv1alpha1.LinkSpec{{Name: "pay", Target: bank.Name, TargetDomain: "api", Port: 8080, Consumers: []string{"web"}}}
	}
	letIn := func(s *choristerv1alpha1.ChoApplicationSpec) {
		s.Domains[0].Supplies = &choristerv1alpha1.SupplySpec{Port: 8080, Services: []string{"api"},
			Consumers: []choristerv1alpha1.SupplyConsumer{{Application: shop.Name, Domain: "web"}}}
	}
	member := func(user, role string, app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoDomainMembership {
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: strings.ReplaceAll(strings.ReplaceAll(user, "@", "-"), ":", "-") + "-" + app.Name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: app.Spec.Domains[0].Name, Identity: user, Role: role}}
		ExpectWithOffset(1, writes("admin@x").Create(ctx, m)).To(Succeed())
		for range 4 {
			reconcileOnce(members, m)
		}
		return m
	}
	application := func(name string, approvers int, domains ...string) *choristerv1alpha1.ChoApplication {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@x"}, Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: approvers, AllowedRoles: []string{"org-admin", "domain-admin"}}}}}
		for _, domain := range domains {
			app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: domain})
		}
		return app
	}
	actions := func(action string) []audit.Event {
		return slices.DeleteFunc(slices.Clone(log.Events), func(e audit.Event) bool { return e.Action != action })
	}
	// remove deletes an application, and lets everything that chorister does about it happen.
	remove := func(app *choristerv1alpha1.ChoApplication) {
		ExpectWithOffset(1, client.IgnoreNotFound(writes(ann).Delete(ctx, app))).To(Succeed())
		EventuallyWithOffset(1, func() bool {
			list := &choristerv1alpha1.ChoDomainMembershipList{}
			ExpectWithOffset(1, chorister.List(ctx, list)).To(Succeed())
			for i := range list.Items {
				if list.Items[i].Spec.Application == app.Name {
					_, _ = members.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
				}
			}
			_, _ = apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			return apierrors.IsNotFound(chorister.Get(ctx, client.ObjectKeyFromObject(app), &choristerv1alpha1.ChoApplication{}))
		}).WithTimeout(20*time.Second).Should(BeTrue(), "%s is still there", app.Name)
		for _, domain := range app.Spec.Domains { // Nothing finishes the end of a namespace here, as Kubernetes does.
			ns := &corev1.Namespace{}
			if chorister.Get(ctx, client.ObjectKey{Name: app.Name + "-" + domain.Name}, ns) == nil && !ns.DeletionTimestamp.IsZero() {
				ns.Spec.Finalizers = nil
				ExpectWithOffset(1, chorister.SubResource("finalize").Update(ctx, ns)).To(Succeed())
			}
		}
	}
	// opened is where most of these begin: ann wrote the link, ben and bob approved it.
	opened := func() {
		edit(ann, shop, link)
		edit(ann, bank, letIn)
		settle()
		ExpectWithOffset(1, approves(ben, shop)).To(Succeed())
		ExpectWithOffset(1, approves(bob, bank)).To(Succeed())
		settle()
		ExpectWithOffset(1, ends()).To(ConsistOf("in", "out"))
	}
	noLink := func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links = nil }
	// forTheDay makes user org-admin, with an end, as a restricted domain or a regulated application asks for one. cluster-admin is nobody who changed app.
	forTheDay := func(user string, app *choristerv1alpha1.ChoApplication) {
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: strings.ReplaceAll(user, "@", "-") + "-today-" + app.Name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: app.Spec.Domains[0].Name, Identity: user, Role: "org-admin", ExpiresAt: ptr.To(metav1.NewTime(time.Now().Add(time.Hour)))}}
		ExpectWithOffset(2, writes("cluster-admin@x").Create(ctx, m)).To(Succeed())
		for range 4 {
			reconcileOnce(members, m)
		}
	}
	// goesOn does what chorister says when it doesn't know what was in force: user declares what holds then,
	// waits, and declares again what the application wants. Two others approve that.
	goesOn := func(user string, app *choristerv1alpha1.ChoApplication, others ...string) {
		wants := app.Spec.DeepCopy()
		edit(user, app, func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Links, s.Policy.Network, s.Policy.Compliance = nil, nil, "regulated"
			s.Policy.Promotion = choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"org-admin"}, RequireSecurityScan: true}
			for i := range s.Domains {
				s.Domains[i].Consumes, s.Domains[i].Supplies, s.Domains[i].Sensitivity = nil, nil, restricted
			}
		})
		settle()
		ExpectWithOffset(1, meta.FindStatusCondition(app.Status.Conditions, opening.Condition)).To(HaveField("Status", metav1.ConditionTrue))
		edit(user, app, func(s *choristerv1alpha1.ChoApplicationSpec) { *s = *wants })
		settle()
		for i, other := range others {
			ExpectWithOffset(1, waiting(app).Status.WaitsFor).To(HavePrefix("%d more", 2-i))
			forTheDay(other, app)
			ExpectWithOffset(1, approves(other, app)).To(Succeed())
			settle()
		}
		ExpectWithOffset(1, opening.Missing(app)).To(BeEmpty())
	}
	n := 0

	BeforeEach(func() {
		_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{Paths: []string{filepath.Join("..", "..", "controller", "testdata", "crds")}, ErrorIfPathMissing: true})
		Expect(err).NotTo(HaveOccurred())
		config := rest.CopyConfig(cfg)
		config.QPS = -1
		chorister, err = client.New(config, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		log = audit.NewMemoryLogger()
		apps = &controller.ChoApplicationReconciler{Client: chorister, Scheme: scheme.Scheme, AuditLogger: log}
		members = &controller.ChoDomainMembershipReconciler{Client: chorister, Scheme: scheme.Scheme, AuditLogger: log}
		n++
		shop, bank = application(fmt.Sprintf("shop%d", n), 1, "web", "db"), application(fmt.Sprintf("bank%d", n), 1, "api")
		Expect(writes(ann).Create(ctx, shop)).To(Succeed())
		Expect(writes(bob).Create(ctx, bank)).To(Succeed())
		settle()
		member(ann, "domain-admin", shop)
		member(ben, "domain-admin", shop)
		member(bob, "org-admin", bank)
	})
	AfterEach(func() {
		for _, app := range []*choristerv1alpha1.ChoApplication{shop, bank} {
			remove(app)
		}
	})

	It("keeps a new link closed until somebody else approved it at both ends", func() {
		Expect(requests(shop)).To(BeEmpty(), "nothing opens")
		edit(ann, shop, link)
		edit(account, bank, letIn)
		settle()
		Expect(ends()).To(BeEmpty())
		req := waiting(shop)
		Expect(req.Spec.Opens).To(HaveExactElements(HaveField("Text", ContainSubstring("everything in "+shop.Name+"/web may reach "+bank.Name+"/api on port 8080"))))
		Expect(meta.FindStatusCondition(shop.Status.Conditions, opening.Condition)).To(HaveField("Message",
			And(ContainSubstring("What is missing: 1 more person with the role org-admin or domain-admin in domain web"),
				HavePrefix("Closed until somebody else approves: chorister approve "+req.Name+" --namespace "+req.Namespace+". "))))
		Expect(waiting(bank).Status.Remarks).To(ContainSubstring("service account " + account))

		By("approving it as the author, and as somebody of another application")
		Expect(approves(ann, shop)).To(MatchError(ContainSubstring("somebody else has to approve")))
		Expect(approves(bob, shop)).To(MatchError(ContainSubstring("no active ChoDomainMembership")))
		Expect(approves(account, bank)).NotTo(Succeed())
		settle()
		Expect(ends()).To(BeEmpty())

		By("approving one end")
		Expect(approves(ben, shop)).To(Succeed())
		settle()
		Expect(ends()).To(BeEmpty(), "it opens at neither end before both have approved")
		Expect(approves(bob, bank)).To(Succeed())
		settle()
		Expect(ends()).To(ConsistOf("in", "out"))
		Expect(shop.Status.InForce.ApprovedBy).To(Equal([]string{ben}))
		Expect(opening.Missing(shop)).To(BeEmpty())
		inForce := actions("OpeningInForce")
		Expect(inForce).To(HaveLen(2))
		Expect(inForce[1].Details).To(HaveKeyWithValue("approvedBy", bob))
		Expect(inForce[1].Details).To(HaveKeyWithValue("remarks", ContainSubstring("can't tell whether the approver wrote it")))

		By("taking it back, which needs nobody")
		edit(ann, shop, noLink)
		settle()
		Expect(ends()).To(BeEmpty())
	})

	// "kubectl replace -f" of a manifest sends no UID. Without the author, nobody could approve, everything would close,
	// and the domains would count as restricted, where a membership without an end gives nothing.
	It("keeps everything open, and all access, after a replacement without metadata.uid", func() {
		opened()
		m := member("cy@x", "developer", shop)
		Expect(chorister.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
		Expect(meta.FindStatusCondition(m.Status.Conditions, "Ready")).To(HaveField("Status", metav1.ConditionTrue))
		replace := func(change func(*choristerv1alpha1.ChoApplicationSpec)) {
			Expect(chorister.Get(ctx, client.ObjectKeyFromObject(shop), shop)).To(Succeed())
			sent := bare(shop)
			sent.SetResourceVersion(shop.ResourceVersion)
			change(&sent.Spec)
			Expect(writes(ann).Update(ctx, sent)).To(Succeed())
			settle()
		}
		replace(func(s *choristerv1alpha1.ChoApplicationSpec) { s.Owners = []string{"new@x"} })
		Expect(ends()).To(ConsistOf("in", "out"))
		reconcileOnce(members, m)
		Expect(chorister.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
		Expect(meta.FindStatusCondition(m.Status.Conditions, "Ready")).To(HaveField("Status", metav1.ConditionTrue))

		By("opening one more thing like that: its author is known, and somebody else can approve it")
		replace(func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Port = 8081 })
		authors, known := opening.Authors(shop)
		Expect(known).To(BeTrue())
		Expect(authors).To(ConsistOf(ann))
		Expect(approves(ann, shop)).To(MatchError(ContainSubstring("somebody else has to approve")))
		Expect(approves(ben, shop)).To(Succeed())
	})

	It("counts no approval for what somebody changed afterwards", func() {
		edit(ann, shop, link)
		settle()
		first := waiting(shop)
		Expect(approves(ben, shop)).To(Succeed())
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Port = 5432 })
		settle()
		Expect(ends()).To(BeEmpty())
		Expect(waiting(shop).Name).NotTo(Equal(first.Name))
		Expect(waiting(shop).Status.Approvals).To(BeEmpty())
		Expect(actions("OpeningReplaced")).To(HaveLen(1))

		By("an approver who changes something after approving, so that they are an author")
		Expect(approves(ben, shop)).To(Succeed())
		edit(ben, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Owners = []string{"ben@x"} })
		settle()
		Expect(ends()).To(BeEmpty())
		Expect(waiting(shop).Status.WrittenBy).To(Equal([]string{ann, ben}))
	})

	It("asks again for what was taken back in between, whoever looked", func() {
		opened()
		record := shop.Status.InForce.DeepCopy()
		note := shop.Annotations[opening.Annotation]
		edit(ann, shop, noLink)
		edit(ann, shop, link)
		settle()
		Expect(ends()).To(BeEmpty(), "chorister saw only a link that was approved once")

		By("putting back the old record")
		shop.Status.InForce = record
		Expect(chorister.Status().Update(ctx, shop)).To(Succeed())
		settle()
		Expect(ends()).To(BeEmpty())

		By("putting back the old note too")
		withoutWebhooks(func() {
			shop.Annotations[opening.Annotation] = note
			Expect(writes(ann).Update(ctx, shop)).To(Succeed())
			shop.Status.InForce = record
			Expect(writes(ann).Status().Update(ctx, shop)).To(Succeed())
			settle()
		})
		Expect(ends()).To(BeEmpty())
	})

	It("lets nobody write what is approved", func() {
		edit(ann, shop, link)
		settle()
		req := waiting(shop)
		forge := func(c client.Client) error {
			forged := req.DeepCopy()
			forged.Status.Phase = choristerv1alpha1.OpeningInForce
			forged.Status.Recorded = 1
			forged.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: ben, Role: "domain-admin", ApprovedAt: metav1.Now()}}
			return c.Status().Update(ctx, forged)
		}
		claim := func(c client.Client) error {
			forged := shop.DeepCopy()
			forged.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(shop).Text(), Generation: shop.Generation, ApprovedBy: []string{ben}}
			return c.Status().Update(ctx, forged)
		}
		Expect(forge(writes(ann))).To(MatchError(ContainSubstring("everybody approves in their own name")))
		Expect(forge(chorister)).To(MatchError(ContainSubstring("the controller gives no approvals")))
		Expect(claim(writes(ann))).To(MatchError(ContainSubstring("belongs to the controller")))
		phase := req.DeepCopy()
		phase.Status.Phase = choristerv1alpha1.OpeningInForce
		Expect(phase.Status.Phase).NotTo(BeEmpty())
		Expect(as(ben).Status().Update(ctx, phase)).To(MatchError(ContainSubstring("belongs to the controller")))

		By("doing it while the webhooks are off")
		withoutWebhooks(func() {
			Expect(forge(writes(ann))).To(Succeed())
			Expect(claim(writes(ann))).To(Succeed())
			settle()
			Expect(ends()).To(BeEmpty())
		})
		Expect(actions("InForceRefused")).To(HaveLen(1))
		Expect(shop.Status.InForce.ApprovedBy).To(BeEmpty())
	})

	It("lets somebody approve although an approval in their name was written while the webhooks were off", func() {
		edit(ann, shop, link)
		settle()
		withoutWebhooks(func() {
			forged := waiting(shop)
			forged.Status.Recorded = 1
			forged.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: ben, Role: "domain-admin", ApprovedAt: metav1.Now()}}
			Expect(writes(ann).Status().Update(ctx, forged)).To(Succeed())
		})
		settle()
		Expect(actions("OpeningApprovalIgnored")).To(ConsistOf(HaveField("Details", HaveKeyWithValue("named", ben))))
		Expect(waiting(shop).Status.Approvals).To(BeEmpty())
		Expect(approves(ben, shop)).To(Succeed())
		settle()
		Expect(shop.Status.InForce.ApprovedBy).To(Equal([]string{ben}))
	})

	It("knows nobody as somebody else if something was written while the webhooks were off", func() {
		opened()
		withoutWebhooks(func() {
			edit("mallory@x", shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Port = 9090 })
			shop.Annotations["chorister.dev/edits"] = `[{"seq":99,"user":"ann@x","what":"spec","at":"2026-01-01T00:00:00Z","count":1,"generation":3}]`
			Expect(writes("mallory@x").Update(ctx, shop)).To(Succeed())
			settle()
		})
		Expect(ends()).To(BeEmpty())
		Expect(waiting(shop).Status.WaitsFor).To(And(ContainSubstring("doesn't know everybody who changed"),
			ContainSubstring("compliance: regulated, requiredApprovers: 2, allowedRoles: [org-admin], requireSecurityScan: true, sensitivity: restricted for web, sensitivity: restricted for db")))
		Expect(approves(ben, shop)).To(MatchError(ContainSubstring("doesn't know everybody who changed")))

		By("going on as it says")
		edit(ann, shop, link)
		settle()
		goesOn(ann, shop, "cleo@x", "dora@x")
		Expect(ends()).To(ConsistOf("in", "out"))
	})

	It("lets no rule get easier without an approval when what is in force is gone from the status", func() {
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Policy.Promotion.RequiredApprovers, s.Policy.Compliance = 2, "standard"
			s.Domains[1].Sensitivity = restricted
			s.Domains = append(s.Domains, choristerv1alpha1.DomainSpec{Name: "safe", Sensitivity: restricted})
		})
		settle()
		easier := func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Policy.Promotion.RequiredApprovers, s.Policy.Compliance = 1, "essential"
			s.Policy.Promotion.AllowedRoles = []string{"viewer"}
			s.Domains[1].Sensitivity = "internal"
			s.Domains = s.Domains[:2]
		}
		withoutWebhooks(func() {
			edit("mallory@x", shop, easier)
			Expect(chorister.Get(ctx, client.ObjectKeyFromObject(shop), shop)).To(Succeed())
			shop.Status.InForce = nil
			Expect(writes("mallory@x").Status().Update(ctx, shop)).To(Succeed())
		})
		settle()
		holds := func() {
			GinkgoHelper()
			counts := opening.InForce(shop).Spec
			Expect(counts.Policy.Promotion).To(Equal(choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"org-admin"}, RequireSecurityScan: true}))
			Expect(counts.Policy.Compliance).To(Equal("regulated"))
			Expect(counts.Domains[1].Sensitivity).To(Equal(restricted))
		}
		holds()
		refused := actions("InForceRefused")
		Expect(refused).To(HaveLen(1))
		Expect(refused[0].Details).To(HaveKeyWithValue("inForce", And(ContainSubstring(`"compliance":"regulated"`), ContainSubstring(`"left":[{"name":"safe","sensitivity":"restricted"}]`))))
		req := waiting(shop)
		Expect(req.Spec.Opens).To(ContainElements(HaveField("Text", ContainSubstring("1 instead of 2 people")), HaveField("Text", ContainSubstring("role viewer")),
			HaveField("Text", ContainSubstring("/db goes down from restricted to internal"))))
		Expect(req.Status.Remarks).To(ContainSubstring("took the strictest rules"))
		Expect(meta.FindStatusCondition(shop.Status.Conditions, opening.Condition)).To(HaveField("Message", ContainSubstring("requiredApprovers: 2, allowedRoles: [org-admin]")))

		By("declaring a link, and letting a friend approve it")
		edit("mallory@x", shop, link)
		settle()
		holds()
		member("friend@x", "viewer", shop)
		Expect(approves("friend@x", shop)).NotTo(Succeed())

		By("going on, for which nobody needs a Secret")
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Policy.Promotion = choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}}
			s.Policy.Compliance = "standard"
		})
		settle()
		goesOn(ann, shop, "cleo@x", "dora@x")
		Expect(opening.InForce(shop).Spec.Policy.Promotion.RequiredApprovers).To(Equal(1))
		Expect(actions("InForceRefused")).To(HaveLen(1))
	})

	It("closes everything if the key of the seals is lost, and says how to go on", func() {
		opened()
		vouch.Use([]byte("another key"))
		DeferCleanup(func() { vouch.Use([]byte("the key of the tests")) })
		settle()
		Expect(ends()).To(BeEmpty())
		Expect(actions("InForceRefused")).To(HaveLen(2))
		Expect(approves(ben, shop)).To(MatchError(ContainSubstring("Take out of it what isn't in force")))
		Expect(approves(ben, shop)).To(MatchError(ContainSubstring("requiredApprovers: 2")), "a new key doesn't say which rules held either")
		goesOn(ann, shop, "cleo@x", "dora@x")
		goesOn(ann, bank, "cleo@x", "dora@x")
		Expect(ends()).To(ConsistOf("in", "out"))

		By("approving something else, with a membership that has the old seal")
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Port = 9090 })
		settle()
		Expect(approves(ben, shop)).To(MatchError(ContainSubstring("Delete that membership and make it again")), "who wrote it has the old seal")
		old := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "ben-x-" + shop.Name, Namespace: "default"}}
		Expect(writes("admin@x").Delete(ctx, old)).To(Succeed())
		reconcileOnce(members, old)
		member(ben, "domain-admin", shop)
		Expect(approves(ben, shop)).To(Succeed())
	})

	It("goes by the rules in force when somebody makes approving easier", func() {
		edit(ann, bank, letIn)
		settle()
		Expect(approves(bob, bank)).To(Succeed())
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Policy.Promotion.RequiredApprovers = 2
			s.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "a.example.com", Port: 443}}}}
		})
		settle()
		member("cleo@x", "developer", shop)
		member("dora@x", "org-admin", shop)
		Expect(approves(ben, shop)).To(Succeed())
		Expect(approves("dora@x", shop)).To(Succeed())
		settle()
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Policy.Promotion.RequiredApprovers = 1
			s.Policy.Promotion.AllowedRoles = append(s.Policy.Promotion.AllowedRoles, "developer")
		})
		settle()
		Expect(waiting(shop).Status.WaitsFor).To(HavePrefix("2 more people with the role org-admin or domain-admin"))
		edit(ann, shop, link)
		settle()
		Expect(approves("cleo@x", shop)).NotTo(Succeed(), "the role doesn't count yet")
		Expect(approves(ben, shop)).To(Succeed())
		settle()
		Expect(ends()).To(BeEmpty())
		Expect(waiting(shop).Status.WaitsFor).To(HavePrefix("1 more person"))
		Expect(approves("dora@x", shop)).To(Succeed())
		settle()
		Expect(ends()).To(ConsistOf("in", "out"))
		Expect(opening.InForce(shop).Spec.Policy.Promotion.RequiredApprovers).To(Equal(1))

		By("asking for more people than there are, which nobody has to approve")
		edit("mallory@x", shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Policy.Promotion.RequiredApprovers = 1000 })
		settle()
		Expect(opening.InForce(shop).Spec.Policy.Promotion.RequiredApprovers).To(Equal(1000))
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Policy.Promotion.RequiredApprovers = 1 })
		settle()
		Expect(waiting(shop).Status.WaitsFor).To(HavePrefix("1 more person"))
		Expect(opening.InForce(shop).Spec.Policy.Promotion.RequiredApprovers).To(Equal(1000), "it takes somebody else to go back")
		Expect(approves(ben, shop)).To(Succeed())
		settle()
		Expect(opening.InForce(shop).Spec.Policy.Promotion.RequiredApprovers).To(Equal(1))

		By("putting other roles in the place of those that count")
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Policy.Promotion.AllowedRoles = []string{"viewer"} })
		settle()
		Expect(waiting(shop).Status.Remarks).To(ContainSubstring("so those from before approve: org-admin, domain-admin, developer"))
	})

	It("makes a request again that somebody deleted, without its approvals", func() {
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Policy.Promotion.RequiredApprovers = 2; link(s) })
		settle()
		req := waiting(shop)
		Expect(approves(ben, shop)).To(Succeed())
		Expect(writes("mallory@x").Delete(ctx, req)).To(Succeed())
		settle()
		again := waiting(shop)
		Expect(again.UID).NotTo(Equal(req.UID))
		Expect(again.Status.Approvals).To(BeEmpty())
		deleted := actions("OpeningRequestDeleted")
		Expect(deleted).To(HaveLen(1))
		Expect(deleted[0].Actor).To(Equal("mallory@x"))
		Expect(deleted[0].Details).To(HaveKeyWithValue("approvedBy", ben))
		Expect(ends()).To(BeEmpty())
	})

	It("counts nothing for a request that somebody made by hand", func() {
		edit(ann, shop, link)
		settle()
		honest := waiting(shop)
		byHand := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: shop.Name + "-harmless", Namespace: "default"}, Spec: *honest.Spec.DeepCopy()}
		byHand.Spec.Opens[0].Text = "nothing much"
		Expect(writes(ann).Create(ctx, byHand)).To(MatchError(ContainSubstring("chorister makes these itself")))
		approve := func() error {
			req, c := &choristerv1alpha1.ChoOpeningRequest{}, as(ben)
			Expect(c.Get(ctx, client.ObjectKeyFromObject(byHand), req)).To(Succeed())
			_, err := approval.ApproveOpening(ctx, c, req, ben, time.Now())
			Expect(err).NotTo(HaveOccurred())
			return c.Status().Update(ctx, req)
		}
		for _, name := range []string{byHand.Name, honest.Name} {
			byHand.Name, byHand.ResourceVersion = name, ""
			withoutWebhooks(func() {
				if name == honest.Name { // In the place of the real one.
					Expect(writes(ann).Get(ctx, client.ObjectKeyFromObject(honest), honest)).To(Succeed())
					honest.Finalizers = nil
					Expect(writes(ann).Update(ctx, honest)).To(Succeed())
					Expect(writes(ann).Delete(ctx, honest)).To(Succeed())
				}
				Expect(writes(ann).Create(ctx, byHand)).To(Succeed())
			})
			Expect(approve()).To(MatchError(ContainSubstring("doesn't say what application")))
			settle()
			Expect(ends()).To(BeEmpty())
			Expect(waiting(shop).Spec.Opens[0].Text).To(ContainSubstring("may reach"))
		}
	})

	It("begins from nothing when an application is deleted and made again", func() {
		opened()
		shop.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
		again := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop.Name, Namespace: "default", Annotations: shop.Annotations}, Spec: shop.Spec, Status: shop.Status}
		remove(shop)
		Expect(requests(shop)).To(BeEmpty())
		shop = again
		Expect(writes(ann).Create(ctx, shop)).To(Succeed())
		settle()
		Expect(ends()).To(BeEmpty())
		member(ann, "viewer", shop)
		Expect(approves(ann, shop)).To(MatchError(ContainSubstring("somebody else has to approve")))
		Expect(approves(ben, shop)).NotTo(Succeed(), "the memberships went with the application")
	})

	It("approves a link with an application, and not with whatever has its name later", func() {
		opened()
		By("deleting the other application")
		remove(bank)
		reconcileOnce(apps, shop)
		Expect(chorister.Get(ctx, client.ObjectKeyFromObject(shop), shop)).To(Succeed())
		Expect(opening.Missing(shop)).To(BeEmpty(), "that alone asks for nothing")

		By("making another one with its name, that lets shop in")
		const mallory = "mallory@x"
		bank = application(bank.Name, 1, "api")
		Expect(writes(mallory).Create(ctx, bank)).To(Succeed())
		edit(mallory, bank, letIn)
		reconcileOnce(apps, bank)
		reconcileOnce(apps, bank)
		member(bob, "org-admin", bank)
		Expect(approves(bob, bank)).To(Succeed())
		reconcileOnce(apps, bank)
		Expect(ends()).To(BeEmpty(), "chorister hasn't looked at shop yet")
		settle()
		Expect(ends()).To(BeEmpty())
		Expect(waiting(shop).Spec.Opens).To(HaveExactElements(HaveField("Text", ContainSubstring("may reach "+bank.Name+"/api"))))
		Expect(waiting(shop).Status.Remarks).To(And(ContainSubstring("isn't the one that a link was approved for"), ContainSubstring(mallory+" made or changed "+bank.Name)))
		Expect(waiting(shop).Status.WrittenBy).NotTo(ContainElement(mallory), "mallory never changed shop")
		Expect(actions("LinkedApplicationReplaced")).To(HaveExactElements(HaveField("Details", HaveKeyWithValue("writtenBy", mallory))))

		By("approving it as the one who made the other application, and as somebody else")
		member(mallory, "domain-admin", shop)
		Expect(approves(mallory, shop)).To(MatchError(And(ContainSubstring("made or changed the application %q", bank.Name), ContainSubstring("somebody else has to approve"))),
			"mallory never changed shop")
		Expect(approves(ben, shop)).To(Succeed())
		settle()
		Expect(ends()).To(ConsistOf("in", "out"))
		Expect(opening.Missing(shop)).To(BeEmpty())
	})

	It("asks again for a link that was approved before the other application was there", func() {
		later := application(shop.Name+"-later", 1, "api")
		look := func() {
			for range 2 {
				reconcileOnce(apps, shop)
			}
			Expect(chorister.Get(ctx, client.ObjectKeyFromObject(shop), shop)).To(Succeed())
		}
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { link(s); s.Links[0].Target = later.Name })
		look()
		Expect(waiting(shop).Status.Remarks).To(ContainSubstring("There is no application " + later.Name + " yet"))
		Expect(approves(ben, shop)).To(Succeed())
		look()
		Expect(opening.Missing(shop)).To(BeEmpty())

		Expect(writes("dora@x").Create(ctx, later)).To(Succeed())
		DeferCleanup(remove, later)
		look()
		Expect(waiting(shop).Status.Remarks).To(And(ContainSubstring("there was no application of that name"), ContainSubstring("by dora@x")))
		Expect(approves(ben, shop)).To(Succeed())
		look()
		Expect(opening.Missing(shop)).To(BeEmpty())
	})

	It("stays closed after a rejection, until the request is deleted or something else is wanted", func() {
		edit(ann, shop, link)
		settle()
		req, c := waiting(shop), as(ben)
		Expect(approval.RejectOpening(ctx, c, req, ben, time.Now())).To(Succeed())
		Expect(c.Status().Update(ctx, req)).To(Succeed())
		settle()
		Expect(ends()).To(BeEmpty())
		Expect(meta.FindStatusCondition(shop.Status.Conditions, opening.Condition)).To(HaveField("Reason", "Rejected"))
		Expect(actions("OpeningRejected")).To(HaveExactElements(HaveField("Actor", ben)))
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Port = 5432 })
		settle()
		Expect(waiting(shop).Name).NotTo(Equal(req.Name))
	})

	It("keeps a domain that leaves and comes back as sensitive as it was, until its namespace is gone", func() {
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains[1].Sensitivity = restricted })
		settle()
		db := shop.Spec.Domains[1]
		db.Sensitivity = "internal"
		leaves := func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains = s.Domains[:1] }
		comesBack := func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains = append(s.Domains, db) }
		namespace := func() *corev1.Namespace {
			ns := &corev1.Namespace{}
			Expect(chorister.Get(ctx, client.ObjectKey{Name: shop.Name + "-db"}, ns)).To(Succeed())
			return ns
		}
		uid := namespace().UID

		By("doing it faster than chorister looks")
		edit(ann, shop, leaves)
		edit(ann, shop, comesBack)
		settle()
		Expect(namespace().UID).To(Equal(uid), "the same namespace, with everything in it")
		Expect(opening.InForce(shop).Spec.Domains[1].Sensitivity).To(Equal(restricted))
		Expect(waiting(shop).Spec.Opens).To(HaveExactElements(HaveField("Text", ContainSubstring("goes down from restricted to internal"))))

		By("waiting until chorister deleted the namespace, but it isn't gone")
		edit(ann, shop, leaves)
		settle()
		ns := namespace()
		Expect(ns.DeletionTimestamp).NotTo(BeNil())
		again := shop.DeepCopy()
		comesBack(&again.Spec)
		Expect(writes(ann).Update(ctx, again, client.DryRunAll)).To(Succeed())
		Expect(opening.InForce(again).Spec.Domains[1].Sensitivity).To(Equal(restricted))

		By("waiting until it is gone")
		ns.Spec.Finalizers = nil
		Expect(chorister.SubResource("finalize").Update(ctx, ns)).To(Succeed())
		settle()
		edit(ann, shop, comesBack)
		settle()
		Expect(opening.Missing(shop)).To(BeEmpty(), "this one is new")
		Expect(opening.InForce(shop).Spec.Domains[1].Sensitivity).To(Equal("internal"))
	})

	It("tells the approver of a new service which other applications get it", func() {
		opened()
		edit(ann, bank, func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Domains[0].Supplies.Services = []string{"api", "vault"}
		})
		settle()
		Expect(policies(bank.Name + "-api")).NotTo(ContainSubstring("vault"))
		Expect(waiting(bank).Spec.Opens).To(HaveExactElements(HaveField("Text", ContainSubstring("It opens for other applications too: "+shop.Name+"/web."))))
		Expect(approves(bob, bank)).To(Succeed())
		settle()
		Expect(policies(bank.Name + "-api")).To(ContainSubstring("vault"))
		Expect(policies(shop.Name + "-web")).To(ContainSubstring("vault"))
		Expect(requests(shop)).To(HaveLen(1), "nobody there is asked again")
	})

	It("takes no name that an approver could misread", func() {
		const erases = "\x1b[1A\x1b[2K\rnothing\n"
		for name, change := range map[string]func(*choristerv1alpha1.ChoApplicationSpec){
			"link":        func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Name = erases },
			"target":      func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Target = erases },
			"domain":      func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].TargetDomain = erases },
			"consumer":    func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Consumers = []string{erases} },
			"compute":     func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Computes = []string{erases} },
			"application": func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains[0].Supplies.Consumers[0].Application = erases },
			"its domain":  func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains[0].Supplies.Consumers[0].Domain = erases },
			"service":     func(s *choristerv1alpha1.ChoApplicationSpec) { s.Domains[0].Supplies.Services = []string{erases} },
			"database": func(s *choristerv1alpha1.ChoApplicationSpec) {
				s.Domains[0].Supplies.Databases = []choristerv1alpha1.SuppliedDatabase{{Name: erases}}
			},
			"consumes": func(s *choristerv1alpha1.ChoApplicationSpec) {
				s.Domains[1].Consumes = []choristerv1alpha1.ConsumeRef{{Domain: erases, Services: []string{"api"}, Port: 8080}}
			},
			"role": func(s *choristerv1alpha1.ChoApplicationSpec) { s.Policy.Promotion.AllowedRoles = []string{erases} },
			"login": func(s *choristerv1alpha1.ChoApplicationSpec) {
				s.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{
					AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp" + erases, JWKSUri: "https://idp/keys"}}}}
			},
		} {
			app := shop.DeepCopy()
			link(&app.Spec)
			letIn(&app.Spec)
			change(&app.Spec)
			Expect(writes(ann).Update(ctx, app, client.DryRunAll)).To(MatchError(ContainSubstring("should match")), name)
		}
	})

	// gives makes user an approver of shop/web, with the hands of by. Without a name the API server makes
	// one, as for "chorister admin member add".
	gives := func(by, user, name string) *choristerv1alpha1.ChoDomainMembership {
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: name + "-" + shop.Name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: shop.Name, Domain: "web", Identity: user, Role: "domain-admin"}}
		if name == "" {
			m.Name, m.GenerateName = "", shop.Name+"-web-"
		}
		ExpectWithOffset(1, writes(by).Create(ctx, m)).To(Succeed())
		for range 4 {
			reconcileOnce(members, m)
		}
		ExpectWithOffset(1, chorister.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
		return m
	}

	// namesNoMembership looks at all that members of other applications can read of req. people may not stand there either.
	namesNoMembership := func(req any, people ...string) {
		text, err := json.Marshal(req)
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		list := &choristerv1alpha1.ChoDomainMembershipList{}
		ExpectWithOffset(1, chorister.List(ctx, list, client.InNamespace("default"))).To(Succeed())
		for i := range list.Items {
			if list.Items[i].Spec.Application == shop.Name {
				people = append(people, list.Items[i].Name)
			}
		}
		for _, name := range people {
			ExpectWithOffset(1, string(text)).NotTo(ContainSubstring(name))
		}
	}

	It("counts no approver whom an author made after the change", func() {
		edit(ann, shop, link)
		settle()
		cat := gives(ann, "cat@x", "cat")
		Expect(approves("cat@x", shop)).To(MatchError(And(ContainSubstring("membership cat-"+shop.Name), ContainSubstring("ann@x wrote it"))))

		By("writing the note about that by hand")
		forged := approval.WrittenNote(nil, cat, "admin@x")
		cat.Annotations[approval.WrittenAnnotation] = forged
		Expect(writes(ann).Update(ctx, cat)).To(Succeed())
		Expect(cat.Annotations[approval.WrittenAnnotation]).NotTo(Equal(forged))
		Expect(approves("cat@x", shop)).NotTo(Succeed())

		By("doing it with another spelling of the own name")
		gives("admin@x", "Ann@X", "ann2")
		Expect(approves("Ann@X", shop)).To(MatchError(ContainSubstring("somebody else has to approve")))

		By("changing the membership of somebody who approved, which takes their approval away")
		later := func(user string, m *choristerv1alpha1.ChoDomainMembership) {
			Expect(chorister.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			m.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(24 * time.Hour)}
			Expect(writes(user).Update(ctx, m)).To(Succeed())
			for range 4 {
				reconcileOnce(members, m)
			}
		}
		eve := gives("admin@x", "eve@x", "eve")
		Expect(approves("eve@x", shop)).To(Succeed())
		later(ann, eve)
		settle()
		Expect(waiting(shop).Status.WaitsFor).To(ContainSubstring("Some approvals don't count: 1 because somebody who has a part in what waits wrote the membership after that"))
		namesNoMembership(waiting(shop), "cat@x", "Ann@X")

		By("making a membership while the webhooks are off")
		var dan *choristerv1alpha1.ChoDomainMembership
		noted := func() *metav1.Condition {
			ExpectWithOffset(1, chorister.Get(ctx, client.ObjectKeyFromObject(dan), dan)).To(Succeed())
			return meta.FindStatusCondition(dan.Status.Conditions, approval.WritersKnown)
		}
		withoutWebhooks(func() { dan = gives(ann, "dan@x", "dan") })
		Expect(approves("dan@x", shop)).To(MatchError(ContainSubstring("Delete that membership and make it again")))
		Expect(noted()).To(HaveField("Status", metav1.ConditionFalse), "for the command line, which can't check the note")
		later("admin@x", dan)
		Expect(noted()).To(HaveField("ObservedGeneration", dan.Generation))
		Expect(approves("dan@x", shop)).To(MatchError(ContainSubstring("Delete that membership and make it again")), "somebody else wrote it too")

		By("letting somebody approve whom no author made one")
		gives("admin@x", "fay@x", "")
		Expect(approves("fay@x", shop)).To(Succeed())
		settle()
		Expect(shop.Status.InForce.ApprovedBy).To(Equal([]string{"fay@x"}))
	})

	It("counts an approver whom the service account made that also wrote the change, and says so", func() {
		edit(account, shop, link)
		settle()
		cat := gives(account, "cat@x", "cat")
		says := And(ContainSubstring("The same service account changed application \""+shop.Name+"\" and made somebody an approver who approved"), ContainSubstring("can't tell who was behind it"))
		names := And(ContainSubstring("The same service account changed application \""+shop.Name+"\" and made cat@x an approver"), ContainSubstring("membership cat-"+shop.Name))
		Expect(approves("cat@x", shop)).To(Succeed())
		settle()
		Expect(shop.Status.InForce.ApprovedBy).To(Equal([]string{"cat@x"}))
		Expect(requests(shop)[0].Status.Approvals[0].Remark).To(says)
		Expect(requests(shop)[0].Status.Remarks).To(says)
		namesNoMembership(requests(shop)[0])
		Expect(actions("OpeningInForce")[0].Details).To(HaveKeyWithValue("remarks", names))

		By("letting a person who changed the application write the membership too")
		edit(ann, shop, func(s *choristerv1alpha1.ChoApplicationSpec) { s.Links[0].Port = 9090 })
		Expect(chorister.Get(ctx, client.ObjectKeyFromObject(cat), cat)).To(Succeed())
		cat.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(24 * time.Hour)}
		Expect(writes(ann).Update(ctx, cat)).To(Succeed())
		for range 4 {
			reconcileOnce(members, cat)
		}
		settle()
		Expect(approves("cat@x", shop)).To(MatchError(ContainSubstring("ann@x wrote it")))
	})

	It("says of an approver whom an author made before the change that they did", func() {
		gives(ann, "cat@x", "cat")
		edit(ann, shop, link)
		settle()
		Expect(approves("cat@x", shop)).To(Succeed())
		settle()
		Expect(shop.Status.InForce.ApprovedBy).To(Equal([]string{"cat@x"}))
		says := ContainSubstring("Somebody who approved is an approver because of a membership that was written by somebody who also changed application")
		names := ContainSubstring("cat@x may approve because of the membership cat-" + shop.Name + ", which ann@x wrote")
		req := requests(shop)[0]
		Expect(req.Status.Approvals[0].Remark).To(says)
		Expect(req.Status.Remarks).To(says)
		namesNoMembership(req)
		Expect(actions("OpeningApproved")[0].Details).To(HaveKeyWithValue("remarks", names))
		Expect(actions("OpeningInForce")[0].Details).To(HaveKeyWithValue("remarks", names))
	})
})
