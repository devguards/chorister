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
	"errors"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// switchLogger keeps events, and refuses them while broken.
type switchLogger struct {
	audit.MemoryLogger
	broken bool
	tries  int
}

func (l *switchLogger) Log(ctx context.Context, e audit.Event) error {
	if l.broken {
		l.tries++
		return fmt.Errorf("loki is down, try %d", l.tries)
	}
	return l.MemoryLogger.Log(ctx, e)
}

var _ = Describe("Audit events", func() {
	const ns = "default"
	var (
		log  *switchLogger
		run  int
		name string
	)
	ctx := context.Background()

	BeforeEach(func() {
		run++
		name = fmt.Sprintf("audit-ev-%d", run)
		log = &switchLogger{}
	})

	// events lists "action by actor" and starts over.
	events := func() []string {
		out := make([]string, 0, len(log.Events))
		for _, e := range log.GetEvents() {
			Expect(e.ID).NotTo(BeEmpty())
			out = append(out, e.Action+" by "+e.Actor)
		}
		log.Events = nil
		return out
	}
	// settle reconciles several times: a change must be recorded once, not each time.
	settle := func(r reconcile.Reconciler, obj client.Object) {
		for range 4 {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
		}
		_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)
	}
	refused := func(r reconcile.Reconciler, obj client.Object) {
		log.broken = true
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		ExpectWithOffset(1, err).To(MatchError(ContainSubstring("audit write failed")))
		log.broken = false
		ExpectWithOffset(1, client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj))).To(Succeed())
		cond := meta.FindStatusCondition(*auditSubjectOf(obj).conditions, "AuditReady")
		ExpectWithOffset(1, cond).NotTo(BeNil())
		ExpectWithOffset(1, cond.Status).To(Equal(metav1.ConditionFalse))
	}
	newApp := func(domains ...string) *choristerv1alpha1.ChoApplication {
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"owner@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
				},
			},
		}
		for _, d := range domains {
			app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: d})
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		return app
	}
	newNamespace := func(n string) {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n, Annotations: madeByChorister(n)}})).To(Succeed())
	}
	const byController = " by system:chorister-controller"

	It("refuses to work without a logger", func() {
		app := newApp("api")
		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "a", Owner: "alice"}}
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "api", Identity: "alice", Role: "viewer"}}
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: name, Domain: "api", Sandbox: "a", RequestedBy: "alice"}}
		for obj, r := range map[client.Object]reconcile.Reconciler{
			app: &ChoApplicationReconciler{Client: k8sClient},
			sb:  &ChoSandboxReconciler{Client: k8sClient},
			m:   &ChoDomainMembershipReconciler{Client: k8sClient},
			pr:  &ChoPromotionRequestReconciler{Client: k8sClient},
		} {
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, freshCopy(obj)))).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			Expect(err).To(MatchError(ContainSubstring("AuditLogger not configured")))
		}
	})

	Describe("promotions", func() {
		var (
			r  *ChoPromotionRequestReconciler
			pr *choristerv1alpha1.ChoPromotionRequest
		)
		approve := func(who string) {
			pr.Status.Approvals = append(pr.Status.Approvals,
				choristerv1alpha1.PromotionApproval{Approver: who, Role: "developer", ApprovedAt: metav1.Now()})
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
		}
		BeforeEach(func() {
			newApp("api")
			newNamespace(name + "-api")
			r = &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			pr = &choristerv1alpha1.ChoPromotionRequest{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{
					Application: name, Domain: "api", Sandbox: "alice", RequestedBy: "alice@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		})

		It("records every step once, with the people who took it", func() {
			settle(r, pr)
			Expect(events()).To(Equal([]string{"PromotionRequested by alice@example.com"}))
			approve("bob@example.com")
			settle(r, pr)
			Expect(events()).To(Equal([]string{"PromotionApprovalGiven by bob@example.com",
				"PromotionApproved" + byController, "PromotionExecuting" + byController, "PromotionCompleted" + byController}))
		})

		It("records a rejection the controller only sees when it is final", func() {
			pr.Status.Phase = "Rejected"
			pr.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "carol@example.com", Role: "viewer", RejectedAt: metav1.Now()}
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			settle(r, pr)
			Expect(events()).To(Equal([]string{"PromotionRequested by alice@example.com", "PromotionRejected by carol@example.com"}))
		})

		It("records why a promotion failed", func() {
			app := &choristerv1alpha1.ChoApplication{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name, Namespace: ns}, app)).To(Succeed())
			app.Annotations = map[string]string{"chorister.dev/isolate-api": "true"}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			settle(r, pr)
			approve("bob@example.com")
			settle(r, pr)
			all := log.GetEvents()
			last := all[len(all)-1]
			Expect(last.Action).To(Equal("PromotionFailed"))
			Expect(last.Result).To(Equal("failure"))
			Expect(last.Details).To(HaveKeyWithValue("reason", "DomainIsolated"))
		})

		It("records a deletion, after an approval that came in just before", func() {
			settle(r, pr)
			approve("bob@example.com")
			events()
			Expect(k8sClient.Delete(ctx, pr)).To(Succeed())
			refused(r, pr)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed(), "it stays until its deletion is on record")
			settle(r, pr)
			Expect(log.Events[1].Details).To(And(HaveKeyWithValue("phase", "Pending"), HaveKey("contentHash")))
			Expect(events()).To(Equal([]string{"PromotionApprovalGiven by bob@example.com", "PromotionDeleted by unknown"}))
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr))).To(BeTrue())
		})

		It("goes no further while the log is down, and carries on afterwards", func() {
			settle(r, pr)
			approve("bob@example.com")
			refused(r, pr)
			before := pr.ResourceVersion
			refused(r, pr)
			Expect(pr.ResourceVersion).To(Equal(before), "a new error text must not wake the controller again")
			Expect(pr.Status.Phase).To(Equal("Pending"))
			settle(r, pr)
			Expect(pr.Status.Phase).To(Equal("Completed"))
			Expect(meta.FindStatusCondition(pr.Status.Conditions, "AuditReady")).To(BeNil())
			Expect(meta.FindStatusCondition(pr.Status.Conditions, "Ready")).To(BeNil(), "it said that a change waits")
		})
	})

	Describe("memberships", func() {
		var (
			r *ChoDomainMembershipReconciler
			m *choristerv1alpha1.ChoDomainMembership
		)
		bindings := func() int {
			list := &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, list, client.MatchingLabels{labelMembership: name})).To(Succeed())
			return len(list.Items)
		}
		BeforeEach(func() {
			newApp("api")
			newNamespace(name + "-api")
			r = &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			m = &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec:       choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "api", Identity: "alice", Role: "developer"},
			}
			Expect(k8sClient.Create(ctx, m)).To(Succeed())
		})

		It("records grant, change, expiry, a second grant and removal", func() {
			settle(r, m)
			Expect(events()).To(Equal([]string{"MembershipGranted by unknown"}))

			m.Spec.Role = "viewer"
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			settle(r, m)
			Expect(log.Events).To(HaveLen(1))
			Expect(log.Events[0].Details).To(And(HaveKeyWithValue("role", "viewer"), HaveKeyWithValue("previous.role", "developer")))
			Expect(events()).To(Equal([]string{"MembershipChanged by unknown"}))

			for _, step := range []struct {
				expiry time.Duration
				want   string
			}{{-time.Hour, "MembershipExpired" + byController}, {time.Hour, "MembershipGranted by unknown"}} {
				m.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(step.expiry)}
				Expect(k8sClient.Update(ctx, m)).To(Succeed())
				settle(r, m)
				Expect(events()).To(Equal([]string{step.want}))
			}

			Expect(k8sClient.Delete(ctx, m)).To(Succeed())
			settle(r, m)
			Expect(events()).To(Equal([]string{"MembershipRemoved by unknown"}))
		})

		It("records one refusal, not one per retry", func() {
			owner := func(value string) {
				domain := &corev1.Namespace{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name + "-api"}, domain)).To(Succeed())
				domain.Annotations[ownership.Annotation] = value
				Expect(k8sClient.Update(ctx, domain)).To(Succeed())
			}
			settle(r, m)
			log.Events = nil
			owner("ChoApplication/team/" + name)
			refused(r, m)
			Expect(bindings()).To(Equal(0), "taken away, although it can't be recorded yet")
			settle(r, m)
			settle(r, m)
			Expect(events()).To(Equal([]string{"MembershipRefused" + byController}))
			Expect(m.Status.Phase).To(BeEmpty())
			Expect(m.Status.RoleBindingRef).To(BeEmpty())

			owner("ChoApplication/" + ns + "/" + name)
			settle(r, m)
			Expect(events()).To(Equal([]string{"MembershipGranted by unknown"}))
			Expect(bindings()).To(Equal(2), "production and promotions")
		})

		It("gives no access without a record, but takes it away without one", func() {
			refused(r, m)
			Expect(bindings()).To(Equal(0))
			settle(r, m)
			Expect(bindings()).To(Equal(2), "production and promotions")

			By("a change of identity")
			m.Spec.Identity = "bob"
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			refused(r, m)
			Expect(bindings()).To(Equal(0))
			settle(r, m)

			By("expiry")
			m.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(-time.Hour)}
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			refused(r, m)
			Expect(bindings()).To(Equal(0))
			Expect(m.Status.Phase).To(Equal("Active"), "not marked as expired before it is on record")

			By("removal")
			m.Spec.ExpiresAt = nil
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			settle(r, m)
			Expect(k8sClient.Delete(ctx, m)).To(Succeed())
			refused(r, m)
			Expect(bindings()).To(Equal(0))
			settle(r, m)
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m))).To(BeTrue())
		})

	})

	It("records application changes, isolation and deleted domains", func() {
		app := newApp("api", "web")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		Expect(log.Events[0].Details["spec"]).To(ContainSubstring("owner@example.com"))
		Expect(events()).To(Equal([]string{"ApplicationCreated by unknown"}))

		ids := map[string]bool{}
		for _, isolated := range []string{"true", "false", "true"} {
			app.Annotations = map[string]string{"chorister.dev/isolate-api": isolated}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			settle(r, app)
			Expect(log.Events).To(HaveLen(1))
			Expect(log.Events[0].Domain).To(Equal("api"))
			ids[log.Events[0].ID] = true
			want := map[string]string{"true": "DomainIsolated by unknown", "false": "DomainRestored by unknown"}[isolated]
			Expect(events()).To(Equal([]string{want}))
		}
		Expect(ids).To(HaveLen(3), "isolating a second time is a new event")

		app.Spec.Domains = app.Spec.Domains[:1]
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		Expect(events()).To(Equal([]string{"ApplicationChanged by unknown", "DomainNamespaceDeleted by unknown"}))

		By("keeping the data while its deletion can't be recorded")
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		refused(r, app)
		domainNs := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name + "-api"}, domainNs)).To(Succeed())
		Expect(domainNs.DeletionTimestamp).To(BeNil())
		settle(r, app)
		Expect(events()).To(Equal([]string{"DomainNamespaceDeleted by unknown"}))
	})

	It("shows what changed in a spec that is too long for one event", func() {
		app := newApp("api", "web")
		for i := range 600 {
			app.Spec.Owners = append(app.Spec.Owners, fmt.Sprintf("somebody-%d@example.com", i))
		}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		created := audit.Shorten(log.Events[0]).Details
		Expect(created["spec"]).NotTo(ContainSubstring("requiredApprovers"))
		Expect(created["spec.policy"]).To(ContainSubstring(`"requiredApprovers":1`))
		Expect(created["spec.domains[web]"]).To(ContainSubstring(`"name":"web"`))
		Expect(created).NotTo(HaveKey("changed"))

		app.Annotations = map[string]string{"chorister.dev/isolate-api": "true"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		log.Events = nil
		app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
		app.Spec.Domains = app.Spec.Domains[:1]
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		changed := audit.Shorten(log.Events[0]).Details
		Expect(changed["changed"]).To(Equal("policy, domains[web]"))
		Expect(changed["spec.policy"]).To(ContainSubstring("viewer"))
		Expect(changed["spec.domains[web]"]).To(Equal("removed"))
		Expect(changed["specHash"]).NotTo(Equal(created["specHash"]))
		Expect(changed).NotTo(HaveKey("spec.owners"))
	})

	It("notices without an event that Loki breaks and comes back", func() {
		loki := lokitest.New(GinkgoTB())
		defer func() {
			head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"}}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, head))).To(Succeed())
		}()
		logger := audit.NewChainLogger(k8sClient, audit.NewLokiLogger(loki.URL))
		app := newApp("api")
		settle(&ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: logger}, app)

		monitor := &AuditMonitor{Client: k8sClient, AuditLogger: logger}
		ready := func() string {
			monitor.check(ctx)
			ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			cond := meta.FindStatusCondition(app.Status.Conditions, "AuditReady")
			return string(cond.Status) + " " + cond.Reason
		}
		Expect(ready()).To(Equal("True Loki"))
		loki.Refuse(503)
		Expect(ready()).To(Equal("False Unavailable"))

		By("leaving the reason alone when a change is waiting")
		reportAuditFailure(ctx, k8sClient, app, errors.New("loki is down"))
		Expect(ready()).To(Equal("False AuditWriteFailed"))
		loki.Refuse(0)
		Expect(ready()).To(Equal("True Loki"))
		Expect(loki.Texts()).To(HaveLen(1), "a check adds no events")
	})

	It("records sandboxes from creation to their end", func() {
		app := newApp("api")
		days := 1
		app.Spec.Policy.Sandbox = &choristerv1alpha1.SandboxPolicy{MaxIdleDays: &days}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		r := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}

		for i, end := range []string{"SandboxDestroyed by unknown", "SandboxAutoDestroyed" + byController} {
			sb := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s-%d", name, i), Namespace: ns},
				Spec:       choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: fmt.Sprintf("s%d", i), Owner: "alice"},
			}
			Expect(k8sClient.Create(ctx, sb)).To(Succeed())
			refused(r, sb)
			sbNs := client.ObjectKey{Name: SandboxNamespace(name, "api", sb.Spec.Name)}
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, sbNs, &corev1.Namespace{}))).To(BeTrue())
			settle(r, sb)
			Expect(events()).To(Equal([]string{"SandboxCreated by unknown"}))

			if i == 0 { // while a change is still waiting for the log
				sb.Spec.Owner = "bob"
				Expect(k8sClient.Update(ctx, sb)).To(Succeed())
				refused(r, sb)
				Expect(k8sClient.Delete(ctx, sb)).To(Succeed())
				settle(r, sb)
				Expect(log.Events).NotTo(BeEmpty())
				Expect(log.Events[0].Action).To(Equal("SandboxChanged"))
				log.Events = log.Events[1:]
			} else {
				sb.Status.LastApplyTime = &metav1.Time{Time: time.Now().Add(-48 * time.Hour)}
				Expect(k8sClient.Status().Update(ctx, sb)).To(Succeed())
			}
			settle(r, sb)
			Expect(events()).To(Equal([]string{end}))
		}
	})

	It("records once that a namespace belongs to somebody else", func() {
		taken := func(namespace string) *corev1.Namespace {
			other := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace,
				Annotations: map[string]string{ownership.Annotation: "ChoApplication/team/other"}}}
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			return other
		}
		retry := func(r reconcile.Reconciler, obj client.Object) {
			for range 3 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				ExpectWithOffset(1, err).To(MatchError(ContainSubstring("already belongs to ChoApplication/team/other")))
			}
			ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		}

		By("an application, whose isolated domains stay on record next to it")
		apiNs := taken(name + "-api")
		app := newApp("api", "web")
		app.Annotations = map[string]string{"chorister.dev/isolate-web": "true"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		refused(r, app)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: name + "-web"}, &corev1.Namespace{}))).To(BeTrue())
		retry(r, app)
		Expect(log.Events[2].Domain).To(Equal("api"))
		Expect(log.Events[2].Result).To(Equal("failure"))
		Expect(events()).To(Equal([]string{"ApplicationCreated by unknown", "DomainIsolated by unknown", "NamespaceRefused" + byController}))

		By("again only after it had the namespace in between")
		apiNs.Annotations[ownership.Annotation] = ownership.ApplicationOwner(app)
		Expect(k8sClient.Update(ctx, apiNs)).To(Succeed())
		settle(r, app)
		Expect(events()).To(BeEmpty())
		apiNs = &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name + "-api"}, apiNs)).To(Succeed())
		apiNs.Annotations[ownership.Annotation] = "ChoApplication/team/other"
		Expect(k8sClient.Update(ctx, apiNs)).To(Succeed())
		retry(r, app)
		Expect(events()).To(Equal([]string{"NamespaceRefused" + byController}))

		By("a sandbox, which was never created and so is never destroyed")
		sandboxNs := taken(SandboxNamespace(name, "api", "x"))
		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "x", Owner: "alice"}}
		Expect(k8sClient.Create(ctx, sb)).To(Succeed())
		sr := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		retry(sr, sb)
		Expect(meta.FindStatusCondition(sb.Status.Conditions, "Ready").Reason).To(Equal("NamespaceRefused"))
		Expect(events()).To(Equal([]string{"SandboxRefused" + byController}))
		Expect(k8sClient.Delete(ctx, sb)).To(Succeed())
		settle(sr, sb)
		Expect(events()).To(BeEmpty())

		By("a sandbox that gets its namespace after all")
		sb = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}, Spec: sb.Spec}
		Expect(k8sClient.Create(ctx, sb)).To(Succeed())
		retry(sr, sb)
		sandboxNs.Annotations[ownership.Annotation] = ownership.ForSandbox(sb).Owner
		Expect(k8sClient.Update(ctx, sandboxNs)).To(Succeed())
		settle(sr, sb)
		Expect(events()).To(Equal([]string{"SandboxRefused" + byController, "SandboxCreated by unknown"}))
	})
})

// freshCopy returns a copy that can be created even if obj came from the API server.
func freshCopy(obj runtime.Object) client.Object {
	c := obj.DeepCopyObject().(client.Object)
	c.SetResourceVersion("")
	return c
}
