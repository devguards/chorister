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
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// switchLogger keeps events, and refuses them while broken.
type switchLogger struct {
	audit.MemoryLogger
	broken bool
	tries  int
	// without leaves out the actions that begin like one of these.
	without string
}

func (l *switchLogger) Log(ctx context.Context, e audit.Event) error {
	if l.broken {
		l.tries++
		return fmt.Errorf("loki is down, try %d", l.tries)
	}
	if slices.ContainsFunc(strings.Fields(l.without), func(action string) bool { return strings.HasPrefix(e.Action, action) }) {
		return nil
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
		approved(app)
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
			Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
		}
		BeforeEach(func() {
			putOnRecord(newApp("api"))
			newNamespace(name + "-api")
			newNamespace(name + "-api-sandbox-alice")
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

		// With the webhooks off, anybody who may write the status can put events there.
		It("lets nobody else write events", func() {
			settle(r, pr)
			events()
			forged := `{"action":"PromotionApprovalGiven","actor":"olga@example.com"}`
			forge := func(pending ...string) {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
				pr.Status.Audited.Pending = append(pr.Status.Audited.Pending, pending...)
				Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			}
			forge(forged)
			settle(r, pr)
			Expect(log.GetEvents()[len(log.GetEvents())-1].Details).To(HaveKeyWithValue("claimed", "PromotionApprovalGiven by olga@example.com"))
			Expect(events()).To(Equal([]string{"AuditEventsRefused by unknown"}))

			By("adding one to those that chorister saved and hasn't written yet")
			approve("bob@example.com")
			refused(r, pr)
			forge(forged)
			settle(r, pr)
			Expect(events()).To(HaveExactElements("PromotionApprovalGiven by bob@example.com", "AuditEventsRefused by unknown",
				"PromotionApproved"+byController, "PromotionExecuting"+byController, "PromotionCompleted"+byController))
		})

		It("records a rejection the controller only sees when it is final", func() {
			pr.Status.Phase = "Rejected"
			pr.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "carol@example.com", Role: "viewer", RejectedAt: metav1.Now()}
			Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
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
			r   *ChoDomainMembershipReconciler
			m   *choristerv1alpha1.ChoDomainMembership
			app *choristerv1alpha1.ChoApplication
		)
		bindings := func() int {
			list := &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, list, client.MatchingLabels{labelMembership: name})).To(Succeed())
			return len(list.Items)
		}
		BeforeEach(func() {
			app = newApp("api")
			putOnRecord(app)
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
			// Whoever asked for the access gave it, not chorister. No webhook runs here.
			Expect(events()).To(Equal([]string{"MembershipGranted by unknown"}))
			Expect(bindings()).To(Equal(2), "production and promotions")
		})

		// README makes the application and the first members one after the other.
		It("names who asked for access that could only be given later", func() {
			edit := func(app, user string) {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
				m.Spec.Application = app
				list, err := edits.Add(nil, edits.Last(edits.Of(m)), edits.Edit{User: user, What: edits.Spec, At: time.Now(), Generation: m.Generation + 1, Webhooks: []string{"mesh", "roles"}})
				Expect(err).NotTo(HaveOccurred())
				m.Annotations = map[string]string{edits.Annotation: edits.Encode(m, list)}
				Expect(k8sClient.Update(ctx, m)).To(Succeed())
			}
			later := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name + "-later", Namespace: ns}, Spec: app.Spec}
			edit(later.Name, "ada")
			settle(r, m)
			Expect(log.Events).To(ContainElement(HaveField("Details", HaveKeyWithValue("mutatingWebhooks", "mesh, roles"))))
			Expect(events()).To(ConsistOf("MembershipEdited by ada", "MembershipInvalid"+byController), "there is no such application")

			By("making the application, before it has a namespace")
			Expect(k8sClient.Create(ctx, later)).To(Succeed())
			putOnRecord(later)
			settle(r, m)
			Expect(events()).To(BeEmpty(), "nothing was refused")
			Expect(meta.FindStatusCondition(m.Status.Conditions, "Ready").Reason).To(Equal("WaitingForNamespace"))
			m.Annotations = nil // as the webhook does with the next change of a label
			Expect(k8sClient.Update(ctx, m)).To(Succeed())

			domain := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: later.Name + "-api",
				Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(later)}}}
			Expect(k8sClient.Create(ctx, domain)).To(Succeed())
			settle(r, m)
			Expect(events()).To(Equal([]string{"MembershipGranted by ada"}))
			Expect(m.Status.Phase).To(Equal(membershipActive))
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
			Expect(m.Status.Phase).To(Equal("Expired"), "the access is gone, whatever the log has")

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

		It("ends access on time, also when it retries because the log is down", func() {
			run := func() (ctrl.Result, error) {
				return r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
			}
			settle(r, m)
			Expect(bindings()).To(Equal(2))
			log.broken = true
			now := time.Now()
			r.now = func() time.Time { return now }

			By("an end that is moved closer")
			m.Spec.ExpiresAt = &metav1.Time{Time: now.Add(3 * time.Second).Truncate(time.Second)}
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			for range 2 { // before and after the event is saved for later
				result, err := run()
				Expect(err).NotTo(HaveOccurred(), "an error is retried after a delay that doesn't know the end")
				Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", 3*time.Second)))
			}
			Expect(bindings()).To(Equal(2))
			now = m.Spec.ExpiresAt.Add(10 * time.Millisecond)
			_, err := run()
			Expect(err).To(MatchError(ContainSubstring("audit write failed")), "there is no end to be on time for any more")
			Expect(bindings()).To(Equal(0))

			By("an end that is far away")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			m.Spec.ExpiresAt = &metav1.Time{Time: now.Add(time.Hour)}
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			_, err = run()
			Expect(err).To(HaveOccurred())
			limiter := closesOnTime().RateLimiter
			for range 30 {
				Expect(limiter.When(reconcile.Request{})).To(BeNumerically("<=", time.Minute), "the retry comes well before it")
			}
		})

		It("gives a longer time once the log has it", func() {
			now := time.Now()
			r.now = func() time.Time { return now }
			for _, later := range []*metav1.Time{{Time: time.Now().Add(time.Hour)}, nil} {
				soon := &metav1.Time{Time: now.Add(3 * time.Second).Truncate(time.Second)}
				m.Spec.ExpiresAt = soon
				Expect(k8sClient.Update(ctx, m)).To(Succeed())
				settle(r, m)
				Expect(bindings()).To(Equal(2))

				m.Spec.ExpiresAt = later
				Expect(k8sClient.Update(ctx, m)).To(Succeed())
				log.broken = true
				for range 2 { // before and after the event is saved for later
					result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
					Expect(err).NotTo(HaveOccurred())
					Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", 3*time.Second)))
				}
				Expect(bindings()).To(Equal(2), "it hasn't ended yet")
				now = soon.Add(10 * time.Millisecond)
				refused(r, m)
				Expect(bindings()).To(Equal(0), "the end that the log has")
				settle(r, m)
				Expect(bindings()).To(Equal(2))
			}

			By("while an application that isn't on record holds up the change of the membership")
			soon := &metav1.Time{Time: now.Add(3 * time.Second).Truncate(time.Second)}
			m.Spec.ExpiresAt = soon
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			settle(r, m)
			app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			m.Spec.Role = "viewer"
			m.Spec.ExpiresAt = nil
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			Expect(k8sClient.DeleteAllOf(ctx, &rbacv1.RoleBinding{}, client.InNamespace(ns), client.MatchingLabels{labelMembership: name})).To(Succeed())
			result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
			Expect(err).NotTo(HaveOccurred())
			Expect(bindings()).To(Equal(1), "production")
			Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", 3*time.Second)))
			now = soon.Add(10 * time.Millisecond)
			settle(r, m)
			Expect(bindings()).To(Equal(0))
		})

		It("ends access with the domain and the application, also while the log is down", func() {
			settle(r, m)
			Expect(bindings()).To(Equal(2))
			By("the domain is taken out, and its namespace waits for the log")
			domains := app.Spec.Domains
			app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "web"}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			refused(r, m)
			Expect(bindings()).To(Equal(0))

			app.Spec.Domains = domains
			app.Finalizers = []string{applicationFinalizerName}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			putOnRecord(app)
			settle(r, m)
			Expect(bindings()).To(Equal(2))
			By("the application is deleted, and stays until that is on record")
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
			refused(r, m)
			Expect(bindings()).To(Equal(0))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Finalizers = nil
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
		})

		It("takes away what a smaller role may no longer do about promotions, also without a record", func() {
			app.Spec.Policy.Promotion.AllowedRoles = []string{"developer", "viewer"}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			mayDo := func() []string {
				role := &rbacv1.Role{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "membership-" + name + "-promotions"}, role)).To(Succeed())
				Expect(role.Rules).To(HaveLen(5))
				return role.Rules[0].Verbs
			}
			settle(r, m)
			Expect(mayDo()).To(Equal([]string{"get", "list", "create"}))
			m.Spec.Role = "viewer"
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			refused(r, m)
			Expect(mayDo()).To(Equal([]string{"get", "list"}))
			settle(r, m)
			m.Spec.Role = "developer"
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
			refused(r, m)
			Expect(mayDo()).To(Equal([]string{"get", "list"}), "more waits")
			settle(r, m)
			Expect(mayDo()).To(Equal([]string{"get", "list", "create"}))
		})
	})

	// edit changes obj as user, with the note that the webhook would add.
	edit := func(obj client.Object, user, what string, change func()) {
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		change()
		var recorded int64
		if audited := *auditSubjectOf(obj).audited; audited != nil {
			recorded = audited.Edits
		}
		note := func(what string, generation int64) {
			list := slices.DeleteFunc(edits.Of(obj), func(e edits.Edit) bool {
				// As the webhook does, which keeps these two until what they are about is gone.
				return e.Seq <= recorded && !strings.HasPrefix(e.What, edits.WithoutBackup) && !strings.HasPrefix(e.What, edits.RemovedDomain)
			})
			note := edits.Edit{User: user, What: what, At: time.Now(), Generation: generation}
			var err error
			if database, ok := strings.CutPrefix(what, edits.WithoutBackup); ok {
				note.UIDs, err = lastbackup.UIDs(ctx, k8sClient, obj.(*choristerv1alpha1.ChoApplication), database)
				ExpectWithOffset(2, err).NotTo(HaveOccurred())
			}
			list, err = edits.Add(list, recorded, note)
			ExpectWithOffset(2, err).NotTo(HaveOccurred())
			annotations := map[string]string{}
			maps.Copy(annotations, obj.GetAnnotations())
			annotations[edits.Annotation] = edits.Encode(obj, list)
			obj.SetAnnotations(annotations)
		}
		note(what, obj.GetGeneration()+1)
		if strings.HasPrefix(what, edits.RemovedDomain) {
			note(edits.Spec, obj.GetGeneration()+1)
		}
		ExpectWithOffset(1, k8sClient.Update(ctx, obj)).To(Succeed())
		if what == edits.Deletion {
			ExpectWithOffset(1, k8sClient.Delete(ctx, obj)).To(Succeed())
		}
	}

	It("names every person who edited an application", func() {
		app := newApp("api", "web")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		Expect(log.Events[0].Details).To(HaveKeyWithValue("actorUnknown", ContainSubstring("webhook")))
		log.Events = nil
		owners := func(owner string) func() { return func() { app.Spec.Owners = []string{owner} } }
		isolate := func(value string) func() {
			return func() { app.Annotations["chorister.dev/isolate-api"] = value }
		}

		By("one person")
		edit(app, "alice", edits.Spec, owners("a@x"))
		settle(r, app)
		Expect(log.Events[0].Details).To(HaveKey("editedAt"))
		Expect(log.Events[0].Details).NotTo(HaveKey("actorUnknown"))
		Expect(events()).To(Equal([]string{"ApplicationChanged by alice"}))

		By("several people, while the log is down")
		edit(app, "alice", edits.Spec, owners("b@x"))
		edit(app, "bob", edits.Spec, owners("c@x"))
		refused(r, app)
		edit(app, "carol", edits.Spec, owners("d@x"))
		edit(app, "bob", edits.Isolated+"api", isolate("true"))
		edit(app, "carol", edits.Restored+"api", isolate("false"))
		settle(r, app)
		Expect(events()).To(Equal([]string{"ApplicationEdited by alice", "ApplicationChanged by bob",
			"ApplicationChanged by carol", "DomainIsolated by bob", "DomainRestored by carol"}))

		By("a new password")
		edit(app, "erin", edits.NewPassword+"api/main", func() { app.Annotations[choristerv1alpha1.NewPasswordAnnotation] = "api/main" })
		settle(r, app)
		Expect(log.Events[0].Details).To(HaveKeyWithValue("database", "api/main"))
		Expect(events()).To(Equal([]string{"DatabasePasswordRequested by erin"}))
		settle(r, app)
		Expect(events()).To(BeEmpty())

		By("one with the webhook, one without")
		edit(app, "alice", edits.Spec, owners("e@x"))
		app.Spec.Owners = []string{"f@x"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		Expect(events()).To(Equal([]string{"ApplicationEdited by alice", "ApplicationChanged by unknown"}))
		app.Spec.Owners = []string{"g@x"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		edit(app, "alice", edits.Spec, owners("h@x"))
		settle(r, app)
		Expect(log.Events[0].Details).To(HaveKeyWithValue("unknownEdits", HavePrefix("1 earlier")))
		Expect(events()).To(Equal([]string{"ApplicationChanged by alice"}))
		app.Annotations["chorister.dev/isolate-api"] = "true"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		Expect(events()).To(Equal([]string{"DomainIsolated by unknown"}))

		By("whoever removed a domain, not whoever edited last")
		edit(app, "dave", edits.RemovedDomain+"web", func() { app.Spec.Domains = app.Spec.Domains[:1] })
		edit(app, "alice", edits.Spec, owners("i@x"))
		settle(r, app)
		Expect(events()).To(Equal([]string{"ApplicationEdited by dave", "ApplicationChanged by alice", "DomainNamespaceDeleted by dave"}))

		By("another event in between, which is not about edits")
		Expect(auditRefusedDomains(ctx, k8sClient, log, app, map[string]error{"api": errors.New("no")}, nil)).To(Succeed())
		Expect(unrecordedEdits(app)).To(BeEmpty())
		Expect(auditRefusedDomains(ctx, k8sClient, log, app, nil, nil)).To(Succeed())
		log.Events = nil

		By("an edit just before the deletion")
		edit(app, "erin", edits.Spec, owners("j@x"))
		edit(app, "frank", edits.Deletion, func() {})
		settle(r, app)
		Expect(events()).To(Equal([]string{"ApplicationEdited by erin", "DomainNamespaceDeleted by frank", "ApplicationDeleted by frank"}))
	})

	It("keeps a domain and an application with a database in production until somebody gives that up by name", func() {
		app := newApp("api", "web", "db")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		for _, domain := range []string{"web", "db"} {
			claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: name + "-" + domain,
				Labels: map[string]string{"stackgres.io/cluster-name": domain + "-main"}},
				Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
			Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		}
		going := func(domain string) bool {
			GinkgoHelper()
			namespace := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name + "-" + domain}, namespace)).To(Succeed())
			return !namespace.DeletionTimestamp.IsZero()
		}
		waitsFor := func(what string) {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).To(MatchError(ContainSubstring("no last backup of database " + what + ". ")))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			ready := meta.FindStatusCondition(app.Status.Conditions, "Ready")
			Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			Expect(ready.Reason).To(Equal("NoLastBackup"))
			Expect(ready.Message).To(And(ContainSubstring("choapplication "+name+" -n "+ns+" chorister.dev/delete-without-backup="), HaveSuffix(what)))
		}
		giveUp := func(user, database string) {
			GinkgoHelper()
			edit(app, user, edits.WithoutBackup+database, func() {
				app.Annotations[choristerv1alpha1.WithoutBackupAnnotation] = database
			})
		}
		log.Events = nil

		By("a domain is taken out")
		edit(app, "dave", edits.RemovedDomain+"web", func() {
			app.Spec.Domains = slices.Delete(app.Spec.Domains, 1, 2)
		})
		waitsFor("web/main")
		Expect(going("web")).To(BeFalse())
		Expect(app.Status.DomainNamespaces).To(HaveKey("web"))
		giveUp("erin", "db/main")
		waitsFor("web/main")
		Expect(going("web")).To(BeFalse(), "another one was given up")
		log.Events = nil
		giveUp("erin", "web/main")
		settle(r, app)
		Expect(going("web")).To(BeTrue())
		Expect(events()).To(Equal([]string{"DomainNamespaceDeleted by dave"}))
		settle(r, app)
		Expect(app.Annotations).NotTo(HaveKey(choristerv1alpha1.WithoutBackupAnnotation), "the next one with this name isn't given up")

		By("a database gets there again before the volume of the old one is gone")
		giveUp("erin", "db/main")
		given := edits.Of(app)[len(edits.Of(app))-1].UIDs
		Expect(given).To(HaveLen(1))
		next := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: name + "-db"},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: name, Domain: "db", Engine: "postgres", Size: "small"}}
		Expect(k8sClient.Create(ctx, next)).To(Succeed())
		for _, uid := range []string{given[0], string(next.UID)} { // In this order: the second one takes the name off.
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"db": {Resources: []choristerv1alpha1.PromotedComponent{
				{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: "main"}, UID: uid}}}}
			Expect(r.forgetAllowed(ctx, app)).To(Succeed())
			Expect(app.WithoutBackup()).To(HaveLen(map[bool]int{true: 1}[uid == given[0]]), "the event about the old one needs the name until it is written")
		}
		Expect(k8sClient.Delete(ctx, next)).To(Succeed())

		By("the application is deleted")
		log.Events = nil
		edit(app, "frank", edits.Deletion, func() {})
		waitsFor("db/main")
		Expect(going("db")).To(BeFalse())
		Expect(going("api")).To(BeFalse(), "none goes before all are settled")
		Expect(log.GetEvents()).To(BeEmpty())
		giveUp("grace", "db/main")
		settle(r, app)
		Expect(going("db")).To(BeTrue())
		Expect(going("api")).To(BeTrue())
		for _, e := range log.GetEvents() {
			if e.Domain == "db" {
				Expect(e.Details).To(HaveKeyWithValue("withoutBackup", HavePrefix("db/main, allowed by grace at 20")))
			} else {
				Expect(e.Details).NotTo(HaveKey("withoutBackup"))
			}
		}
		log.Events = nil
	})

	It("lets no new database go because somebody gave up the one before it with the same name", func() {
		app := newApp("web", "db")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		data := func(domain string) *corev1.PersistentVolumeClaim {
			return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: name + "-" + domain,
				Labels: map[string]string{"stackgres.io/cluster-name": domain + "-main"}},
				Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
		}
		database := func() *choristerv1alpha1.ChoDatabase {
			return &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: name + "-db"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: name, Domain: "db", Engine: "postgres", Size: "small"}}
		}
		mayGo := func(db *choristerv1alpha1.ChoDatabase) error {
			return lastbackup.OfDatabase(ctx, k8sClient, db, "db-main")
		}
		Expect(k8sClient.Create(ctx, data("web"))).To(Succeed())
		claim, db := data("db"), database()
		Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		Expect(k8sClient.Create(ctx, db)).To(Succeed())

		By("another domain waits for somebody to decide, so chorister doesn't get to the end of its work")
		edit(app, "dave", edits.RemovedDomain+"web", func() { app.Spec.Domains = app.Spec.Domains[1:] })
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).To(MatchError(ContainSubstring("web/main")))

		By("the database is given up and goes")
		Expect(mayGo(db)).NotTo(Succeed())
		edit(app, "erin", edits.WithoutBackup+"db/main", func() {
			app.Annotations[choristerv1alpha1.WithoutBackupAnnotation] = "db/main"
		})
		Expect(mayGo(db)).To(Succeed())
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		Expect(mayGo(db)).To(Succeed(), "its volume is still there")

		By("a new one with the same name")
		claim.Finalizers = nil // No controller takes that of Kubernetes off here.
		Expect(k8sClient.Update(ctx, claim)).To(Succeed())
		Expect(k8sClient.Delete(ctx, claim)).To(Succeed())
		Expect(k8sClient.Create(ctx, data("db"))).To(Succeed())
		next := database()
		Expect(k8sClient.Create(ctx, next)).To(Succeed())
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).To(MatchError(ContainSubstring("web/main")))
		Expect(mayGo(next)).To(MatchError(ContainSubstring("no last backup of database db/main")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(app.Annotations).NotTo(HaveKey(choristerv1alpha1.WithoutBackupAnnotation))
	})

	It("records the end of the logins of other domains before that of the application", func() {
		app := newApp("api", "db", "old")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		dr := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		consumer := name + "-far-web" // Domain "web" of another application.
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: consumer}})).To(Succeed())
		supply := func(domain string) (*choristerv1alpha1.ChoDatabase, *corev1.Secret) {
			GinkgoHelper()
			db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: name + "-" + domain, Finalizers: []string{dbFinalizerName}},
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: name, Domain: domain, Engine: "postgres"}}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			db.Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{Application: name + "-far", Domain: "web", User: name + "-far.web", Access: "read", Since: metav1.Now().Rfc3339Copy(), Works: true}}
			Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: consumer, Name: compiler.LoginSecretName("web", db.Namespace, "main"),
				Annotations: map[string]string{loginOfAnnotation: db.Namespace + "/main"}}}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())
			return db, secret
		}
		// goes does what Kubernetes does to a database in a namespace that is being deleted.
		goes := func(db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret) {
			GinkgoHelper()
			Expect(k8sClient.Delete(ctx, db)).To(Succeed())
			settle(dr, db)
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(db), db))).To(BeTrue())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret))).To(BeTrue())
		}

		By("only the domain is taken out")
		db, secret := supply("old")
		log.Events = nil
		edit(app, "dave", edits.RemovedDomain+"old", func() { app.Spec.Domains = app.Spec.Domains[:2] })
		settle(r, app)
		goes(db, secret)
		// The test made the database itself, without a promotion.
		Expect(events()).To(Equal([]string{"UnpromotedComponentFound by " + auditActorUnknown, "ApplicationChanged by dave", "DomainNamespaceDeleted by dave",
			"DatabaseLoginGone by " + auditActorController}))

		By("the application is deleted")
		db, secret = supply("db")
		log.Events = nil
		edit(app, "frank", edits.Deletion, func() {})
		settle(r, app)
		// The one that is gone is the database of before.
		Expect(events()).To(Equal([]string{"UnpromotedComponentFound by " + auditActorUnknown, "UnpromotedComponentGone by " + auditActorUnknown,
			"DomainNamespaceDeleted by frank", "DomainNamespaceDeleted by frank"}))
		goes(db, secret)
		settle(r, app)
		Expect(events()).To(Equal([]string{"DatabaseLoginGone by " + auditActorController, "UnpromotedComponentGone by " + auditActorUnknown, "ApplicationDeleted by frank"}))
	})

	It("takes along what names a deleted application, and tells who deleted that and why each one went", func() {
		app := newApp("api")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		meta := func(n string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: n, Namespace: ns} }
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: meta(name),
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "sb", Owner: "alice"}}
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta(name),
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "api", Identity: "alice", Role: "developer"}}
		others := member.DeepCopy()
		others.Name, others.Spec.Application = name+"-other", name+"-other"
		request := func(n string) *choristerv1alpha1.ChoPromotionRequest {
			return &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta(n),
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: name, Domain: "api", Sandbox: "sb", RequestedBy: "alice"}}
		}
		waiting, running := request(name+"-waiting"), request(name+"-running")
		for _, obj := range []client.Object{sandbox, member, others, waiting, running} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		sr := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		mr := &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		pr := &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(sr, sandbox)
		settle(mr, member)
		settle(pr, waiting)
		settle(pr, running)
		running.Status.Phase = choristerv1alpha1.PromotionExecuting
		Expect(k8sClient.Status().Update(ctx, running)).To(Succeed())

		By("while the log is down: rights go, and so does everything as soon as it is on record")
		before := app.DeepCopy()
		edit(app, "frank", edits.Deletion, func() {})
		refused(r, app)
		for _, obj := range []client.Object{sandbox, member, waiting, running} {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			Expect(obj.GetDeletionTimestamp()).NotTo(BeNil(), "%T %s", obj, obj.GetName())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(others), others)).To(Succeed())
		Expect(others.DeletionTimestamp).To(BeNil(), "it names another application")

		By("the application is the last one to go")
		log.Events = nil
		settle(r, app)
		Expect(events()).To(Equal([]string{"DomainNamespaceDeleted by frank"}))
		mr.Client = &lagging{Client: k8sClient, one: before} // As after a new start of chorister, when nothing is newer yet.
		settle(mr, member)
		settle(pr, waiting)
		settle(pr, running)
		settle(sr, sandbox)
		for _, e := range log.GetEvents() {
			if e.Action == "PromotionFailed" {
				Expect(e.Details).To(HaveKeyWithValue("reason", "ApplicationDeleted"))
			} else {
				Expect(e.Details).To(HaveKeyWithValue("reason", "application deleted"), e.Action)
			}
		}
		Expect(events()).To(Equal([]string{"MembershipRemoved by frank", "PromotionDeleted by frank",
			"PromotionFailed" + byController, "PromotionDeleted by frank", "SandboxDestroyed by frank"}))
		settle(r, app)
		Expect(events()).To(Equal([]string{"ApplicationDeleted by frank"}))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app))).To(BeTrue())
	})

	// README, "Cleaning up after an application that is gone".
	It("takes away what an application left behind, when somebody makes it again and deletes it", func() {
		app := newApp("api", "web")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		goingAway := func(domain string) bool {
			namespace := &corev1.Namespace{}
			ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKey{Name: name + "-" + domain}, namespace)).To(Succeed())
			return !namespace.DeletionTimestamp.IsZero()
		}
		app.Finalizers = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		Expect(goingAway("api")).To(BeFalse())

		By("a domain that the new one doesn't have keeps its namespace")
		app = newApp("api")
		settle(r, app)
		edit(app, "frank", edits.Deletion, func() {})
		settle(r, app)
		Expect(goingAway("api")).To(BeTrue())
		Expect(goingAway("web")).To(BeFalse())

		By("with all of its domains, nothing stays")
		log.Events = nil
		app = newApp("web")
		settle(r, app)
		edit(app, "frank", edits.Deletion, func() {})
		settle(r, app)
		Expect(goingAway("web")).To(BeTrue())
		Expect(events()).To(ContainElements("DomainNamespaceDeleted by frank", "ApplicationDeleted by frank"))
	})

	It("takes no note of an earlier deletion that failed for the one that happened", func() {
		now := metav1.Now()
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: &now, Annotations: map[string]string{}}}
		deletedBy := func(at time.Time) string {
			list, err := edits.Add(nil, 0, edits.Edit{User: "alice", What: edits.Deletion, At: at})
			Expect(err).NotTo(HaveOccurred())
			app.Annotations[edits.Annotation] = edits.Encode(app, list)
			return deleter(app, map[string]string{})
		}
		Expect(deletedBy(now.Add(-time.Hour))).To(Equal("unknown"))
		Expect(deletedBy(now.Add(-time.Second))).To(Equal("alice"))
	})

	It("names people for the other kinds, and the controller for what it does itself", func() {
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: name}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		cr := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(cr, cluster)
		log.Events = nil
		off := false
		edit(cluster, "alice", edits.Spec, func() {
			cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Enabled: &off}
		})
		settle(cr, cluster)
		edit(cluster, "bob", edits.Deletion, func() {})
		refused(cr, cluster)
		settle(cr, cluster)
		Expect(events()).To(Equal([]string{"ClusterChanged by alice", "ClusterDeleted by bob"}))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster))).To(BeTrue())

		putOnRecord(newApp("api"))
		newNamespace(name + "-api")
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "api", Identity: "x", Role: "viewer"}}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		mr := &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(mr, m)
		log.Events = nil
		role := func(role string) func() { return func() { m.Spec.Role = role } }
		edit(m, "alice", edits.Spec, role("developer"))
		settle(mr, m)
		Expect(events()).To(Equal([]string{"MembershipChanged by alice"}))
		edit(m, "bob", edits.Spec, role("org-admin"))
		edit(m, "alice", edits.Spec, role("developer"))
		settle(mr, m)
		Expect(log.Events[1].Details).To(HaveKey("undone"))
		const unseen = "the controller did not see the object as this person left it"
		Expect(log.Events[0].Details).To(HaveKeyWithValue("note", unseen))
		Expect(events()).To(Equal([]string{"MembershipEdited by bob", "MembershipChanged by alice"}))
		edit(m, "carol", edits.Spec, func() { m.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(-time.Hour)} })
		settle(mr, m)
		Expect(log.Events[0].Details).NotTo(HaveKey("note"), "it is as carol left it")
		Expect(events()).To(Equal([]string{"MembershipEdited by carol", "MembershipExpired" + byController}))
		edit(m, "dave", edits.Deletion, func() {})
		settle(mr, m)
		Expect(events()).To(Equal([]string{"MembershipRemoved by dave"}))

		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "x", Owner: "x"}}
		Expect(k8sClient.Create(ctx, sb)).To(Succeed())
		sr := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(sr, sb)
		log.Events = nil
		edit(sb, "alice", edits.Spec, func() { sb.Spec.Owner = "y" })
		settle(sr, sb)
		edit(sb, "bob", edits.Deletion, func() {})
		settle(sr, sb)
		Expect(events()).To(Equal([]string{"SandboxChanged by alice", "SandboxDestroyed by bob"}))
	})

	// The rights go at once. If somebody gives them back before the log has room, only an event from
	// then can tell.
	Describe("access that was gone while the log was full", func() {
		var (
			m    *choristerv1alpha1.ChoDomainMembership
			sb   *choristerv1alpha1.ChoSandbox
			r    *ChoDomainMembershipReconciler
			sr   *ChoSandboxReconciler
			then time.Time
		)
		rights := func() []string {
			list := &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, list, client.MatchingLabels{labelMembership: name})).To(Succeed())
			var got []string
			for _, rb := range list.Items {
				if rb.Namespace == name+"-api-sandbox-x" {
					got = append(got, rb.Subjects[0].Name+" "+rb.RoleRef.Name)
				}
			}
			return got
		}
		said := func() []string {
			all := make([]string, 0, len(log.Events))
			for _, e := range log.GetEvents() {
				all = append(all, strings.TrimSpace(fmt.Sprintf("%s by %s: %s %s %s", e.Action, e.Actor,
					cmp.Or(e.Details["identity"], e.Details["owner"]), e.Details["role"], e.Details["undone"])))
			}
			log.Events = nil
			return all
		}
		// full is like refused, but the controller has to come more than once.
		full := func(r reconcile.Reconciler, obj client.Object) {
			for range 3 {
				refused(r, obj)
			}
		}

		BeforeEach(func() {
			app := newApp("api")
			newNamespace(name + "-api")
			putOnRecord(app)
			sb = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "x", Owner: "ben"}}
			Expect(k8sClient.Create(ctx, sb)).To(Succeed())
			sr = &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			settle(sr, sb)
			then = time.Now()
			r = &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log, now: func() time.Time { return then }}
			m = &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "api", Identity: "ben", Role: "developer",
					ExpiresAt: &metav1.Time{Time: then.Add(time.Hour)}}}
			Expect(k8sClient.Create(ctx, m)).To(Succeed())
			settle(r, m)
			Expect(rights()).To(Equal([]string{"ben edit"}))
			log.Events = nil
		})
		later := func() { m.Spec.ExpiresAt = &metav1.Time{Time: then.Add(24 * time.Hour)} }

		It("has the role that was taken away and given back", func() {
			edit(m, "ada", edits.Spec, later)
			full(r, m)
			Expect(rights()).To(Equal([]string{"ben edit"}))
			Expect(m.Status.Phase).To(Equal(membershipActive), "they have the role until the end on record")
			edit(m, "ada", edits.Spec, func() { m.Spec.Role = "viewer" })
			full(r, m)
			Expect(rights()).To(BeEmpty())
			Expect(m.Status.Phase).To(Equal(membershipWaits))
			edit(m, "carl", edits.Spec, func() { m.Spec.Role = "developer" })
			full(r, m)
			Expect(rights()).To(BeEmpty())
			settle(r, m)
			Expect(rights()).To(Equal([]string{"ben edit"}))
			Expect(m.Status.Phase).To(Equal(membershipActive))
			Expect(log.Events[1].Details).To(HaveKeyWithValue("reason", waitsReason))
			Expect(log.Events[3].Details).To(HaveKeyWithValue("previous.state", "Replaced"))
			Expect(said()).To(Equal([]string{"MembershipChanged by ada: ben developer", "MembershipReplaced by ada: ben developer",
				"MembershipEdited by ada:", "MembershipGranted by carl: ben developer"}))
		})

		It("has the role that was gone while a higher one waited", func() {
			edit(m, "ada", edits.Spec, later)
			full(r, m)
			edit(m, "ada", edits.Spec, func() { m.Spec.Role = "org-admin" })
			full(r, m)
			edit(m, "ada", edits.Spec, func() { m.Spec.Role = "developer" })
			full(r, m)
			Expect(rights()).To(BeEmpty())
			settle(r, m)
			Expect(rights()).To(Equal([]string{"ben edit"}))
			Expect(said()).To(Equal([]string{"MembershipChanged by ada: ben developer", "MembershipReplaced by ada: ben developer",
				"MembershipGranted by ada: ben developer"}))
		})

		// kubectl get showed the new role beside Active, as if they had it.
		It("is shown as waiting with another role, and still ends on time", func() {
			production := func() []string {
				list := &rbacv1.RoleBindingList{}
				Expect(k8sClient.List(ctx, list, client.InNamespace(name+"-api"), client.MatchingLabels{labelMembership: name})).To(Succeed())
				got := make([]string, 0, len(list.Items))
				for _, rb := range list.Items {
					got = append(got, rb.Subjects[0].Name+" "+rb.RoleRef.Name)
				}
				return got
			}
			edit(m, "ada", edits.Spec, func() { m.Spec.Role = "org-admin" })
			full(r, m)
			Expect(m.Status.Phase).To(Equal(membershipWaits))
			Expect(rights()).To(BeEmpty())
			Expect(production()).To(Equal([]string{"ben view"}), "both roles allow this")
			then = then.Add(2 * time.Hour)
			full(r, m)
			Expect(m.Status.Phase).To(Equal("Expired"))
			Expect(production()).To(BeEmpty())
			settle(r, m)
			Expect(m.Status.Phase).To(Equal("Expired"))
			Expect(said()).To(Equal([]string{"MembershipChanged by ada: ben org-admin", "MembershipExpired" + byController + ": ben org-admin"}))
		})

		It("is shown as over when its end comes", func() {
			then = then.Add(2 * time.Hour)
			for range 2 {
				full(r, m)
				Expect(rights()).To(BeEmpty())
				Expect(m.Status.Phase).To(Equal("Expired"), "kubectl get shows that, and the access is gone")
				Expect(m.Status.RoleBindingRef).To(BeEmpty())
			}
			settle(r, m)
			Expect(m.Status.Phase).To(Equal("Expired"))
			Expect(said()).To(Equal([]string{"MembershipExpired" + byController + ": ben developer"}))
		})

		It("has an end that came while a later one waited", func() {
			end := m.Spec.ExpiresAt.UTC().Format(time.RFC3339)
			edit(m, "ada", edits.Spec, later)
			full(r, m)
			then = then.Add(2 * time.Hour)
			full(r, m)
			Expect(rights()).To(BeEmpty())
			Expect(m.Status.Phase).To(Equal("Expired"))
			settle(r, m)
			Expect(rights()).To(Equal([]string{"ben edit"}))
			Expect(m.Status.Phase).To(Equal(membershipActive))
			Expect(log.Events[1].Details).To(HaveKeyWithValue("expiresAt", end))
			Expect(log.Events[2].Details).To(HaveKeyWithValue("previous.expiresAt", end))
			Expect(said()).To(Equal([]string{"MembershipChanged by ada: ben developer", "MembershipExpired" + byController + ": ben developer",
				"MembershipGranted by ada: ben developer"}))
		})

		It("has an end that somebody set and took back", func() {
			edit(m, "ada", edits.Spec, later)
			full(r, m)
			edit(m, "ada", edits.Spec, func() { m.Spec.ExpiresAt = &metav1.Time{Time: then.Add(-time.Minute)} })
			full(r, m)
			Expect(rights()).To(BeEmpty())
			edit(m, "carl", edits.Spec, later)
			full(r, m)
			settle(r, m)
			Expect(said()).To(Equal([]string{"MembershipChanged by ada: ben developer", "MembershipEdited by ada:",
				"MembershipExpired" + byController + ": ben developer", "MembershipGranted by carl: ben developer"}))
		})

		give := func(user, owner string) {
			edit(sb, user, edits.Spec, func() { sb.Spec.Owner = owner })
			full(sr, sb)
			settle(r, m)
			Expect(rights()).To(BeEmpty())
		}

		It("has the owner of a sandbox who wasn't for a while", func() {
			// What people do in the sandbox waits there, too.
			Expect(saveChange(ctx, k8sClient, sb, *sb.Status.Audited.DeepCopy(),
				newAuditEvent(sb, "ComponentChanged", "ben", auditResultSuccess, map[string]string{}))).To(Succeed())
			give("ada", "carl")
			give("ada", "dora")
			give("olga", "ben")
			settle(sr, sb)
			settle(r, m)
			Expect(rights()).To(Equal([]string{"ben edit"}))
			Expect(said()).To(Equal([]string{"ComponentChanged by ben:", "SandboxOwnerRemoved by ada: ben",
				"SandboxEdited by ada:", "SandboxChanged by olga: ben"}))
		})

		It("doesn't say that somebody lost what they never had", func() {
			give("ada", "carl")
			give("ada", "dora")
			give("olga", "ben")
			settle(sr, sb)
			Expect(said()).To(Equal([]string{"SandboxChanged by ada: carl", "SandboxEdited by ada:", "SandboxChanged by olga: ben"}))

			edit(m, "ada", edits.Spec, func() { m.Spec.Role = "viewer" })
			full(r, m)
			edit(m, "ada", edits.Spec, func() { m.Spec.Role = "org-admin" })
			full(r, m)
			settle(r, m)
			Expect(said()).To(Equal([]string{"MembershipChanged by ada: ben viewer", "MembershipChanged by ada: ben org-admin"}))
		})
	})

	Describe("what a ChoNetwork opens to the internet and lets out", func() {
		var (
			app      *choristerv1alpha1.ChoApplication
			network  *choristerv1alpha1.ChoNetwork
			r        *ChoNetworkReconciler
			from, to string
		)
		BeforeEach(func() {
			app = newApp("api")
			app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{
				Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://i.example"}}},
				Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{
					{Host: "a.example", Port: 443}, {Host: "a.example", Port: 8443}, {Host: "b.example", Port: 443}}},
			}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			newDomainNamespace(name, "api")
			network = &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: name + "-api"},
				Spec: choristerv1alpha1.ChoNetworkSpec{Application: name, Domain: "api",
					Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"a.example", "evil.example"}},
					Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080,
						Auth:   &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{Issuer: "https://i.example", JWKSUri: "https://i.example/k"}},
						Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/open", Auth: "none"}, {Path: "/private"}}}}}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			r = &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: log}
			from, to = name+"/api to ", "internet to "+name+"/api"
		})
		// open lists what the rules in the cluster let through.
		open := func() []string {
			out := []string{}
			for _, gvk := range []schema.GroupVersionKind{httpRouteKind, pathKinds[1]} {
				list := &unstructured.UnstructuredList{}
				list.SetGroupVersionKind(gvk)
				ExpectWithOffset(1, k8sClient.List(ctx, list, client.InNamespace(network.Namespace))).To(Succeed())
				for _, item := range list.Items {
					data, err := json.Marshal(item.Object["spec"])
					ExpectWithOffset(1, err).NotTo(HaveOccurred())
					for _, word := range []string{`"value":"/open"`, `"value":"/new"`, `"port":"443"`, `"port":"8443"`, "a.example", "b.example", "evil", "/private"} {
						if strings.Contains(string(data), word) {
							out = append(out, strings.Trim(strings.TrimPrefix(strings.TrimPrefix(word, `"value":`), `"port":`), `"`))
						}
					}
				}
			}
			return out
		}
		last := func() map[string]string { return log.Events[len(log.Events)-1].Details }

		It("never says that something in a sandbox is open to the internet", func() {
			network.Namespace = name + "-api-sandbox-dana"
			Expect(openedBy(network, nil, []*unstructured.Unstructured{compiler.CompileIngressHTTPRoute(network)})).To(ConsistOf(And(Not(HavePrefix("internet")), HavePrefix("route to sandbox dana of "+name+"/api:8080/open, which has no gateway"))))
			Expect(compiler.EgressPath(network, choristerv1alpha1.EgressTarget{Host: "a.example", Port: 443})).To(Equal("sandbox dana of " + from + "a.example:443"))
		})

		It("opens only what the log has, closes at once, and names who did it", func() {
			refused(r, network)
			Expect(open()).To(BeEmpty())
			settle(r, network)
			Expect(open()).To(Equal([]string{"/open", "443", "8443", "a.example"}))
			Expect(log.Events[0].Result).To(Equal(auditResultStarted), "written before it opens")
			Expect(last()["opened"]).To(Equal(from + "a.example:443, " + from + "a.example:8443, " + to + ":8080/open without a login"))
			Expect(last()["spec"]).To(And(ContainSubstring("evil.example"), ContainSubstring("/private")))
			Expect(events()).To(Equal([]string{"NetworkCreated by unknown"}))

			By("swapping a host and a path while the log is down")
			edit(network, "alice", edits.Spec, func() {
				network.Spec.Egress.Allowlist = []string{"b.example"}
				network.Spec.Ingress.Routes = append(network.Spec.Ingress.Routes, choristerv1alpha1.NetworkRouteSpec{Path: "/new", Auth: "none"})
			})
			refused(r, network)
			Expect(open()).To(Equal([]string{"/open"}))
			refused(r, network)
			Expect(open()).To(Equal([]string{"/open"}), "saved isn't written")
			settle(r, network)
			Expect(open()).To(Equal([]string{"/open", "/new", "443", "b.example"}))
			Expect(last()["opened"]).To(Equal(from + "b.example:443, " + to + ":8080/new without a login"))
			Expect(last()["closed"]).To(Equal(from + "a.example:443, " + from + "a.example:8443"))
			Expect(events()).To(Equal([]string{"NetworkChanged by alice"}))

			By("an outage that changes nothing here, with a repair waiting for the log")
			policy := &unstructured.Unstructured{}
			policy.SetGroupVersionKind(pathKinds[1])
			Expect(k8sClient.Get(ctx, keyOf(network.Namespace, "shop-egress"), policy)).To(Succeed())
			Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
			for range 3 {
				refused(r, network)
				Expect(open()).To(Equal([]string{"/open", "/new", "443", "b.example"}))
			}
			settle(r, network)
			Expect(events()).To(Equal([]string{"NetworkRulesChanged by unknown"}))

			By("the application taking away one host of two, so that the policy keeps its name")
			edit(network, "alice", edits.Spec, func() { network.Spec.Egress.Allowlist = []string{"a.example", "b.example"} })
			settle(r, network)
			log.Events = nil
			app.Spec.Policy.Network.Egress.Allowlist = app.Spec.Policy.Network.Egress.Allowlist[:2]
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			refused(r, network)
			Expect(open()).To(Equal([]string{"/open", "/new", "443", "8443", "a.example"}))
			settle(r, network)
			Expect(last()["closed"]).To(Equal(from + "b.example:443"))
			Expect(events()).To(Equal([]string{"NetworkPathsChanged" + byController}))

			By("several people, and a deletion")
			edit(network, "bob", edits.Spec, func() { network.Spec.Ingress.Port = 9090 })
			edit(network, "carol", edits.Spec, func() { network.Spec.Ingress = nil })
			edit(network, "dave", edits.Deletion, func() {})
			refused(r, network)
			Expect(open()).To(BeEmpty(), "closing doesn't wait")
			settle(r, network)
			Expect(last()["closed"]).To(Equal(from + "a.example:443, " + from + "a.example:8443, " + to + ":8080/new without a login, " + to + ":8080/open without a login"))
			Expect(events()).To(Equal([]string{"NetworkEdited by bob", "NetworkEdited by carol", "NetworkDeleted by dave"}))
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network))).To(BeTrue())
		})

		It("says what a ChoNetwork was that it never saw before somebody deleted it", func() {
			edit(network, "alice", edits.Spec, func() { // The webhook gives it the finalizer, see NetworkFinalizer.
				network.Finalizers = []string{choristerv1alpha1.NetworkFinalizer}
				network.Spec.Ingress.Port = 9090
			})
			edit(network, "bob", edits.Deletion, func() {})
			refused(r, network)
			refused(r, network)
			settle(r, network)
			Expect(open()).To(BeEmpty())
			Expect(log.Events[0].Details).To(And(HaveKeyWithValue("spec", ContainSubstring(`"port":9090`)), Not(HaveKey("opened"))))
			Expect(last()).NotTo(HaveKey("closed"))
			Expect(events()).To(Equal([]string{"NetworkCreated by alice", "NetworkDeleted by bob"}))
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network))).To(BeTrue())

			By("one that nobody noted, as the webhooks were off")
			network = network.DeepCopy()
			network.ObjectMeta = metav1.ObjectMeta{Name: "shop", Namespace: network.Namespace, Finalizers: []string{choristerv1alpha1.NetworkFinalizer}}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			Expect(k8sClient.Delete(ctx, network)).To(Succeed())
			settle(r, network)
			Expect(events()).To(Equal([]string{"NetworkCreated by unknown", "NetworkDeleted by unknown"}))
		})

		It("opens what the application allows when the log has that change", func() {
			network.Spec.Ingress = nil
			network.Spec.Egress.Allowlist = []string{"a.example", "b.example"}
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			allowed := app.Spec.Policy.Network.Egress.Allowlist
			allow := func(targets ...choristerv1alpha1.EgressTarget) {
				GinkgoHelper()
				app.Spec.Policy.Network.Egress.Allowlist = targets
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
				approved(app)
			}
			ready := func() *metav1.Condition {
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
				return meta.FindStatusCondition(network.Status.Conditions, "Ready")
			}
			allow(allowed[0])
			putOnRecord(app)
			settle(r, network)
			Expect(open()).To(Equal([]string{"443", "a.example"}))
			_ = events()

			By("adding a host, and a port, to those of a policy that is there already")
			allow(allowed...)
			settle(r, network)
			Expect(open()).To(Equal([]string{"443", "a.example"}))
			Expect(ready().Reason).To(Equal("WaitingForAuditLog"))
			Expect(ready().Message).To(HaveSuffix(": " + from + "a.example:8443, " + from + "b.example:443"))
			Expect(events()).To(BeEmpty())
			app.Status.Audited = &choristerv1alpha1.AuditedState{Generation: app.Generation, Pending: []string{"{}"}}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			settle(r, network)
			Expect(open()).To(Equal([]string{"443", "a.example"}), "saved isn't written")
			putOnRecord(app)
			settle(r, network)
			Expect(open()).To(Equal([]string{"443", "8443", "a.example", "b.example"}))
			Expect(ready().Reason).To(Equal("Reconciled"))
			Expect(events()).To(Equal([]string{"NetworkPathsChanged" + byController}))

			By("taking a host away and allowing it again while the log is down")
			allow(allowed[:2]...)
			refused(r, network) // This one saves an event, so from now on nothing new is saved.
			allow(allowed[0])
			refused(r, network)
			Expect(open()).To(Equal([]string{"443", "a.example"}))
			allow(allowed...)
			refused(r, network)
			Expect(open()).To(Equal([]string{"443", "a.example"}), "what was closed waits like what was never open")
			settle(r, network)
			Expect(open()).To(Equal([]string{"443", "a.example"}))
			putOnRecord(app)
			settle(r, network)
			Expect(open()).To(Equal([]string{"443", "8443", "a.example", "b.example"}))

			By("taking a host away and allowing it again in the ChoNetwork itself, while the log is down")
			_ = events()
			edit(network, "alice", edits.Spec, func() { network.Spec.Egress.Allowlist = []string{"a.example", "other.example"} })
			refused(r, network)
			edit(network, "alice", edits.Spec, func() { network.Spec.Egress.Allowlist = []string{"other.example"} })
			refused(r, network)
			Expect(open()).To(BeEmpty())
			edit(network, "bob", edits.Spec, func() { network.Spec.Egress.Allowlist = []string{"a.example", "b.example"} })
			refused(r, network)
			Expect(open()).To(BeEmpty())
			settle(r, network)
			Expect(last()["closed"]).To(Equal(from + "a.example:443, " + from + "a.example:8443"))
			Expect(last()["opened"]).To(Equal(from + "a.example:443, " + from + "a.example:8443, " + from + "b.example:443"))
			Expect(last()["order"]).NotTo(BeEmpty())
			Expect(open()).To(Equal([]string{"443", "8443", "a.example", "b.example"}))
		})

		It("reopens after an isolation when the log has that it was lifted", func() {
			all := []string{"/open", "443", "8443", "a.example"}
			isolate := func(what, value string) {
				GinkgoHelper()
				edit(app, "alice", what+"api", func() { metav1.SetMetaDataAnnotation(&app.ObjectMeta, "chorister.dev/isolate-api", value) })
			}
			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			settle(reconciler, app)
			settle(r, network)
			Expect(open()).To(Equal(all))

			By("isolating it, which doesn't wait")
			isolate(edits.Isolated, "true")
			settle(r, network)
			Expect(open()).To(BeEmpty())
			settle(reconciler, app)

			By("lifting it before the controller of the application has noticed")
			isolate(edits.Restored, "false")
			settle(r, network)
			Expect(open()).To(BeEmpty())
			Expect(meta.FindStatusCondition(network.Status.Conditions, "Ready").Message).To(And(
				ContainSubstring("evil.example"), HaveSuffix(from+"a.example:443, "+from+"a.example:8443, "+to+":8080/open without a login")))
			refused(reconciler, app)
			settle(r, network)
			Expect(open()).To(BeEmpty(), "saved isn't written")
			settle(reconciler, app)
			settle(r, network)
			Expect(open()).To(Equal(all))

			By("isolating and lifting it before that controller looks")
			isolate(edits.Isolated, "true")
			settle(r, network)
			isolate(edits.Restored, "false")
			settle(r, network)
			Expect(open()).To(BeEmpty())
			_ = events()
			settle(reconciler, app)
			settle(r, network)
			Expect(open()).To(Equal(all))
			Expect(events()).To(Equal([]string{"DomainIsolated by alice", "DomainRestored by alice", "NetworkPathsChanged" + byController}))
		})

		It("names every path, also if there are too many for one event", func() {
			hosts := make([]string, 0, 300)
			for i := range 300 {
				hosts = append(hosts, fmt.Sprintf("host-with-a-rather-long-name-%03d.example", i))
				app.Spec.Policy.Network.Egress.Allowlist = append(app.Spec.Policy.Network.Egress.Allowlist, choristerv1alpha1.EgressTarget{Host: hosts[i], Port: 443})
			}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			network.Spec.Egress.Allowlist = hosts
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			settle(r, network)
			opened := make([]string, 0, 301)
			for _, e := range log.GetEvents() {
				opened = append(opened, strings.Split(e.Details["opened"], ", ")...)
			}
			for _, host := range hosts {
				Expect(opened).To(ContainElement(from + host + ":443"))
			}
			Expect(len(events())).To(BeNumerically("<", 5))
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
		Expect(events()).To(Equal([]string{"DomainNamespaceDeleted by unknown", "ApplicationDeleted by unknown"}))
	})

	// A deletion raises the generation by one. It can come while chorister works on an object
	// that it read before.
	It("doesn't take a deletion for a change of the spec", func() {
		app := newApp("api")
		app.Finalizers = []string{"test/keep"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(&ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}, app)
		meta := metav1.ObjectMeta{Name: name, Namespace: ns, Finalizers: []string{"test/keep"}}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: meta}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		Expect(auditSpec(ctx, k8sClient, log, network, network.Spec)).To(Succeed())
		member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta,
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "api", Identity: "alice", Role: "viewer"}}
		Expect(k8sClient.Create(ctx, member)).To(Succeed())
		Expect(auditMembership(ctx, k8sClient, log, member, membershipActive, "")).To(Succeed())
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: meta,
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "a", Owner: "alice"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		Expect(auditSandbox(ctx, k8sClient, log, sandbox, nil)).To(Succeed())
		Expect(events()).To(HaveLen(4))

		for _, obj := range []client.Object{app, network, member, sandbox} {
			before := obj.GetGeneration()
			Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			Expect(obj.GetGeneration()).To(Equal(before + 1))
			switch o := obj.(type) {
			case *choristerv1alpha1.ChoDomainMembership:
				Expect(auditMembership(ctx, k8sClient, log, o, membershipActive, "")).To(Succeed())
			case *choristerv1alpha1.ChoSandbox:
				Expect(auditSandbox(ctx, k8sClient, log, o, nil)).To(Succeed())
			default:
				Expect(auditSpec(ctx, k8sClient, log, o, specOf(o).Interface())).To(Succeed())
			}
			Expect(events()).To(BeEmpty(), "%T", obj)
			Expect(onRecord(obj)).To(BeFalse(), "nothing may open for what goes")
			obj.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, obj)).To(Succeed())
		}
	})

	It("records a change without a note that came right before the deletion", func() {
		app := newApp("api")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		events()
		app.Spec.Owners = []string{"mallory@example.com"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		edit(app, "alice", edits.NewPassword+"api/main", func() {})
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		settle(r, app)
		Expect(log.Events[1].Details).To(HaveKeyWithValue("spec", ContainSubstring("mallory@example.com")))
		Expect(events()).To(Equal([]string{"ApplicationEdited by alice", "ApplicationChanged by unknown",
			"DomainNamespaceDeleted by unknown", "ApplicationDeleted by unknown"}))
	})

	It("records a change with a note right before the deletion once", func() {
		app := newApp("api")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		events()
		edit(app, "alice", edits.Spec, func() { app.Spec.Owners = []string{"bob@example.com"} })
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		settle(r, app)
		Expect(events()).To(Equal([]string{"ApplicationEdited by alice", "DomainNamespaceDeleted by unknown", "ApplicationDeleted by unknown"}))
	})

	It("doesn't take an event for a retry because somebody put an old status back", func() {
		app := newApp("api", "web")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		old := app.Status.DeepCopy()
		ids := map[string]map[string]string{log.Events[0].ID: log.Events[0].Details}
		log.Events = nil
		for i, owner := range []string{"a@example.com", "b@example.com", "c@example.com"} {
			app.Status = *old.DeepCopy()
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			app.Spec.Owners = []string{owner}
			app.Annotations = map[string]string{"chorister.dev/isolate-api": strconv.FormatBool(i%2 == 0)}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			settle(r, app)
			for _, e := range log.GetEvents() {
				if isIncident(e) && ids[e.ID] != nil { // The old status knows nothing of it, so it is reported again.
					Expect(e.Details).To(Equal(ids[e.ID]), "the log takes %s of round %d for another one", e.Action, i)
					continue
				}
				Expect(ids).NotTo(HaveKey(e.ID), "the log leaves out %s of round %d", e.Action, i)
				ids[e.ID] = e.Details
			}
			Expect(events()).To(ContainElement("ApplicationChanged by unknown"))
		}
	})

	It("shows what changed in a long spec, and all of it", func() {
		app := newApp("api", "web")
		for i := range 600 {
			app.Spec.Owners = append(app.Spec.Owners, fmt.Sprintf("somebody-%d@example.com", i))
		}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		created := audit.AsLogged(log.Events[0]).Details
		Expect(created["spec"]).To(And(ContainSubstring("requiredApprovers"), ContainSubstring("somebody-599@example.com"), ContainSubstring(`"name":"web"`)))
		Expect(created).NotTo(HaveKey("changed"))

		app.Annotations = map[string]string{"chorister.dev/isolate-api": "true"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		log.Events = nil
		app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
		app.Spec.Domains = app.Spec.Domains[:1]
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		changed := audit.AsLogged(log.Events[0]).Details
		Expect(changed["changed"]).To(Equal("policy, domains[web]"))
		Expect(changed["spec"]).To(ContainSubstring("somebody-599@example.com"))
		Expect(changed["spec.policy"]).To(ContainSubstring("viewer"))
		Expect(changed["spec.domains[web]"]).To(Equal("removed"))
		Expect(changed["specHash"]).NotTo(Equal(created["specHash"]))
		Expect(changed).NotTo(HaveKey("spec.owners"))

		By("not calling a change that was undone another order")
		log.Events = nil
		app.Spec.Policy.Promotion.AllowedRoles = []string{"org-admin"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		undone := log.Events[len(log.Events)-1]
		Expect(undone.Action).To(Equal("ApplicationChanged"))
		Expect(undone.Details).To(HaveKeyWithValue("undone", undoneReason))
		Expect(undone.Details).NotTo(HaveKey("changed"))
	})

	It("shows all of a spec in which somebody wrote the first line of a private key", func() {
		app := newApp("api", "web")
		app.Spec.Owners = append(app.Spec.Owners, "-----BEGIN PRIVATE KEY-----")
		app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(r, app)
		shown := &choristerv1alpha1.ChoApplicationSpec{}
		created := audit.AsLogged(log.Events[0]).Details
		Expect(json.Unmarshal([]byte(created["spec"]), shown)).To(Succeed(), created["spec"])
		Expect(shown.Policy.Promotion.AllowedRoles).To(Equal([]string{"viewer"}))
		Expect(shown.Domains).To(HaveLen(2))

		By("changing it, with more than is shown twice")
		log.Events = nil
		app.Spec.Policy.Promotion.AllowedRoles = []string{"developer"}
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{}}
		for i := range 1000 {
			app.Spec.Policy.Network.Egress.Allowlist = append(app.Spec.Policy.Network.Egress.Allowlist,
				choristerv1alpha1.EgressTarget{Host: fmt.Sprintf("host-%d.example.com", i), Port: 443})
		}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		changed := audit.AsLogged(log.Events[0]).Details
		*shown = choristerv1alpha1.ChoApplicationSpec{}
		Expect(json.Unmarshal([]byte(changed["spec"]), shown)).To(Succeed())
		Expect(shown.Policy).To(Equal(app.Spec.Policy))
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

	// Letters that nobody can pack, about size bytes of them.
	noise := func(size int) (texts []string) {
		for range size / 29 {
			texts = append(texts, rand.Text())
		}
		return texts
	}

	It("has a change whole in Loki, however big somebody made it", func() {
		loki := lokitest.New(GinkgoTB())
		defer func() {
			head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: audit.HeadName}}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, head))).To(Succeed())
		}()
		logger := audit.NewChainLogger(k8sClient, audit.NewLokiLogger(loki.URL))
		recorded := func(action, resource string) audit.Record {
			head, err := audit.ReadHead(ctx, k8sClient)
			Expect(err).NotTo(HaveOccurred())
			excerpt := &audit.Excerpt{Head: head, After: head, Whole: true, Read: time.Now()}
			for _, text := range loki.Texts() {
				excerpt.Lines = append(excerpt.Lines, audit.Line{Time: time.Now(), Text: text})
			}
			Expect(excerpt.Verify().Problems).To(BeEmpty())
			all := slices.DeleteFunc(excerpt.Records(), func(e audit.Record) bool { return e.Action != action || e.Resource != resource })
			Expect(all).NotTo(BeEmpty())
			return all[len(all)-1]
		}

		By("editing an application twice, so that the event has what is in force, too")
		app := newApp("api")
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: logger}
		settle(r, app)
		const most = 250 << 10 // The webhook lets 256 KiB in.
		app.Spec.Owners = append(noise(most), "owner@example.com")
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		settle(r, app)
		spec, err := json.Marshal(app.Spec)
		Expect(err).NotTo(HaveOccurred())
		changed := recorded("ApplicationChanged", "ChoApplication/"+app.Name)
		Expect(changed.Details["spec"]).To(Equal(string(spec)))
		Expect(changed.Details).To(And(HaveKey("inForce"), HaveKeyWithValue("changed", "policy, owners"), Not(HaveKey(audit.DetailLinesMissing))))

		By("filling a sandbox with big components at once")
		namespace := SandboxNamespace(app.Name, "api", "big")
		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "big", Owner: "alice"}}
		Expect(k8sClient.Create(ctx, sb)).To(Succeed())
		sandboxes := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: logger}
		settle(sandboxes, sb)
		for i := range 6 {
			c := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("web-%d", i), Namespace: namespace},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: name, Domain: "api", Image: "good:1"}}
			for _, text := range noise(most / 2) { // with {"name":"","value":""} it is twice that
				c.Spec.Env = append(c.Spec.Env, corev1.EnvVar{Name: text, Value: "x"})
			}
			Expect(k8sClient.Create(ctx, c)).To(Succeed())
		}
		settle(sandboxes, sb)
		for i := range 6 {
			c := &choristerv1alpha1.ChoCompute{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: fmt.Sprintf("web-%d", i)}, c)).To(Succeed())
			created := recorded(actionComponentCreated, "ChoCompute/"+c.Name)
			shown, err := shownSpec(c)
			Expect(err).NotTo(HaveOccurred())
			Expect(created.Details["spec"] == shown && strings.Contains(shown, c.Spec.Env[len(c.Spec.Env)-1].Name)).To(BeTrue(), "the component isn't whole")
		}

		By("keeping a change in little room while the log is away: a quotation mark takes eight bytes in a status otherwise")
		app.Spec.Owners = []string{strings.Repeat(`"`, most/2), "owner@example.com"}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		away := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewFailingLogger(errors.New("loki is down"))}
		_, err = away.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).To(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(app.Status.Audited.Pending).To(HaveLen(1))
		Expect(len(app.Status.Audited.Pending[0])).To(BeNumerically("<", most/10))
		settle(r, app)
		spec, err = json.Marshal(app.Spec)
		Expect(err).NotTo(HaveOccurred())
		Expect(recorded("ApplicationChanged", "ChoApplication/"+app.Name).Details["spec"]).To(Equal(string(spec)))

		By("saying why a change isn't in force that came past the webhook and has no room in the status")
		app.Spec.Owners = append(noise(1000<<10), "owner@example.com")
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).To(MatchError(ContainSubstring("audit write failed")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(meta.FindStatusCondition(app.Status.Conditions, conditionAuditReady).Message).To(ContainSubstring("the API server stores 1.5 MiB at most"))
	})

	It("says that an application is gone before another one gets its name", func() {
		loki := lokitest.New(GinkgoTB())
		defer func() {
			head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: audit.HeadName}}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, head))).To(Succeed())
		}()
		logger := audit.NewChainLogger(k8sClient, audit.NewLokiLogger(loki.URL))
		Expect(logger.Log(ctx, audit.Event{ID: "first", Action: "First"})).To(Succeed())
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: logger}
		spec := newApp("api").Spec
		newOne := func() *choristerv1alpha1.ChoApplication { // Only those in this namespace count.
			return &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name + "-gone", Namespace: "cho-system"}, Spec: spec}
		}
		app, again := newOne(), newOne()
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		settle(r, app)

		app.Finalizers = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		settle(r, again)
		again.Finalizers = nil
		Expect(k8sClient.Update(ctx, again)).To(Succeed())
		Expect(k8sClient.Delete(ctx, again)).To(Succeed())
		var said []string
		for _, text := range loki.Texts() {
			if e := eventIn(text); e.Resource == "ChoApplication/"+app.Name {
				said = append(said, e.Action)
			}
		}
		Expect(said).To(Equal([]string{"ApplicationCreated", "ApplicationGone", "ApplicationCreated"}))
	})

	// Whoever has the token of chorister's pod can give somebody access with it. chorister never edits
	// these objects and never makes one, and deletes them for two reasons only.
	It("tells what somebody did with chorister's own account from what chorister does itself", func() {
		meta := func(kind, n string) metav1.ObjectMeta {
			list, err := edits.Add(nil, 0, edits.Edit{User: auditActorController, What: edits.Spec, At: time.Now(), Generation: 1})
			Expect(err).NotTo(HaveOccurred())
			object := metav1.ObjectMeta{Name: n, Namespace: ns}
			if kind == "ChoCluster" {
				object.Namespace = ""
			}
			object.Annotations = map[string]string{edits.Annotation: edits.Encode(edits.Typed{Object: &object, Kind: kind}, list)}
			return object
		}
		// said returns the events, with a star for the note that somebody used the account.
		said := func() []string {
			list := make([]string, 0, len(log.Events))
			for _, e := range log.GetEvents() {
				entry := e.Action + " by " + e.Actor
				if e.Details["account"] == edits.OwnAccount {
					entry += " *"
				}
				Expect(e.Details["note"]).NotTo(ContainSubstring("on record already"), entry)
				list = append(list, entry)
			}
			log.Events = nil
			return list
		}
		const used = byController + " *"
		app := newApp("api", "web")
		ar := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		mr := &ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		sr := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		pr := &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		cr := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		settle(ar, app)
		log.Events = nil

		member := func(n string) *choristerv1alpha1.ChoDomainMembership {
			return &choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta("ChoDomainMembership", name+n),
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "api", Identity: "mallory", Role: "viewer"}}
		}
		sandbox := func(n string) *choristerv1alpha1.ChoSandbox {
			return &choristerv1alpha1.ChoSandbox{ObjectMeta: meta("ChoSandbox", name+n),
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "x" + n, Owner: "mallory"}}
		}
		m, sb := member(""), sandbox("")
		request := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta("ChoPromotionRequest", name),
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: name, Domain: "api", Sandbox: "x", RequestedBy: "system:serviceaccount:cho-system:x"}}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: name}}
		create := func(obj client.Object) func() {
			return func() { ExpectWithOffset(1, k8sClient.Create(ctx, obj)).To(Succeed()) }
		}
		change := func(obj client.Object, what string, how func()) func() {
			return func() { edit(obj, auditActorController, what, how) }
		}
		isolate := func(value string) func() {
			return func() { app.Annotations["chorister.dev/isolate-api"] = value }
		}
		for _, step := range []struct {
			what string
			r    reconcile.Reconciler
			obj  client.Object
			do   func()
			said []string
		}{
			{"gives access", mr, m, create(m), []string{"MembershipGranted" + used}},
			{"gives more of it", mr, m, change(m, edits.Spec, func() { m.Spec.Role = "org-admin" }), []string{"MembershipChanged" + used}},
			{"ends it: the end itself is chorister's", mr, m, change(m, edits.Spec, func() { m.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(-time.Hour)} }),
				[]string{"MembershipEdited" + used, "MembershipExpired" + byController}},
			{"deletes the membership", mr, m, change(m, edits.Deletion, func() {}), []string{"MembershipRemoved" + used}},
			{"asks for fewer approvals", ar, app, change(app, edits.Spec, func() { app.Spec.Policy.Promotion.RequiredApprovers = 2 }), []string{"ApplicationChanged" + used}},
			{"isolates", ar, app, change(app, edits.Isolated+"api", isolate("true")), []string{"DomainIsolated" + used}},
			{"lifts that", ar, app, change(app, edits.Restored+"api", isolate("false")), []string{"DomainRestored" + used}},
			{"removes a domain", ar, app, change(app, edits.RemovedDomain+"web", func() { app.Spec.Domains = app.Spec.Domains[:1] }),
				[]string{"ApplicationChanged" + used, "DomainNamespaceDeleted" + used}},
			{"makes a sandbox", sr, sb, create(sb), []string{"SandboxCreated" + used}},
			{"gives it to somebody", sr, sb, change(sb, edits.Spec, func() { sb.Spec.Owner = "carl" }), []string{"SandboxChanged" + used}},
			{"asks for a promotion", pr, request, create(request), []string{"PromotionRequested by system:serviceaccount:cho-system:x *"}},
			{"deletes the request", pr, request, change(request, edits.Deletion, func() {}), []string{"PromotionDeleted" + used}},
			{"deletes the sandbox", sr, sb, change(sb, edits.Deletion, func() {}), []string{"SandboxDestroyed" + used}},
			{"makes a cluster", cr, cluster, func() { cluster.Annotations = meta("ChoCluster", cluster.Name).Annotations; create(cluster)() }, nil},
			{"changes it", cr, cluster, change(cluster, edits.Spec, func() { cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Enabled: new(bool)} }), []string{"ClusterChanged" + used}},
			{"deletes it", cr, cluster, change(cluster, edits.Deletion, func() {}), []string{"ClusterDeleted" + used}},
		} {
			By("somebody " + step.what)
			step.do()
			settle(step.r, step.obj)
			got := said()
			if step.said == nil {
				Expect(got).To(ContainElement("ClusterCreated" + used)) // among those about the rules
				continue
			}
			Expect(got).To(Equal(step.said), step.what)
		}

		By("chorister deletes an idle sandbox itself")
		days := 1
		edit(app, "alice", edits.Spec, func() { app.Spec.Policy.Sandbox = &choristerv1alpha1.SandboxPolicy{MaxIdleDays: &days} })
		settle(ar, app)
		idle := sandbox("-idle")
		Expect(k8sClient.Create(ctx, idle)).To(Succeed())
		settle(sr, idle)
		webhooksSeen(48 * time.Hour)
		longIdle(idle)
		Expect(k8sClient.Status().Update(ctx, idle)).To(Succeed())
		log.Events = nil
		settle(noting{sr, sr.Client, func(c client.Client) { sr.Client = c }}, idle)
		Expect(said()).To(Equal([]string{"SandboxAutoDestroyed" + byController}))

		By("chorister deletes what names an application that somebody else deletes")
		m, sb, request = member("-last"), sandbox("-last"), request.DeepCopy()
		request.ObjectMeta = meta("ChoPromotionRequest", name+"-last")
		for _, obj := range []client.Object{m, sb, request} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		settle(mr, m)
		settle(sr, sb)
		settle(pr, request)
		log.Events = nil
		edit(app, "frank", edits.Deletion, func() {})
		settle(noting{ar, ar.Client, func(c client.Client) { ar.Client = c }}, app)
		settle(mr, m)
		settle(sr, sb)
		settle(pr, request)
		settle(ar, app)
		Expect(said()).To(Equal([]string{"DomainNamespaceDeleted by frank", "MembershipRemoved by frank", "SandboxDestroyed by frank",
			"PromotionDeleted by frank", "ApplicationDeleted by frank"}))
	})

	It("records sandboxes from creation to their end", func() {
		app := newApp("api")
		days := 1
		app.Spec.Policy.Sandbox = &choristerv1alpha1.SandboxPolicy{MaxIdleDays: &days}
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)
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
			} else { // the same, and the log is still down
				sb.Spec.Owner = "bob"
				Expect(k8sClient.Update(ctx, sb)).To(Succeed())
				refused(r, sb)
				webhooksSeen(48 * time.Hour)
				longIdle(sb)
				Expect(k8sClient.Status().Update(ctx, sb)).To(Succeed())
				log.broken = true
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sb)})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sb), sb)).To(Succeed())
				Expect(sb.DeletionTimestamp).NotTo(BeNil(), "this takes the rights in it away")
				refused(r, sb)
				Expect(k8sClient.Get(ctx, sbNs, &corev1.Namespace{})).To(Succeed(), "it is destroyed once that is on record")
				settle(r, sb)
				Expect(log.Events).NotTo(BeEmpty())
				Expect(log.Events[0].Action).To(Equal("SandboxChanged"))
				log.Events = log.Events[1:]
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
				ExpectWithOffset(1, err).To(MatchError(Or(ContainSubstring("already belongs to ChoApplication/team/other"),
					ContainSubstring(`changed its annotation chorister.dev/owner to "ChoApplication/team/other"`)))) // It had been the application's.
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
		Expect(events()).To(Equal([]string{actionPutRight + " by unknown"}), "chorister didn't make this one, and it had no Pod Security level")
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
		Expect(log.Events[len(log.Events)-1].Details).To(HaveKeyWithValue("note", "it never had a namespace, and nobody had rights by it"))
		Expect(events()).To(Equal([]string{"SandboxDeleted by unknown"})) // The evidence takes SandboxDestroyed for the end of the sandbox of that name.

		By("a sandbox that gets its namespace after all")
		sb = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}, Spec: sb.Spec}
		Expect(k8sClient.Create(ctx, sb)).To(Succeed())
		retry(sr, sb)
		sandboxNs.Annotations[ownership.Annotation] = ownership.ForSandbox(sb).Owner
		Expect(k8sClient.Update(ctx, sandboxNs)).To(Succeed())
		settle(sr, sb)
		// The namespace was there before the sandbox had it, so nobody knows who made what is in it.
		Expect(events()).To(Equal([]string{"SandboxRefused" + byController, "SandboxCreated by unknown", actionPutRight + " by unknown", "SandboxEditorsRefused by unknown"}))

		By("and that loses it before it goes")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandboxNs), sandboxNs)).To(Succeed())
		sandboxNs.Annotations[ownership.Annotation] = "ChoApplication/team/other"
		Expect(k8sClient.Update(ctx, sandboxNs)).To(Succeed())
		retry(sr, sb)
		Expect(sb.Status.Namespace).To(BeEmpty())
		Expect(k8sClient.Delete(ctx, sb)).To(Succeed())
		settle(sr, sb)
		Expect(log.Events[len(log.Events)-1].Details).To(HaveKeyWithValue("note", HavePrefix("it had a namespace before, and lost it")))
		Expect(events()).To(ContainElement("SandboxDeleted by unknown"))
	})
})

// freshCopy returns a copy that can be created even if obj came from the API server.
// noting reconciles with a client that leaves the note of the webhook when chorister deletes.
type noting struct {
	reconcile.Reconciler
	c   client.Client
	set func(client.Client)
}

func (n noting) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	n.set(notingClient{n.c})
	defer n.set(n.c)
	return n.Reconciler.Reconcile(ctx, req)
}

type notingClient struct{ client.Client }

func (c notingClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if len(obj.GetFinalizers()) > 0 {
		there := obj.DeepCopyObject().(client.Object)
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), there); err != nil {
			return err
		}
		list, err := edits.Add(edits.Of(there), 0, edits.Edit{User: auditActorController, What: edits.Deletion, At: time.Now()})
		if err != nil {
			return err
		}
		there.SetAnnotations(map[string]string{edits.Annotation: edits.Encode(there, list)})
		if err := c.Update(ctx, there); err != nil {
			return err
		}
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func freshCopy(obj runtime.Object) client.Object {
	c := obj.DeepCopyObject().(client.Object)
	c.SetResourceVersion("")
	return c
}
