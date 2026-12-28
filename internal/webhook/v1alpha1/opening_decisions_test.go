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
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// The command line checks an approval before it sends it, with the same code as the webhook. Here
// everything goes straight to the API server, as with curl, so only the webhook can refuse it.
var _ = Describe("Decisions about an opening request, past the command line", func() {
	const ann, ben, dora, mallory = "ann@x", "ben@x", "dora@x", "mallory@x"
	const account = "system:serviceaccount:argocd:argocd"
	const web, db, admin = "web", "db", "domain-admin"

	var app *choristerv1alpha1.ChoApplication
	var req *choristerv1alpha1.ChoOpeningRequest
	n := 0

	// as is a client of a user whom RBAC allows everything, so that the webhook has the last word.
	as := func(user string) client.Client {
		config := rest.CopyConfig(cfg)
		config.QPS = -1
		config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
		c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return c
	}
	// seen waits until the webhooks know obj as it is now. Before that, they refuse everything, for another reason.
	seen := func(obj client.Object) {
		EventuallyWithOffset(2, func() string {
			now := obj.DeepCopyObject().(client.Object)
			if err := webhookClient.Get(ctx, client.ObjectKeyFromObject(obj), now); err != nil {
				return err.Error()
			}
			return now.GetResourceVersion()
		}).Should(Equal(obj.GetResourceVersion()))
	}
	members := 0
	// member makes a membership that is in the audit log, unless change makes another one of it.
	member := func(user, role, domain string, change ...func(*choristerv1alpha1.ChoDomainMembership)) {
		members++
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("decides-%d", members), Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: domain, Identity: user, Role: role}}
		m.Status.Audited = &choristerv1alpha1.AuditedState{Generation: 1}
		for _, c := range change {
			c(m)
		}
		status := m.Status
		ExpectWithOffset(1, as("admin@x").Create(ctx, m)).To(Succeed())
		m.Status = status
		ExpectWithOffset(1, k8sClient.Status().Update(ctx, m)).To(Succeed())
		seen(m)
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, m)).To(Succeed()) })
	}
	by := func(user, role string) choristerv1alpha1.PromotionApproval {
		return choristerv1alpha1.PromotionApproval{Approver: user, Role: role, ApprovedAt: metav1.Now()}
	}
	// sends changes the status of the request as user, with nothing in between.
	sends := func(user string, change func(*choristerv1alpha1.ChoOpeningRequestStatus)) error {
		now := &choristerv1alpha1.ChoOpeningRequest{}
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(req), now)).To(Succeed())
		change(&now.Status)
		return as(user).Status().Update(ctx, now)
	}
	approves := func(user string, approvals ...choristerv1alpha1.PromotionApproval) error {
		return sends(user, func(s *choristerv1alpha1.ChoOpeningRequestStatus) { s.Approvals = append(s.Approvals, approvals...) })
	}
	rejects := func(user string, rejection choristerv1alpha1.PromotionRejection) error {
		return sends(user, func(s *choristerv1alpha1.ChoOpeningRequestStatus) {
			s.Phase, s.Rejection = choristerv1alpha1.OpeningRejected, &rejection
		})
	}
	rejection := func(user, role string) choristerv1alpha1.PromotionRejection {
		return choristerv1alpha1.PromotionRejection{RejectedBy: user, Role: role, RejectedAt: metav1.Now()}
	}
	// decided is what the API server has.
	decided := func() choristerv1alpha1.ChoOpeningRequestStatus {
		now := &choristerv1alpha1.ChoOpeningRequest{}
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(req), now)).To(Succeed())
		return now.Status
	}
	phase := func(phase string) {
		ExpectWithOffset(1, asController(req, func(s *choristerv1alpha1.ChoOpeningRequestStatus) { s.Phase = phase })).To(Succeed())
	}

	BeforeEach(func() {
		n++
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("decide%d", n), Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@x"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"org-admin", admin}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: web}, {Name: db}},
				Links:   []choristerv1alpha1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 8080, Consumers: []string{web}}}}}
		Expect(as(ann).Create(ctx, app)).To(Succeed())
		seen(app)
		req = &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-opens", Namespace: "default"}, Spec: opening.Request(app)}
		Expect(k8sClient.Create(ctx, req)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, req))).To(Succeed())
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		})
		member(ben, admin, web)
		member(dora, "org-admin", db)
		phase(choristerv1alpha1.OpeningPending)
	})

	It("takes approvals and a rejection of those who may give them", func() {
		Expect(approves(ben, by(ben, admin))).To(Succeed())
		Expect(approves(dora, by(dora, "org-admin"))).To(Succeed(), "an org-admin decides about every domain")
		approvals := decided().Approvals
		Expect(approvals).To(HaveLen(2))
		for _, a := range approvals {
			Expect(approval.OpeningSealed(req, a)).To(BeTrue(), "the approval of %s has a seal", a.Approver)
		}
		member("dan@x", admin, web)
		Expect(rejects("dan@x", rejection("dan@x", admin))).To(Succeed())
		rejected := req.DeepCopy()
		rejected.Status = decided()
		Expect(rejected.Status.Rejection).To(HaveField("RejectedBy", "dan@x"))
		Expect(approval.OpeningRejectionSealed(rejected)).To(BeTrue())
	})

	It("puts its seal on a decision that comes without the UID of the request", func() {
		now := &choristerv1alpha1.ChoOpeningRequest{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(req), now)).To(Succeed())
		sent := bare(now)
		sent.ResourceVersion = now.ResourceVersion
		sent.Status.Approvals = append(sent.Status.Approvals, by(ben, admin))
		Expect(as(ben).Status().Update(ctx, sent)).To(Succeed())
		Expect(decided().Approvals).To(HaveLen(1))
		Expect(approval.OpeningSealed(req, decided().Approvals[0])).To(BeTrue())

		member("dan@x", admin, web)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(req), now)).To(Succeed())
		sent = bare(now)
		sent.ResourceVersion = now.ResourceVersion
		sent.Status.Phase, sent.Status.Rejection = choristerv1alpha1.OpeningRejected, ptr.To(rejection("dan@x", admin))
		Expect(as("dan@x").Status().Update(ctx, sent)).To(Succeed())
		rejected := req.DeepCopy()
		rejected.Status = decided()
		Expect(approval.OpeningRejectionSealed(rejected)).To(BeTrue())
	})

	It("lets the controller take out an approval that it never let in, and no other", func() {
		// Nobody can get a forged one past the webhook that the API server asks, so this one is asked directly.
		v := &ChoOpeningRequestValidator{Client: webhookClient, ControllerUser: "chorister"}
		asked := admission.NewContextWithRequest(ctx, admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{UserInfo: authenticationv1.UserInfo{Username: "chorister"}}})
		good, forged := by(ben, admin), by(dora, "org-admin")
		approval.SealOpening(req, &good)
		before, after := req.DeepCopy(), req.DeepCopy()
		before.Status.Approvals = []choristerv1alpha1.PromotionApproval{forged, good}
		after.Status.Approvals = []choristerv1alpha1.PromotionApproval{good}
		_, err := v.ValidateUpdate(asked, before, after)
		Expect(err).NotTo(HaveOccurred())
		for _, wrong := range [][]choristerv1alpha1.PromotionApproval{nil, {forged}} {
			after.Status.Approvals = wrong
			_, err = v.ValidateUpdate(asked, before, after)
			Expect(err).To(MatchError(ContainSubstring("approvals stay as they are")))
		}
	})

	// What a dry run gives out could be written later, past the webhooks. It has to say what the real one says, but vouch for nothing.
	It("puts no seal on a dry run, and still says what the real one would", func() {
		dry := func(user string, change func(*choristerv1alpha1.ChoOpeningRequestStatus)) (*choristerv1alpha1.ChoOpeningRequest, error) {
			now := &choristerv1alpha1.ChoOpeningRequest{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(req), now)).To(Succeed())
			change(&now.Status)
			return now, as(user).Status().Update(ctx, now, client.DryRunAll)
		}
		approve := func(user, role string) func(*choristerv1alpha1.ChoOpeningRequestStatus) {
			return func(s *choristerv1alpha1.ChoOpeningRequestStatus) { s.Approvals = append(s.Approvals, by(user, role)) }
		}
		_, err := dry(mallory, approve(mallory, admin))
		Expect(err).To(MatchError(ContainSubstring("no active ChoDomainMembership")))
		got, err := dry(ben, approve(ben, admin))
		Expect(err).NotTo(HaveOccurred())
		Expect(got.Status.Approvals).To(HaveExactElements(HaveField("Seal", dryRunSeal)))
		got, err = dry(ben, func(s *choristerv1alpha1.ChoOpeningRequestStatus) {
			r := rejection(ben, admin)
			s.Phase, s.Rejection = choristerv1alpha1.OpeningRejected, &r
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(got.Status.Rejection.Seal).To(Equal(dryRunSeal))
		Expect(approves(ben, choristerv1alpha1.PromotionApproval{Approver: ben, Role: admin, ApprovedAt: metav1.Now(), Seal: dryRunSeal})).To(Succeed())
		Expect(approval.OpeningSealed(req, decided().Approvals[0])).To(BeTrue(), "the real one has its own")

		warnings := func(user string, change func(*choristerv1alpha1.ChoApplicationSpec), options ...client.UpdateOption) ([]string, *choristerv1alpha1.ChoApplication) {
			heard := &hears{}
			config := rest.CopyConfig(cfg)
			config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
			config.WarningHandler = heard
			c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
			Expect(err).NotTo(HaveOccurred())
			now := &choristerv1alpha1.ChoApplication{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), now)).To(Succeed())
			change(&now.Spec)
			Expect(c.Update(ctx, now, options...)).To(Succeed())
			return heard.all, now
		}
		more := func(s *choristerv1alpha1.ChoApplicationSpec) {
			s.Owners = []string{"p@x"}
			s.Links = append(s.Links, choristerv1alpha1.LinkSpec{Name: "more", Target: "bank", TargetDomain: "ledger", Port: 8080, Consumers: []string{web}})
		}
		said, without := warnings(ann, more, client.DryRunAll)
		Expect(without.Annotations[opening.Annotation]).To(And(ContainSubstring(dryRunSeal), ContainSubstring(ann)))
		Expect(opening.Broken(without)).To(BeTrue(), "nothing trustworthy in what the dry run gave out")
		really, _ := warnings(ann, more)
		Expect(said).To(And(Equal(really), HaveLen(3)))

		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "dry", Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: web, Identity: ben, Role: admin}}
		Expect(as(ann).Create(ctx, m, client.DryRunAll)).To(Succeed())
		Expect(m.Annotations[approval.WrittenAnnotation]).To(And(ContainSubstring(dryRunSeal), ContainSubstring(ann)))
	})

	// Each is a good decision with one thing wrong.
	DescribeTable("refuses", func(prepare func(), attempt func() error, says string) {
		if prepare != nil {
			prepare()
		}
		before := decided()
		err := attempt()
		Expect(err).To(MatchError(ContainSubstring(says)))
		Expect(apierrors.IsForbidden(err)).To(BeTrue(), "%v", err)
		Expect(decided()).To(Equal(before))
	},
		Entry("somebody without a membership", nil, func() error { return approves(mallory, by(mallory, admin)) }, "no active ChoDomainMembership"),
		Entry("a member of another application", func() {
			member(mallory, admin, web, func(m *choristerv1alpha1.ChoDomainMembership) { m.Spec.Application = "other" })
		}, func() error { return approves(mallory, by(mallory, admin)) }, "no active ChoDomainMembership"),
		Entry("a role that doesn't count", func() { member("vic@x", "viewer", web) },
			func() error { return approves("vic@x", by("vic@x", "viewer")) }, "with a role that counts (org-admin, domain-admin)"),
		Entry("a role that somebody doesn't have", func() { member("vic@x", "viewer", web) },
			func() error { return approves("vic@x", by("vic@x", admin)) }, "no active ChoDomainMembership"),
		Entry("the admin of another domain", func() { member("dan@x", admin, db) },
			func() error { return approves("dan@x", by("dan@x", admin)) }, "no active ChoDomainMembership"),
		Entry("a membership that ended", func() {
			member("eve@x", admin, web, func(m *choristerv1alpha1.ChoDomainMembership) {
				m.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(-time.Minute)}
			})
		}, func() error { return approves("eve@x", by("eve@x", admin)) }, "no active ChoDomainMembership"),
		Entry("a membership that the audit log doesn't know yet", func() {
			member("new@x", admin, web, func(m *choristerv1alpha1.ChoDomainMembership) { m.Status.Audited = nil })
		}, func() error { return approves("new@x", by("new@x", admin)) }, "that the audit log knows"),
		Entry("an approval in the name of somebody else", nil, func() error { return approves(mallory, by(ben, admin)) }, "everybody approves in their own name"),
		Entry("the author", func() { member(ann, "org-admin", web) },
			func() error { return approves(ann, by(ann, "org-admin")) }, "somebody else has to approve"),
		Entry("the author in another spelling", func() { member("Ann@X", "org-admin", web) },
			func() error { return approves("Ann@X", by("Ann@X", "org-admin")) }, "somebody else has to approve"),
		Entry("a service account that has a good role", func() { member(account, "org-admin", web) },
			func() error { return approves(account, by(account, "org-admin")) }, "is a service account"),
		Entry("a request that isn't what the application wants any more", func() {
			app.Spec.Links[0].Port = 5432
			Expect(as("zoe@x").Update(ctx, app)).To(Succeed())
			seen(app)
		}, func() error { return approves(ben, by(ben, admin)) }, "doesn't say what application"),
		Entry("whoever approved already", func() { Expect(approves(ben, by(ben, admin))).To(Succeed()) },
			func() error { return approves(ben, by(ben, admin)) }, "has already approved this"),
		Entry("taking out the approval of somebody else", func() { Expect(approves(dora, by(dora, "org-admin"))).To(Succeed()) },
			func() error {
				return sends(ben, func(s *choristerv1alpha1.ChoOpeningRequestStatus) {
					s.Approvals = []choristerv1alpha1.PromotionApproval{by(ben, admin)}
				})
			}, "approvals stay as they are"),
		Entry("changing the approval of somebody else", func() { Expect(approves(dora, by(dora, "org-admin"))).To(Succeed()) },
			func() error {
				return sends(ben, func(s *choristerv1alpha1.ChoOpeningRequestStatus) {
					s.Approvals[0].Approver = mallory
					s.Approvals = append(s.Approvals, by(ben, admin))
				})
			}, "approvals stay as they are"),
		Entry("two approvals at once", nil, func() error { return approves(ben, by(ben, admin), by(dora, "org-admin")) }, "may only add their own approval"),
		Entry("an approval from an hour ago", nil, func() error {
			old := by(ben, admin)
			old.ApprovedAt = metav1.NewTime(time.Now().Add(-time.Hour))
			return approves(ben, old)
		}, "approvedAt is"),
		Entry("an approval together with another change", nil, func() error {
			return sends(ben, func(s *choristerv1alpha1.ChoOpeningRequestStatus) {
				s.Approvals, s.Recorded = append(s.Approvals, by(ben, admin)), 1
			})
		}, "the rest of the status belongs to the controller"),
		Entry("approving what was replaced", func() { phase(choristerv1alpha1.OpeningReplaced) },
			func() error { return approves(ben, by(ben, admin)) }, "is Replaced, so nobody can decide"),
		Entry("approving what is in force", func() { phase(choristerv1alpha1.OpeningInForce) },
			func() error { return approves(ben, by(ben, admin)) }, "is InForce, so nobody can decide"),
		Entry("an approval of the controller", nil, func() error {
			return asController(req, func(s *choristerv1alpha1.ChoOpeningRequestStatus) { s.Approvals = append(s.Approvals, by(ben, admin)) })
		}, "the controller gives no approvals"),

		Entry("a rejection by somebody without a membership", nil, func() error { return rejects(mallory, rejection(mallory, admin)) }, "no active ChoDomainMembership"),
		Entry("a rejection in a role that doesn't count", func() { member("vic@x", "viewer", web) },
			func() error { return rejects("vic@x", rejection("vic@x", "viewer")) }, "with a role that counts (org-admin, domain-admin)"),
		Entry("a rejection in the name of somebody else", nil, func() error { return rejects(mallory, rejection(ben, admin)) }, "everybody rejects in their own name"),
		Entry("a rejection from an hour ago", nil, func() error {
			old := rejection(ben, admin)
			old.RejectedAt = metav1.NewTime(time.Now().Add(-time.Hour))
			return rejects(ben, old)
		}, "rejectedAt is"),
		Entry("rejecting what is in force", func() { phase(choristerv1alpha1.OpeningInForce) },
			func() error { return rejects(ben, rejection(ben, admin)) }, "is InForce, so nobody can decide"),
	)

	It("lets the controller keep what a later version sealed, after what is on record", func() {
		DeferCleanup(func() { vouch.AsLater(0) })
		vouch.AsLater(1)
		Expect(approves(ben, by(ben, admin))).To(Succeed())
		vouch.AsLater(0)
		Expect(approves(dora, by(dora, "org-admin"))).To(Succeed())
		later, known := decided().Approvals[0], decided().Approvals[1]
		Expect(asController(req, func(s *choristerv1alpha1.ChoOpeningRequestStatus) {
			s.Approvals, s.Recorded = []choristerv1alpha1.PromotionApproval{known, later}, 1
		})).To(Succeed())
		Expect(decided().Approvals).To(HaveExactElements(HaveField("Approver", dora), HaveField("Approver", ben)))
		Expect(asController(req, func(s *choristerv1alpha1.ChoOpeningRequestStatus) {
			s.Approvals = []choristerv1alpha1.PromotionApproval{later}
		})).To(MatchError(ContainSubstring("approvals stay as they are")))
	})

	It("refuses an approval of an old version as a conflict, so that the command line tries again", func() {
		old := &choristerv1alpha1.ChoOpeningRequest{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(req), old)).To(Succeed())
		Expect(asController(req, func(s *choristerv1alpha1.ChoOpeningRequestStatus) { s.WaitsFor = "2 more people" })).To(Succeed())
		old.Status.Approvals = append(old.Status.Approvals, by(ben, admin))
		err := as(ben).Status().Update(ctx, old)
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "%v", err)
		Expect(decided().Approvals).To(BeEmpty())
	})

	// without takes one half of the webhooks away for as long as do takes.
	without := func(half client.Object, isOn func() bool, do func()) {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, half))).To(Succeed())
		Eventually(isOn).WithTimeout(20 * time.Second).Should(BeFalse())
		defer func() {
			half.SetResourceVersion("")
			half.SetUID("")
			Expect(k8sClient.Create(ctx, half)).To(Succeed())
			Eventually(isOn).WithTimeout(20 * time.Second).Should(BeTrue())
		}()
		do()
	}
	probe := func() *choristerv1alpha1.ChoApplication {
		p := app.DeepCopy()
		p.ObjectMeta = metav1.ObjectMeta{Name: "probe", Namespace: "default"}
		return p
	}

	It("counts nothing without a seal while only the mutating webhooks are gone", func() {
		list := &admissionregistrationv1.MutatingWebhookConfigurationList{}
		Expect(k8sClient.List(ctx, list)).To(Succeed())
		Expect(list.Items).To(HaveLen(1))
		notes := func() bool {
			p := probe()
			Expect(as(ann).Create(ctx, p, client.DryRunAll)).To(Succeed())
			return p.Annotations[opening.Annotation] != ""
		}
		Expect(notes()).To(BeTrue())
		without(&list.Items[0], notes, func() {
			Expect(approves(ben, by(ben, admin))).To(MatchError(ContainSubstring("chorister did not seal this approval")))
			Expect(rejects(ben, rejection(ben, admin))).To(MatchError(ContainSubstring("chorister did not seal this rejection")))
		})
		Expect(decided()).To(And(HaveField("Approvals", BeEmpty()), HaveField("Rejection", BeNil())))
	})

	It("puts no seal on what the validating webhooks would refuse, while only these are gone", func() {
		list := &admissionregistrationv1.ValidatingWebhookConfigurationList{}
		Expect(k8sClient.List(ctx, list)).To(Succeed())
		Expect(list.Items).To(HaveLen(1))
		validates := func() bool { // Only chorister makes requests, and only this half says so.
			p := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: "default"}, Spec: req.Spec}
			return apierrors.IsForbidden(as(ann).Create(ctx, p, client.DryRunAll))
		}
		Expect(validates()).To(BeTrue())
		without(&list.Items[0], validates, func() {
			Expect(approves(mallory, by(mallory, admin))).To(MatchError(ContainSubstring("no active ChoDomainMembership")))
			Expect(rejects(mallory, rejection(mallory, admin))).To(MatchError(ContainSubstring("no active ChoDomainMembership")))
		})
		Expect(decided()).To(And(HaveField("Approvals", BeEmpty()), HaveField("Rejection", BeNil())))
	})
})

// asController changes the status of req as the suite's own user, whom the webhooks take for the controller.
func asController(req *choristerv1alpha1.ChoOpeningRequest, change func(*choristerv1alpha1.ChoOpeningRequestStatus)) error {
	now := &choristerv1alpha1.ChoOpeningRequest{}
	ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(req), now)).To(Succeed())
	change(&now.Status)
	return k8sClient.Status().Update(ctx, now)
}

// hears keeps the warnings of the API server.
type hears struct{ all []string }

func (h *hears) HandleWarningHeader(_ int, _, text string) { h.all = append(h.all, text) }
