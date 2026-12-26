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
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/controller"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/scanning"
)

// Who may approve a promotion, with the real webhooks and controllers. Approvers have the rights of an
// administrator here, so that nothing but chorister's own rules is in their way.
var _ = Describe("The approvers of a promotion", func() {
	const dana, olga, eve, admin, argo = "dana@x", "olga@x", "eve@x", "admin@x", "system:serviceaccount:argocd:argocd"
	var log *audit.MemoryLogger
	var members *controller.ChoDomainMembershipReconciler
	var promotions *controller.ChoPromotionRequestReconciler
	var app *choristerv1alpha1.ChoApplication
	var sandbox string
	var number int32

	as := func(user string) client.Client {
		config := rest.CopyConfig(cfg)
		config.QPS = -1
		config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
		c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return c
	}
	settle := func(r reconcile.Reconciler, obj client.Object) {
		for range 6 {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			ExpectWithOffset(2, err).NotTo(HaveOccurred())
		}
		ExpectWithOffset(2, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
	}
	// gives makes user an org-admin, as somebody who may write memberships.
	gives := func(by, user string) *choristerv1alpha1.ChoDomainMembership {
		m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-" + strings.NewReplacer("@", "-", ":", "-").Replace(user), Namespace: "default"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: "api", Identity: user, Role: "org-admin"}}
		ExpectWithOffset(1, as(by).Create(ctx, m)).To(Succeed())
		settle(members, m)
		return m
	}
	asks := func(user string) *choristerv1alpha1.ChoPromotionRequest {
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: "default"},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app.Name, Domain: "api", Sandbox: "dev", RequestedBy: user}}
		ExpectWithOffset(1, as(user).Create(ctx, pr)).To(Succeed())
		settle(promotions, pr)
		ExpectWithOffset(1, pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionPending))
		return pr
	}
	// approves goes past what the command line checks: only the webhooks and the controller decide.
	approves := func(user string, pr *choristerv1alpha1.ChoPromotionRequest) error {
		now := pr.DeepCopy()
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), now)).To(Succeed())
		now.Status.Approvals = append(now.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: user, Role: "org-admin", ApprovedAt: metav1.Now()})
		err := as(user).Status().Update(ctx, now)
		settle(promotions, pr)
		return err
	}
	// deploys puts an image into the sandbox. The queue makes nothing run, so a promotion of it is soon over.
	deploys := func(user, name string, size string) {
		c, queue := as(user), &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: sandbox}}
		if err := c.Get(ctx, client.ObjectKeyFromObject(queue), queue); client.IgnoreNotFound(err) != nil || err == nil {
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
			queue.Spec.Size = size
			ExpectWithOffset(1, c.Update(ctx, queue)).To(Succeed())
			return
		}
		queue.Spec = choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats", Size: size}
		ExpectWithOffset(1, c.Create(ctx, queue)).To(Succeed())
	}

	// given returns the details of the event about the first approval.
	given := func() map[string]string {
		for _, e := range log.GetEvents() {
			if e.Action == "PromotionApprovalGiven" {
				return e.Details
			}
		}
		return nil
	}

	begins := func(approvers int) {
		number++
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("second%d", number), Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@x"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: approvers, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-dev", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: app.Name, Domain: "api", Name: "dev", Owner: dana}}
		sandbox = ownership.SandboxNamespace(app.Name, "api", "dev")
		for _, obj := range []client.Object{app, sb, namespaceOf(ownership.ForDomain(app, "api")), namespaceOf(ownership.ForSandbox(sb))} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		app.Status.Audited = &choristerv1alpha1.AuditedState{Generation: app.Generation}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		sb.Status.Audited = &choristerv1alpha1.AuditedState{Generation: sb.Generation}
		Expect(k8sClient.Status().Update(ctx, sb)).To(Succeed())
		log = audit.NewMemoryLogger()
		members = &controller.ChoDomainMembershipReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		promotions = &controller.ChoPromotionRequestReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log, Scanner: scanning.SignatureScanner{}}
		deploys(argo, "jobs", "small")
		DeferCleanup(func() {
			list := &choristerv1alpha1.ChoDomainMembershipList{}
			Expect(k8sClient.List(ctx, list)).To(Succeed())
			for i := range list.Items {
				if m := &list.Items[i]; m.Spec.Application == app.Name {
					Expect(k8sClient.Delete(ctx, m)).To(Succeed())
					_, err := members.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
					Expect(err).NotTo(HaveOccurred())
				}
			}
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
			Expect(k8sClient.Delete(ctx, sb)).To(Succeed())
		})
	}

	It("takes a person", func() {
		begins(1)
		gives(admin, argo)
		pr := asks(dana)
		Expect(approves(argo, pr)).To(MatchError(ContainSubstring("is a service account, and this takes a person")))
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionPending))
	})

	It("doesn't count one that whoever asked has made afterwards", func() {
		begins(2)
		theirs := gives(admin, olga)
		pr := asks(dana)
		time.Sleep(time.Second) // A creationTimestamp has no fractions.
		mine := gives(dana, eve)
		Expect(approves(eve, pr)).To(MatchError(And(ContainSubstring("the membership "+mine.Name), ContainSubstring("dana@x wrote it"), ContainSubstring("asked for this promotion"))))
		Expect(approval.CheckRejection(ctx, k8sClient, pr, &choristerv1alpha1.PromotionRejection{RejectedBy: eve, Role: "org-admin"}, time.Now())).To(Succeed(), "a rejection opens nothing")

		By("changing one that somebody else wrote, after its holder has approved")
		Expect(approves(olga, pr)).To(Succeed())
		Expect(pr.Status.Approvals).To(HaveExactElements(HaveField("Remark", "")))
		theirs.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(time.Hour)}
		Expect(as(dana).Update(ctx, theirs)).To(Succeed())
		settle(members, theirs)
		settle(promotions, pr)
		Expect(pr.Status.Approvals).To(BeEmpty())
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "ApprovalsStand").Message).To(ContainSubstring("dana@x wrote it"))
	})

	It("says of one that whoever asked has made before that they did", func() {
		begins(1)
		mine := gives(dana, eve)
		time.Sleep(time.Second)
		pr := asks(dana)
		Expect(approves(eve, pr)).To(Succeed())
		says := ContainSubstring("eve@x may approve because of the membership " + mine.Name + ", which dana@x wrote")
		Expect(pr.Status.Approvals).To(HaveExactElements(HaveField("Remark", says)))
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting))
		Expect(given()).To(HaveKeyWithValue("remarks", says))
	})

	It("counts one that the service account made that also asked, and says so", func() {
		begins(1)
		pr := asks(argo)
		time.Sleep(time.Second)
		gives(argo, eve)
		Expect(approves(eve, pr)).To(Succeed())
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting))
		Expect(given()).To(HaveKeyWithValue("remarks", ContainSubstring("The same service account asked for this promotion and made eve@x an approver")))
	})
})
