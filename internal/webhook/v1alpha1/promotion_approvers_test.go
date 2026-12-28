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
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/scanning"
)

// staleNetwork is a cache that still has a ChoNetwork as it was.
type staleNetwork struct {
	client.Client
	old *choristerv1alpha1.ChoNetwork
}

func (c staleNetwork) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := c.Client.List(ctx, list, opts...); err != nil {
		return err
	}
	if networks, ok := list.(*choristerv1alpha1.ChoNetworkList); ok {
		networks.Items = append(slices.DeleteFunc(networks.Items, func(n choristerv1alpha1.ChoNetwork) bool { return n.Name == c.old.Name }), *c.old.DeepCopy())
	}
	return nil
}

// Who may approve a promotion, with the real webhooks and controllers. Approvers have the rights of an
// administrator here, so that nothing but chorister's own rules is in their way.
var _ = Describe("The approvers of a promotion", func() {
	const ada, dana, olga, eve, ben, admin, argo = "ada@x", "dana@x", "olga@x", "eve@x", "ben@x", "admin@x", "system:serviceaccount:argocd:argocd"
	var log *audit.MemoryLogger
	var members *controller.ChoDomainMembershipReconciler
	var promotions *controller.ChoPromotionRequestReconciler
	var sandboxes *controller.ChoSandboxReconciler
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
	// deploys puts a queue into the sandbox, or changes it.
	deploys := func(user, name, size string) {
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

	// completes lets production run what the request brought there.
	completes := func(pr *choristerv1alpha1.ChoPromotionRequest) {
		list := &choristerv1alpha1.ChoQueueList{}
		ExpectWithOffset(1, k8sClient.List(ctx, list, client.InNamespace(app.Name+"-api"))).To(Succeed())
		for i := range list.Items {
			queue := &list.Items[i]
			meta.SetStatusCondition(&queue.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Runs", ObservedGeneration: queue.Generation})
			ExpectWithOffset(1, k8sClient.Status().Update(ctx, queue)).To(Succeed())
		}
		settle(promotions, pr)
		ExpectWithOffset(1, pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionCompleted))
	}
	changed := func(user string) types.GomegaMatcher {
		return MatchError(ContainSubstring(fmt.Sprintf("%q changed sandbox \"dev\" since the last promotion", user)))
	}

	// given returns the details of the event about the first approval.
	first := func(action string) map[string]string {
		for _, e := range log.GetEvents() {
			if e.Action == action {
				return e.Details
			}
		}
		return nil
	}
	given := func() map[string]string { return first("PromotionApprovalGiven") }

	begins := func(approvers int) {
		_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{Paths: []string{filepath.Join("..", "..", "controller", "testdata", "crds")}, ErrorIfPathMissing: true})
		Expect(err).NotTo(HaveOccurred())
		number++
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("second%d", number), Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@x"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: approvers, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-dev", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: app.Name, Domain: "api", Name: "dev", Owner: dana}}
		sandbox = ownership.SandboxNamespace(app.Name, "api", "dev")
		for _, obj := range []client.Object{app, sb, namespaceOf(ownership.ForDomain(app, "api"))} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		app.Status.Audited = &choristerv1alpha1.AuditedState{Generation: app.Generation}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		log = audit.NewMemoryLogger()
		sandboxes = &controller.ChoSandboxReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		settle(sandboxes, sb)
		members = &controller.ChoDomainMembershipReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		promotions = &controller.ChoPromotionRequestReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log, Scanner: scanning.SignatureScanner{}}
		deploys(ada, "jobs", "small")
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

	It("counts the approval of one whose tool sends no metadata.uid, and knows who wrote their membership without it", func() {
		begins(1)
		m := gives(admin, olga)
		sent := bare(m)
		sent.ResourceVersion, sent.Spec.ExpiresAt = m.ResourceVersion, &metav1.Time{Time: time.Now().Add(time.Hour)}
		Expect(as(admin).Update(ctx, sent)).To(Succeed())
		settle(members, m)
		pr := asks(dana)
		decision := bare(pr)
		decision.ResourceVersion = pr.ResourceVersion
		decision.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: olga, Role: "org-admin", ApprovedAt: metav1.Now()}}
		Expect(as(olga).Status().Update(ctx, decision)).To(Succeed())
		settle(promotions, pr)
		Expect(pr.Status.Approvals).To(HaveLen(1))
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting))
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
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "ApprovalsStand").Message).To(And(HaveSuffix("because somebody who has a part in what waits wrote the membership after that"),
			Not(ContainSubstring("dana@x")), Not(ContainSubstring(theirs.Name))), "members of other applications read it")
		Expect(first("PromotionApprovalEnded")).To(HaveKeyWithValue("reason", And(ContainSubstring("dana@x wrote it"), ContainSubstring("the membership "+theirs.Name))))
	})

	It("says of one that whoever asked has made before that they did", func() {
		begins(1)
		mine := gives(dana, eve)
		time.Sleep(time.Second)
		pr := asks(dana)
		Expect(approves(eve, pr)).To(Succeed())
		Expect(pr.Status.Approvals).To(HaveExactElements(HaveField("Remark", "Somebody who approved is an approver because of a membership that was written by somebody who also "+
			"asked for this promotion. The membership was there before.")), "members of other applications read it")
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting))
		Expect(given()).To(HaveKeyWithValue("remarks", ContainSubstring("eve@x may approve because of the membership "+mine.Name+", which dana@x wrote")))
	})

	It("counts one that the service account made that also asked, and says so", func() {
		begins(1)
		pr := asks(argo)
		time.Sleep(time.Second)
		gives(argo, eve)
		Expect(approves(eve, pr)).To(Succeed())
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting))
		Expect(pr.Status.Approvals).To(HaveExactElements(HaveField("Remark", And(HavePrefix("The same service account asked for this promotion and made somebody an approver who approved"),
			Not(ContainSubstring("membership"))))))
		Expect(given()).To(HaveKeyWithValue("remarks", ContainSubstring("The same service account asked for this promotion and made eve@x an approver")))
	})

	It("doesn't take whoever changed the sandbox since the last promotion", func() {
		begins(1)
		for _, user := range []string{ada, dana, olga} {
			gives(admin, user)
		}
		deploys(dana, "jobs", "medium")
		pr := asks(ben)
		Expect(pr.Status.Content.Editors).To(HaveExactElements(HaveField("User", ada), HaveField("User", dana)))
		Expect(approves(dana, pr)).To(changed(dana))
		Expect(approves(ada, pr)).To(changed(ada))
		Expect(approves(olga, pr)).To(Succeed())
		deploys(dana, "more", "small") // This one isn't in the request.
		completes(pr)

		By("asking for what came later")
		pr = asks(ben)
		Expect(pr.Status.Content.Editors).To(HaveExactElements(HaveField("User", dana)))
		Expect(approves(dana, pr)).To(changed(dana))
		Expect(approves(ada, pr)).To(Succeed(), "what ada wrote is in production, and olga let it in")
		completes(pr)

		By("taking something out")
		Expect(as(olga).Delete(ctx, &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "more", Namespace: sandbox}})).To(Succeed())
		pr = asks(ben)
		Expect(approves(olga, pr)).To(changed(olga))
		Expect(approves(dana, pr)).To(Succeed())
	})

	It("doesn't take whoever changed or deleted a ChoNetwork in the sandbox", func() {
		begins(1)
		gives(admin, dana)
		gives(admin, olga)
		networks := &controller.ChoNetworkReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "ways", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		Expect(as(dana).Create(ctx, network)).To(Succeed())
		settle(networks, network)
		Expect(as(olga).Delete(ctx, network)).To(Succeed())
		_, err := networks.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
		Expect(err).NotTo(HaveOccurred())
		pr := asks(ben)
		Expect(approves(dana, pr)).To(changed(dana))
		Expect(approves(olga, pr)).To(changed(olga))
	})

	It("doesn't count an approver whom somebody made after they changed the sandbox", func() {
		begins(1)
		gives(dana, olga)
		time.Sleep(time.Second)
		deploys(dana, "jobs", "medium")
		mine := gives(dana, eve)
		pr := asks(ben)
		Expect(approves(eve, pr)).To(MatchError(And(ContainSubstring("the membership "+mine.Name), ContainSubstring("dana@x wrote it, and also changed sandbox"))))
		Expect(approves(olga, pr)).To(Succeed())
		Expect(given()).To(HaveKeyWithValue("remarks", ContainSubstring("which dana@x wrote, who also changed sandbox")))
		Expect(given()).To(HaveKeyWithValue("editors", "ada@x, dana@x"))
	})

	It("says when nobody can tell who changed the sandbox", func() {
		begins(1)
		gives(admin, olga)
		deploys(argo, "jobs", "medium")
		queue := &choristerv1alpha1.ChoQueue{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: sandbox, Name: "jobs"}, queue)).To(Succeed())
		withoutWebhooks(func() {
			queue.Spec.Size = "large"
			Expect(as(dana).Update(ctx, queue)).To(Succeed())
		})
		pr := asks(ben)
		Expect(approves(olga, pr)).To(Succeed())
		Expect(given()).To(HaveKeyWithValue("remarks", And(ContainSubstring("Written by the service account "+argo), ContainSubstring("doesn't know everybody who changed the sandbox"))))
	})

	// sandboxNow returns the ChoSandbox as it is.
	sandboxNow := func() *choristerv1alpha1.ChoSandbox {
		sb := &choristerv1alpha1.ChoSandbox{}
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: app.Name + "-dev"}, sb)).To(Succeed())
		return sb
	}
	// writes has user change the status of the ChoSandbox while the webhooks are off.
	writes := func(user string, change func(*choristerv1alpha1.ChoSandboxStatus)) {
		withoutWebhooks(func() {
			sb := sandboxNow()
			change(&sb.Status)
			ExpectWithOffset(1, as(user).Status().Update(ctx, sb)).To(Succeed())
		})
	}
	// tells expects that the approval of whoever changed the status counts, but says that nobody knows who changed the sandbox.
	tells := func(user string) {
		pr := asks(ben)
		ExpectWithOffset(1, pr.Status.Content.Editors).To(ContainElement(HaveField("User", "unknown")))
		ExpectWithOffset(1, approves(user, pr)).To(Succeed())
		ExpectWithOffset(1, given()).To(HaveKeyWithValue("remarks", ContainSubstring("doesn't know everybody who changed the sandbox")))
		ExpectWithOffset(1, log.GetEvents()).To(ContainElement(HaveField("Action", "SandboxEditorsRefused")))
	}

	It("says so when somebody took their name out of those who changed the sandbox", func() {
		begins(1)
		gives(admin, dana)
		deploys(dana, "jobs", "medium")
		settle(sandboxes, sandboxNow())
		Expect(sandboxNow().Status.Editors).To(HaveKey(dana))
		writes(dana, func(status *choristerv1alpha1.ChoSandboxStatus) { delete(status.Editors, dana) })
		tells(dana)

		By("not saying it again")
		settle(sandboxes, sandboxNow())
		refused := 0
		for _, e := range log.GetEvents() {
			if e.Action == "SandboxEditorsRefused" {
				refused++
			}
		}
		Expect(refused).To(Equal(1))
	})

	It("says so when somebody took everything out of the status of the sandbox", func() {
		begins(1)
		gives(admin, dana)
		Expect(as(dana).Delete(ctx, &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: sandbox}})).To(Succeed())
		settle(sandboxes, sandboxNow())
		writes(dana, func(status *choristerv1alpha1.ChoSandboxStatus) { *status = choristerv1alpha1.ChoSandboxStatus{} })
		settle(sandboxes, sandboxNow())
		tells(dana)
	})

	// refusals counts how often the log says that somebody else wrote who changed the sandbox.
	refusals := func() (n int) {
		for _, e := range log.GetEvents() {
			if e.Action == "SandboxEditorsRefused" {
				n++
			}
		}
		return n
	}

	It("accuses nobody of removing a ChoNetwork whose end is on record, although the cache still has it", func() {
		begins(1)
		networks := &controller.ChoNetworkReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		once := func(r reconcile.Reconciler, obj client.Object) error {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			return err
		}
		for name, deleted := range map[string]bool{"made": false, "going": true} {
			for _, half := range []bool{false, true} {
				By(fmt.Sprintf("the cache has it as %s, and its end is half on record: %v", name, half))
				network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s-%v", name, half), Namespace: sandbox},
					Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
				Expect(as(ada).Create(ctx, network)).To(Succeed())
				old := network.DeepCopy()
				Expect(as(ada).Delete(ctx, network)).To(Succeed())
				if deleted {
					Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), old)).To(Succeed())
				}
				networks.AuditLogger = log
				if half { // The sandbox has forgotten it, and the log doesn't take that it was deleted.
					networks.AuditLogger = &onceLogger{log: log, wait: 1}
					Expect(once(networks, network)).NotTo(Succeed())
				} else {
					Expect(once(networks, network)).To(Succeed())
				}
				pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: "default"},
					Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app.Name, Domain: "api", Sandbox: "dev", RequestedBy: ben}}
				Expect(as(ben).Create(ctx, pr)).To(Succeed())
				behind := *promotions
				behind.Client, behind.APIReader = staleNetwork{k8sClient, old}, k8sClient
				for range 4 {
					_ = once(&behind, pr) // It can't write what is gone, and tries again.
				}
				if half {
					Expect(once(networks, network)).To(Succeed())
				}
				Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network))).To(BeTrue())
				settle(sandboxes, sandboxNow())
				settle(promotions, pr)
				Expect(refusals()).To(BeZero())
				Expect(sandboxNow().Status.Components).NotTo(HaveKey("ChoNetwork/" + network.Name))
				Expect(pr.Status.Content.Editors).NotTo(ContainElement(HaveField("User", "unknown")))
			}
		}

		By("deleting one that came while the webhooks were off, before its own controller looked")
		plain := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		withoutWebhooks(func() { Expect(as(ada).Create(ctx, plain)).To(Succeed()) })
		asks(ben)
		Expect(as(ada).Delete(ctx, plain)).To(Succeed())
		networks.AuditLogger = log
		Expect(once(networks, plain)).To(Succeed())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(plain), plain))).To(BeTrue())
		settle(sandboxes, sandboxNow())
		Expect(refusals()).To(BeZero())
		Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "NetworkDeleted"), HaveField("Resource", "ChoNetwork/plain"), HaveField("Actor", ada))))

		// lets does the last step of a deletion in the foreground, which waits for what belongs to the object. Nobody does it here.
		lets := func(network *choristerv1alpha1.ChoNetwork) {
			ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
			ExpectWithOffset(1, network.Finalizers).To(Equal([]string{metav1.FinalizerDeleteDependents}))
			network.Finalizers = nil
			withoutWebhooks(func() { ExpectWithOffset(2, k8sClient.Update(ctx, network)).To(Succeed()) })
		}
		inForeground := client.PropagationPolicy(metav1.DeletePropagationForeground)

		By("deleting one like that in the foreground, while the webhooks are off and a request looks")
		plain = &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "fore", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		withoutWebhooks(func() {
			Expect(as(ada).Create(ctx, plain)).To(Succeed())
			Expect(as(ada).Delete(ctx, plain, inForeground)).To(Succeed())
		})
		asks(ben)
		Expect(sandboxNow().Status.Components).NotTo(HaveKey("ChoNetwork/fore"))
		lets(plain)
		settle(sandboxes, sandboxNow())
		Expect(refusals()).To(BeZero())

		By("somebody really removing the finalizer of one, and deleting it like that")
		fore := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "fore2", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		Expect(as(ada).Create(ctx, fore)).To(Succeed())
		asks(ben)
		withoutWebhooks(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fore), fore)).To(Succeed())
			fore.Finalizers = nil
			fore.Spec.Egress = &choristerv1alpha1.NetworkEgressSpec{}
			Expect(as(dana).Update(ctx, fore)).To(Succeed())
			Expect(as(dana).Delete(ctx, fore, inForeground)).To(Succeed())
		})
		asks(ben)
		lets(fore)
		settle(sandboxes, sandboxNow())
		Expect(refusals()).To(Equal(1))

		By("somebody really removing the finalizer of one, after a request put it on record")
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "taken", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		Expect(as(ada).Create(ctx, network)).To(Succeed())
		asks(ben)
		withoutWebhooks(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
			network.Finalizers = nil
			Expect(as(dana).Update(ctx, network)).To(Succeed())
			Expect(as(dana).Delete(ctx, network)).To(Succeed())
		})
		pr := asks(ben)
		Expect(refusals()).To(Equal(2))
		Expect(pr.Status.Content.Editors).To(ContainElement(HaveField("User", "unknown")))
	})

	It("says so when somebody changed a component and wrote that this is on record", func() {
		begins(1)
		gives(admin, dana)
		settle(sandboxes, sandboxNow())
		queue := &choristerv1alpha1.ChoQueue{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: sandbox, Name: "jobs"}, queue)).To(Succeed())
		withoutWebhooks(func() {
			queue.Spec.Size = "large"
			Expect(as(dana).Update(ctx, queue)).To(Succeed())
			sb := sandboxNow()
			known := sb.Status.Components["ChoQueue/jobs"]
			known.Generation = queue.Generation
			sb.Status.Components["ChoQueue/jobs"] = known
			Expect(as(dana).Status().Update(ctx, sb)).To(Succeed())
		})
		tells(dana)
	})

	// noted is the annotation with one note that names ada, as somebody writes it who has no key.
	noted := func(what string, seq, generation int64) map[string]string {
		return map[string]string{"chorister.dev/edits": fmt.Sprintf(`[{"seq":%d,"user":%q,"what":%q,"at":%q,"first":%q,"generation":%d,"count":1}]`,
			seq, ada, what, time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339), generation)}
	}
	// blames expects that dana may approve, that nobody knows who changed the sandbox, and that the log has whom the notes named.
	blames := func(action string, resources ...string) {
		GinkgoHelper()
		pr := asks(ben)
		Expect(pr.Status.Content.Editors).To(ContainElement(HaveField("User", "unknown")))
		Expect(approves(dana, pr)).To(Succeed())
		Expect(given()).To(HaveKeyWithValue("remarks", ContainSubstring("doesn't know everybody who changed the sandbox")))
		for _, resource := range resources {
			Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", action), HaveField("Resource", resource), HaveField("Actor", "unknown"),
				HaveField("Details", And(HaveKeyWithValue("claimed", ada), HaveKeyWithValue("actorUnknown", ContainSubstring("seal")))))))
		}
	}

	It("says so when somebody changed a component and wrote another name there", func() {
		begins(1)
		gives(admin, dana)
		settle(sandboxes, sandboxNow())
		queue := &choristerv1alpha1.ChoQueue{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: sandbox, Name: "jobs"}, queue)).To(Succeed())
		withoutWebhooks(func() {
			queue.Spec.Size, queue.Annotations = "large", noted("spec", 2, queue.Generation+1)
			Expect(as(dana).Update(ctx, queue)).To(Succeed())
		})
		blames("SandboxComponentChanged", "ChoQueue/jobs")
	})

	It("says so when somebody made a component with the note of another one", func() {
		begins(1)
		gives(admin, dana)
		settle(sandboxes, sandboxNow())
		queue := &choristerv1alpha1.ChoQueue{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: sandbox, Name: "jobs"}, queue)).To(Succeed())
		withoutWebhooks(func() {
			// Its name was in generateName for the first one, and its kind is another one.
			for _, obj := range []client.Object{
				&choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "more", GenerateName: "jobs"}, Spec: queue.Spec},
				&choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "jobs"}, Spec: choristerv1alpha1.ChoStorageSpec{Application: app.Name, Domain: "api", Variant: "block", Size: ptr.To(resource.MustParse("1Gi"))}},
			} {
				obj.SetNamespace(sandbox)
				obj.SetAnnotations(queue.Annotations)
				Expect(as(dana).Create(ctx, obj)).To(Succeed())
			}
		})
		blames("SandboxComponentCreated", "ChoQueue/more", "ChoStorage/jobs")
	})

	It("says so when somebody deleted a component and wrote another name into the status of the sandbox", func() {
		begins(1)
		gives(admin, dana)
		deploys(ada, "more", "small")
		settle(sandboxes, sandboxNow())
		queue := &choristerv1alpha1.ChoQueue{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: sandbox, Name: "jobs"}, queue)).To(Succeed())
		writes(dana, func(status *choristerv1alpha1.ChoSandboxStatus) {
			status.Deletions = append(status.Deletions, choristerv1alpha1.ComponentDeletion{Component: "ChoQueue/jobs", UID: queue.UID, User: ada,
				At: metav1.Now(), Generation: queue.Generation, Notes: queue.Annotations["chorister.dev/edits"]})
		})
		withoutWebhooks(func() { Expect(as(dana).Delete(ctx, queue)).To(Succeed()) })
		blames("SandboxComponentDeleted", "ChoQueue/jobs")
	})

	It("says so when somebody changed a ChoNetwork and wrote another name there", func() {
		begins(1)
		gives(admin, dana)
		networks := &controller.ChoNetworkReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "ways", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		Expect(as(ada).Create(ctx, network)).To(Succeed())
		settle(networks, network)
		withoutWebhooks(func() {
			network.Spec.Egress = &choristerv1alpha1.NetworkEgressSpec{}
			network.Annotations = noted("spec", network.Status.Audited.Edits+1, network.Generation+1)
			Expect(as(dana).Update(ctx, network)).To(Succeed())
		})
		settle(networks, network)
		blames("NetworkChanged", "ChoNetwork/ways")
	})

	It("takes no approval of a request in whose status somebody took out that they changed the sandbox", func() {
		begins(1)
		gives(admin, dana)
		deploys(dana, "jobs", "medium")
		pr := asks(ben)
		Expect(approves(dana, pr)).To(changed(dana))
		withoutWebhooks(func() {
			now := pr.DeepCopy()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), now)).To(Succeed())
			now.Status.Content.Editors = slices.DeleteFunc(now.Status.Content.Editors, func(e choristerv1alpha1.ContentEditor) bool { return e.User == dana })
			Expect(as(dana).Status().Update(ctx, now)).To(Succeed())
		})
		Expect(approves(dana, pr)).To(MatchError(ContainSubstring("isn't as chorister wrote it")))
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionFailed))
		Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "PromotionFailed"), HaveField("Details", HaveKeyWithValue("reason", ContainSubstring("ContentRefused"))))))
	})

	It("takes no approval of a request in which somebody wrote that another person asked", func() {
		begins(1)
		gives(admin, dana)
		deploys(ada, "jobs", "medium")
		real := asks(ben)
		Expect(real.Annotations).To(HaveKey("chorister.dev/asked-by"))
		var forged []*choristerv1alpha1.ChoPromotionRequest
		withoutWebhooks(func() {
			for name, note := range map[string]map[string]string{
				"-none":    nil,
				"-another": {"chorister.dev/asked-by": real.Annotations["chorister.dev/asked-by"]},
				"-made-up": {"chorister.dev/asked-by": fmt.Sprintf(`{"user":%q,"at":%q,"seal":"made up"}`, ben, time.Now().UTC().Format(time.RFC3339))},
			} {
				pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: app.Name + name, Namespace: "default", Annotations: note}, Spec: real.Spec}
				Expect(as(dana).Create(ctx, pr)).To(Succeed())
				forged = append(forged, pr)
			}
		})
		for _, pr := range forged {
			// Before chorister looks at it, as the webhook sees it.
			pr.Status.Phase, pr.Status.Content = choristerv1alpha1.PromotionPending, real.Status.Content
			approval.SealContent(pr)
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())
			now := pr.DeepCopy()
			now.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: dana, Role: "org-admin", ApprovedAt: metav1.Now()}}
			Expect(as(dana).Status().Update(ctx, now)).To(MatchError(ContainSubstring("nobody knows who asked for this promotion")), pr.Name)

			why := "none fits here, so this did not come from chorister"
			if len(pr.Annotations) == 0 {
				why = "it has no note of chorister's webhook"
			}
			settle(promotions, pr)
			Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionFailed), pr.Name)
			Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "PromotionRequested"), HaveField("Resource", "ChoPromotionRequest/"+pr.Name), HaveField("Actor", "unknown"),
				HaveField("Details", And(HaveKeyWithValue("requestedBy", "unknown"), HaveKeyWithValue("claimed", ben), HaveKeyWithValue("actorUnknown", ContainSubstring(why)))))))
			Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "PromotionFailed"), HaveField("Resource", "ChoPromotionRequest/"+pr.Name),
				HaveField("Details", HaveKeyWithValue("reason", ContainSubstring("RequesterUnknown"))))))
		}

		By("keeping who asked, whatever others write there later")
		for _, note := range []string{`null`, `"somebody"`} {
			Expect(as(dana).Patch(ctx, real.DeepCopy(), client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"annotations":{"chorister.dev/asked-by":`+note+`}}}`)))).To(Succeed())
		}
		Expect(approves(ben, real)).To(MatchError(ContainSubstring("cannot approve their own promotion request")))
		Expect(approves(dana, real)).To(Succeed())
		Expect(real.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting))
	})

	It("doesn't take an old status of the sandbox, from before somebody changed it", func() {
		begins(1)
		gives(admin, dana)
		settle(sandboxes, sandboxNow())
		old := sandboxNow().Status
		deploys(dana, "jobs", "medium")
		asks(ben) // This doesn't wait whether dana goes on.
		Expect(sandboxNow().Status.Editors).To(HaveKey(dana))
		writes(dana, func(status *choristerv1alpha1.ChoSandboxStatus) { *status = old })
		pr := asks(ben)
		Expect(approves(dana, pr)).To(changed(dana), "the note of the webhook on the queue still names dana")
	})

	It("doesn't take an old status of the sandbox, from before somebody changed or deleted a ChoNetwork", func() {
		begins(1)
		gives(admin, dana)
		gives(admin, olga)
		networks := &controller.ChoNetworkReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "ways", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "api"}}
		settle(sandboxes, sandboxNow())
		old := sandboxNow().Status
		Expect(as(dana).Create(ctx, network)).To(Succeed())
		settle(networks, network)
		settle(sandboxes, sandboxNow())
		Expect(sandboxNow().Status.Editors).To(HaveKey(dana))
		with := sandboxNow().Status
		writes(dana, func(status *choristerv1alpha1.ChoSandboxStatus) { *status = old })
		tells(dana)

		By("putting back one that has the network, after it is gone")
		Expect(as(olga).Delete(ctx, network)).To(Succeed())
		_, err := networks.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
		Expect(err).NotTo(HaveOccurred())
		Expect(sandboxNow().Status.Editors).To(HaveKey(olga))
		Expect(with.Editors).NotTo(HaveKey(olga))
		writes(olga, func(status *choristerv1alpha1.ChoSandboxStatus) { *status = with })
		tells(olga)
	})
})
