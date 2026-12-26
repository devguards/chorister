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
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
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

// The controllers, all webhooks and Kubernetes' own access rules together: people
// who have a membership and nothing else.
var _ = Describe("A promotion by members", func() {
	It("should run the approved digest, and name everybody who had a part in it", func() {
		as := func(user string, groups ...string) client.Client {
			config := rest.CopyConfig(cfg)
			config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: groups}
			c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
			return c
		}
		var up atomic.Bool
		var tag atomic.Value
		tag.Store("sha256:" + strings.Repeat("a", 64))
		registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if !up.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Docker-Content-Digest", tag.Load().(string))
		}))
		DeferCleanup(registry.Close)
		image := strings.TrimPrefix(registry.URL, "http://") + "/app:1"

		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "members", Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"o@x"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "standard",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
		sb := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "members-dev", Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: "members", Domain: "api", Name: "dev", Owner: "dev@x"}}
		sandbox := ownership.SandboxNamespace("members", "api", "dev")
		web := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "members", Domain: "api", Image: image}}
		for _, obj := range []client.Object{app, sb, namespaceOf(ownership.ForDomain(app, "api"))} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		app.Status.Audited = &choristerv1alpha1.AuditedState{Generation: app.Generation}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{Paths: []string{filepath.Join("..", "..", "controller", "testdata", "crds")}, ErrorIfPathMissing: true})
		Expect(err).NotTo(HaveOccurred())
		sandboxes := &controller.ChoSandboxReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: audit.NewMemoryLogger()}
		_, err = sandboxes.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sb)})
		Expect(err).NotTo(HaveOccurred())
		Expect(as("dev@x", "system:masters").Create(ctx, web)).To(Succeed()) // k8sClient has chorister's own name
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
			Expect(k8sClient.Delete(ctx, sb)).To(Succeed())
		})

		log := audit.NewMemoryLogger()
		members := &controller.ChoDomainMembershipReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		promotions := &controller.ChoPromotionRequestReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log, Scanner: scanning.SignatureScanner{}}
		settle := func(r reconcile.Reconciler, obj client.Object) {
			for range 6 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				ExpectWithOffset(1, err).NotTo(HaveOccurred())
			}
			ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		}
		for user, role := range map[string]string{"dev@x": "developer", "boss@x": "org-admin"} {
			m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: strings.TrimSuffix(user, "@x"), Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "members", Domain: "api", Identity: user, Role: role,
					ExpiresAt: &metav1.Time{Time: time.Now().Add(time.Hour)}}}
			Expect(as("admin@x", "system:masters").Create(ctx, m)).To(Succeed())
			settle(members, m)
			DeferCleanup(func() {
				Expect(k8sClient.Delete(ctx, m)).To(Succeed())
				_, err := members.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
				Expect(err).NotTo(HaveOccurred())
			})
		}
		dev, boss := as("dev@x"), as("boss@x")
		approve := func() error {
			pr := &choristerv1alpha1.ChoPromotionRequest{}
			ExpectWithOffset(1, boss.Get(ctx, client.ObjectKey{Namespace: "default", Name: "members"}, pr)).To(Succeed())
			m := &choristerv1alpha1.ChoDomainMembership{}
			ExpectWithOffset(1, boss.Get(ctx, client.ObjectKey{Namespace: "default", Name: "boss"}, m)).To(Succeed())
			if err := approval.CanApprove(pr, "boss@x"); err != nil {
				return err
			}
			pr.Status.Approvals = append(pr.Status.Approvals, choristerv1alpha1.PromotionApproval{
				Approver: "boss@x", Role: m.Spec.Role, ApprovedAt: metav1.Now()})
			return boss.Status().Update(ctx, pr)
		}

		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "members", Namespace: "default"},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "members", Domain: "api", Sandbox: "dev", RequestedBy: "dev@x"}}
		Expect(dev.Create(ctx, pr)).To(Succeed())
		settle(promotions, pr)
		Expect(approve()).To(MatchError(ContainSubstring("503")), "nobody knows yet what the tag stands for")

		up.Store(true)
		settle(promotions, pr)
		want := image + "@" + tag.Load().(string)
		Expect(pr.Status.Content.Resources).To(HaveExactElements(HaveField("Image", want)))

		By("refusing a member who claims another digest or removes the record")
		forged := pr.DeepCopy()
		forged.Status.Content.Resources[0].Image = image
		Expect(apierrors.IsForbidden(boss.Status().Update(ctx, forged))).To(BeTrue())
		forged = pr.DeepCopy()
		forged.Status.Audited = nil
		Expect(apierrors.IsForbidden(boss.Status().Update(ctx, forged))).To(BeTrue())

		By("moving the tag before the approval")
		tag.Store("sha256:" + strings.Repeat("b", 64))
		Expect(approve()).To(Succeed())
		settle(promotions, pr)
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting), "it doesn't run yet")
		production := &choristerv1alpha1.ChoCompute{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "members-api", Name: "web"}, production)).To(Succeed())
		Expect(production.Spec.Image).To(Equal(want))

		By("losing the registry while it starts")
		up.Store(false)
		meta.SetStatusCondition(&production.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Runs", ObservedGeneration: production.Generation})
		Expect(k8sClient.Status().Update(ctx, production)).To(Succeed())
		settle(promotions, pr)
		Expect(pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionCompleted))

		got := make([]string, 0, 7)
		for _, e := range log.GetEvents() {
			got = append(got, e.Action+" by "+e.Actor)
			if strings.HasPrefix(e.Action, "Promotion") {
				Expect(e.Details).To(HaveKeyWithValue("resources", "ChoCompute/web "+want), e.Action)
			}
		}
		Expect(got).To(Equal([]string{
			"MembershipGranted by admin@x", "MembershipGranted by admin@x",
			"SandboxComponentCreated by dev@x", // before the request, so that no approver can hide that
			"PromotionRequested by dev@x", "PromotionApprovalGiven by boss@x",
			"PromotionApproved by system:chorister-controller", "PromotionExecuting by system:chorister-controller",
			"PromotionCompleted by system:chorister-controller",
		}))

		By("letting developers withdraw their own request, and do nothing else to one")
		request := func(who client.Client, name, requester string) *choristerv1alpha1.ChoPromotionRequest {
			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "members", Domain: "api", Sandbox: "dev", RequestedBy: requester}}
			Expect(who.Create(ctx, pr)).To(Succeed())
			settle(promotions, pr)
			return pr
		}
		up.Store(true)
		mine, theirs := request(dev, "mine", "dev@x"), request(boss, "theirs", "boss@x")
		Expect(approval.Reject(ctx, dev, theirs, "dev@x", "test", time.Now())).To(Succeed(), "dev can't read which roles count")
		Expect(dev.Status().Update(ctx, theirs)).To(MatchError(ContainSubstring("only counts approvals and rejections by org-admin")))
		forged = mine.DeepCopy()
		forged.Status.Phase = choristerv1alpha1.PromotionApproved
		Expect(apierrors.IsForbidden(dev.Status().Update(ctx, forged))).To(BeTrue())
		Expect(approval.Reject(ctx, dev, mine, "dev@x", "test", time.Now())).To(Succeed())
		Expect(dev.Status().Update(ctx, mine)).To(Succeed())
		settle(promotions, mine)
		events := log.GetEvents()
		Expect(events[len(events)-1]).To(And(HaveField("Actor", "dev@x"), HaveField("Resource", "ChoPromotionRequest/mine")))
	})
})

// namespaceOf returns a namespace as the controller makes it.
func namespaceOf(c ownership.Claim) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: c.Namespace, Labels: c.Labels, Annotations: map[string]string{ownership.Annotation: c.Owner}}}
}
