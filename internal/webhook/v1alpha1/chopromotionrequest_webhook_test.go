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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var _ = Describe("ChoPromotionRequest Webhook", func() {
	Context("When creating ChoPromotionRequest under Validating Webhook", func() {
		It("Should reject when application is empty", func() {
			pr := &choristerv1alpha1.ChoPromotionRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-pr-no-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{
					Domain:      "payments",
					Sandbox:     "alice",
					RequestedBy: "dev@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, pr)).Error().To(HaveOccurred())
		})

		It("Should reject when domain is empty", func() {
			pr := &choristerv1alpha1.ChoPromotionRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-pr-no-domain",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{
					Application: "myapp",
					Sandbox:     "alice",
					RequestedBy: "dev@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, pr)).Error().To(HaveOccurred())
		})

		It("Should reject when sandbox is empty", func() {
			pr := &choristerv1alpha1.ChoPromotionRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-pr-no-sandbox",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{
					Application: "myapp",
					Domain:      "payments",
					RequestedBy: "dev@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, pr)).Error().To(HaveOccurred())
		})

		It("Should reject when requestedBy is empty", func() {
			pr := &choristerv1alpha1.ChoPromotionRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-pr-no-requester",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{
					Application: "myapp",
					Domain:      "payments",
					Sandbox:     "alice",
				},
			}
			Expect(k8sClient.Create(ctx, pr)).Error().To(HaveOccurred())
		})

		// The suite's own user is also the manager's, so people are impersonated.
		as := func(username string) client.Client {
			c := rest.CopyConfig(cfg)
			c.Impersonate = rest.ImpersonationConfig{UserName: username, Groups: []string{"system:masters"}}
			cl, err := client.New(c, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			return cl
		}

		It("Should take requests only in one's own name and leave the outcome to the controller", func() {
			newPR := func() *choristerv1alpha1.ChoPromotionRequest {
				return &choristerv1alpha1.ChoPromotionRequest{
					ObjectMeta: metav1.ObjectMeta{Name: "test-pr-valid", Namespace: "default"},
					Spec: choristerv1alpha1.ChoPromotionRequestSpec{
						Application: "myapp", Domain: "payments", Sandbox: "alice", RequestedBy: "dev@example.com",
					},
				}
			}
			By("refusing a colleague's name")
			Expect(apierrors.IsForbidden(as("mallory@example.com").Create(ctx, newPR()))).To(BeTrue())

			dev := as("dev@example.com")
			pr := newPR()
			Expect(dev.Create(ctx, pr)).To(Succeed())

			By("refusing to change what was requested")
			changed := pr.DeepCopy()
			changed.Spec.RequestedBy = "colleague@example.com"
			Expect(k8sClient.Update(ctx, changed)).To(MatchError(ContainSubstring("cannot be changed")))

			By("refusing a self-made approval, but accepting it from the controller")
			pr.Status.Phase = "Approved"
			Expect(apierrors.IsForbidden(dev.Status().Update(ctx, pr.DeepCopy()))).To(BeTrue())
			stale := pr.DeepCopy()
			Expect(k8sClient.Status().Update(ctx, pr)).To(Succeed())

			By("telling an approver who read the request before that, and accusing nobody")
			bob := as("bob@example.com")
			stale.Status = choristerv1alpha1.ChoPromotionRequestStatus{Approvals: []choristerv1alpha1.PromotionApproval{
				{Approver: "bob@example.com", Role: "org-admin", ApprovedAt: metav1.Now()}}}
			err := bob.Status().Update(ctx, stale)
			Expect(apierrors.IsConflict(err)).To(BeTrue(), "%v", err)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			Expect(pr.Status.Approvals).To(BeEmpty())
			Expect(pr.Status.Phase).To(Equal("Approved"))
		})
	})
})
