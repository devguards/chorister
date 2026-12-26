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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var _ = Describe("ChoDomainMembership Webhook", func() {
	Context("When creating ChoDomainMembership under Validating Webhook", func() {
		It("Should reject when application is empty", func() {
			m := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-member-no-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Domain:   "payments",
					Identity: "alice@example.com",
					Role:     "developer",
				},
			}
			Expect(k8sClient.Create(ctx, m)).Error().To(HaveOccurred())
		})

		It("Should reject when identity is empty", func() {
			m := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-member-no-identity",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "myapp",
					Domain:      "payments",
					Role:        "developer",
				},
			}
			Expect(k8sClient.Create(ctx, m)).Error().To(HaveOccurred())
		})

		It("Should accept when all required fields are present", func() {
			m := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-member-valid",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "myapp",
					Domain:      "payments",
					Identity:    "alice@example.com",
					Role:        "developer",
				},
			}
			Expect(k8sClient.Create(ctx, m)).To(Succeed())
		})

		It("warns about one without an end where that gives nothing", func() {
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "ends", Namespace: "default"}, Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners:  []string{"owner@example.com"},
				Policy:  choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "hr", Sensitivity: "restricted"}, {Name: "shop", Sensitivity: "confidential"}},
			}}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, app)).To(Succeed()) })
			heard := &hears{}
			config := rest.CopyConfig(cfg)
			config.WarningHandler = heard
			c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
			Expect(err).NotTo(HaveOccurred())
			// told returns the warnings about a membership in domain, and about the same with an end.
			told := func(domain string) []string {
				GinkgoHelper()
				heard.all = nil
				m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{GenerateName: "ends-", Namespace: app.Namespace},
					Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: app.Name, Domain: domain, Identity: "ada@example.com", Role: "developer"}}
				Expect(c.Create(ctx, m)).To(Succeed())
				DeferCleanup(func() { Expect(k8sClient.Delete(ctx, m)).To(Succeed()) })
				without := heard.all
				m.Finalizers = []string{"example.com/x"} // Like the controller, which changes nothing that this is about.
				Expect(c.Update(ctx, m)).To(Succeed())
				m.Finalizers, m.Spec.ExpiresAt = nil, ptr.To(metav1.NewTime(time.Now().Add(time.Hour)))
				Expect(c.Update(ctx, m)).To(Succeed())
				Expect(heard.all).To(HaveLen(len(without)))
				return without
			}
			Expect(told("hr")).To(ConsistOf(And(ContainSubstring("spec.expiresAt"), ContainSubstring("hr is restricted"))))
			Expect(told("shop")).To(BeEmpty())
			app.Spec.Policy.Compliance = "regulated"
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			Expect(told("shop")).To(ConsistOf(And(ContainSubstring("spec.expiresAt"), ContainSubstring("ends is regulated"))))
		})
	})
})
