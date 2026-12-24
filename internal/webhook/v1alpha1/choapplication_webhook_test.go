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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("ChoApplication Webhook", func() {
	var (
		validator ChoApplicationCustomValidator
	)

	BeforeEach(func() {
		validator = ChoApplicationCustomValidator{Reader: k8sClient}
	})

	Context("When creating or updating ChoApplication under Validating Webhook", func() {
		It("Should admit a valid ChoApplication", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance:       "essential",
						ArchiveRetention: "90d",
						Promotion: choristerv1alpha1.PromotionPolicy{
							RequiredApprovers: 1,
							AllowedRoles:      []string{"developer"},
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments", Sensitivity: "internal"},
					},
				},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should deny a new domain whose namespace belongs to somebody else", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "whbank-pricing", Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/whbank"}}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			with := func(name, namespace string, domains ...string) *choristerv1alpha1.ChoApplication {
				app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
				app.Spec.Policy.Compliance = "essential"
				for _, domain := range domains {
					app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: domain})
				}
				return app
			}
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cilium-x"}})).To(Succeed())
			for name, app := range map[string]*choristerv1alpha1.ChoApplication{
				"same name":     with("whbank", "team", "web", "pricing"),
				"not chorister": with("cilium", "default", "x"),
				"reserved":      with("kube", "default", "anything"),
			} {
				_, err := validator.ValidateCreate(ctx, app)
				Expect(err).To(MatchError(ContainSubstring("can't be used")), name)
			}
			_, err := validator.ValidateCreate(ctx, with("whbank", "default", "pricing"))
			Expect(err).NotTo(HaveOccurred())
			_, err = validator.ValidateUpdate(ctx, with("whbank", "team", "web"), with("whbank", "team", "web", "pricing"))
			Expect(err).To(MatchError(ContainSubstring("can't be used")))
			// An application that already has the domain must be able to close other paths.
			_, err = validator.ValidateUpdate(ctx, with("whbank", "team", "web", "pricing"), with("whbank", "team", "pricing"))
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should deny creation when consumes reference is unresolved", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name: "payments",
							Consumes: []choristerv1alpha1.ConsumeRef{
								{Domain: "auth", Services: []string{"auth-svc"}, Port: 8080},
							},
						},
						{Name: "auth"}, // no supplies
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("does not declare supplies"))
		})

		It("Should deny creation when dependency cycle exists", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:     "a",
							Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "b", Port: 8080}},
							Supplies: &choristerv1alpha1.SupplySpec{Port: 8080},
						},
						{
							Name:     "b",
							Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "a", Port: 8080}},
							Supplies: &choristerv1alpha1.SupplySpec{Port: 8080},
						},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("cycle"))
		})

		It("Should deny creation when compliance escalation is violated", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "regulated",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"admin"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments", Sensitivity: "public"},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("weaker than application compliance"))
		})

		It("Should deny creation when archive retention is below 30 days", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance:       "essential",
						ArchiveRetention: "7d",
						Promotion:        choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments"},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("below minimum 30 days"))
		})

		It("Should deny creation when the audit retention can't be read", func() {
			obj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance:     "essential",
						AuditRetention: "7 years",
						Promotion:      choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments"},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(MatchError(ContainSubstring("spec.policy.auditRetention")))
		})

		It("Should validate on update with same rules", func() {
			oldObj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			newObj := &choristerv1alpha1.ChoApplication{
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "regulated",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"admin"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments", Sensitivity: "public"},
					},
				},
			}
			_, err := validator.ValidateUpdate(ctx, oldObj, newObj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("weaker than application compliance"))
		})

		It("Should admit an update that leaves an invalid spec as it is", func() {
			oldObj := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Finalizers: []string{"chorister.dev/application-cleanup"}},
				Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
					{Name: "payments", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"db"}, Port: 8080}}},
					{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080}},
				}},
			}
			newObj := oldObj.DeepCopy()
			newObj.Finalizers = nil
			_, err := validator.ValidateUpdate(ctx, oldObj, newObj)
			Expect(err).NotTo(HaveOccurred())

			newObj.Spec.Owners = []string{"owner@example.com"}
			_, err = validator.ValidateUpdate(ctx, oldObj, newObj)
			Expect(err).To(MatchError(ContainSubstring("supplies only [api]")))
		})
	})
})
