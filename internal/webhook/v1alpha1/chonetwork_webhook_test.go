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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var _ = Describe("ChoNetwork Webhook", func() {
	var (
		validator ChoNetworkCustomValidator
	)

	BeforeEach(func() {
		validator = ChoNetworkCustomValidator{Reader: k8sClient}
	})

	Context("When creating or updating ChoNetwork under Validating Webhook", func() {
		It("Should refuse ingress from anything but the internet", func() {
			obj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "internal-ingress"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internal",
						Port: 8080,
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(MatchError(ContainSubstring("declare consumes and supplies")))
		})

		It("Should deny internet ingress without auth", func() {
			obj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "no-auth-internet"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("requires an auth block"))
		})

		It("Should admit internet ingress with JWT auth", func() {
			obj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "auth-internet"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
						Auth: &choristerv1alpha1.NetworkAuthSpec{
							JWT: &choristerv1alpha1.JWTAuthSpec{
								Issuer:  "https://idp.example.com",
								JWKSUri: "https://idp.example.com/.well-known/jwks.json",
							},
						},
					},
				},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should deny a path that another ChoNetwork in the sandbox has, with its name", func() {
			homeOf("default", "myapp", "payments")
			sandbox := "myapp-payments-sandbox-paths"
			ownNamespace("default", sandbox)
			home := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: sandbox, Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: "myapp", Domain: "payments", Name: "paths", Owner: "dana@example.com"}}
			Expect(k8sClient.Create(ctx, home)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, home)).To(Succeed()) })
			network := func(name, namespace string, routes ...choristerv1alpha1.NetworkRouteSpec) *choristerv1alpha1.ChoNetwork {
				return &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
					Spec: choristerv1alpha1.ChoNetworkSpec{Application: "myapp", Domain: "payments", Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Routes: routes,
						Auth: &choristerv1alpha1.NetworkAuthSpec{JWT: &choristerv1alpha1.JWTAuthSpec{Issuer: "https://idp.example.com", JWKSUri: "https://idp.example.com/keys"}}}}}
			}
			app := &choristerv1alpha1.ChoApplication{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "myapp"}, app)).To(Succeed())
			app.Spec.Policy.Network.Ingress.AllowAnonymousRoutes = true
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			DeferCleanup(func() {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				app.Spec.Policy.Network.Ingress.AllowAnonymousRoutes = false
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
			})
			open, asks := choristerv1alpha1.NetworkRouteSpec{Path: "/paid", Auth: "none"}, choristerv1alpha1.NetworkRouteSpec{Path: "/paid"}
			hook := network("hook", sandbox, open)
			Expect(k8sClient.Create(ctx, hook)).To(Succeed())
			taken := MatchError(ContainSubstring("ChoNetwork hook declares /paid too, and only one of them can answer there. Take it out of that one first"))
			Expect(k8sClient.Create(ctx, network("boss", sandbox, asks))).To(taken)
			Expect(k8sClient.Create(ctx, network("boss", sandbox, open))).To(taken)

			By("having others beside it, and giving one of them the path")
			boss := network("boss", sandbox, choristerv1alpha1.NetworkRouteSpec{Path: "/paid/back", Auth: "none"}, choristerv1alpha1.NetworkRouteSpec{Path: "/paid/"})
			Expect(k8sClient.Create(ctx, boss)).To(Succeed())
			boss.Spec.Ingress.Routes = append(boss.Spec.Ingress.Routes, asks)
			Expect(k8sClient.Update(ctx, boss)).To(taken)
			Expect(k8sClient.Update(ctx, hook)).To(Succeed(), "its own path is no problem")

			By("replacing one in production, which only a promotion does")
			validator := ChoNetworkCustomValidator{Reader: k8sClient}
			ownNamespace("default", "myapp-payments")
			before := network("before", "myapp-payments", open)
			Expect(k8sClient.Create(ctx, before)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, before))).To(Succeed()) })
			_, err := validator.ValidateCreate(ctx, network("hook", "myapp-payments", open))
			Expect(err).NotTo(HaveOccurred())
			for _, obj := range []*choristerv1alpha1.ChoNetwork{hook, boss} {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
				obj.Finalizers = nil
				Expect(k8sClient.Update(ctx, obj)).To(Succeed())
				Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
			}
		})

		It("Should deny wildcard egress", func() {
			obj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "wildcard-egress"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Egress: &choristerv1alpha1.NetworkEgressSpec{
						Allowlist: []string{"*"},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("wildcard egress"))
		})

		It("Should admit internet ingress where all routes have auth=none, if the application allows those", func() {
			obj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "all-routes-none"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
						Auth: &choristerv1alpha1.NetworkAuthSpec{
							JWT: &choristerv1alpha1.JWTAuthSpec{
								Issuer:  "https://idp.example.com",
								JWKSUri: "https://idp.example.com/.well-known/jwks.json",
							},
						},
						Routes: []choristerv1alpha1.NetworkRouteSpec{
							{Path: "/api/*", Auth: "none"},
							{Path: "/healthz", Auth: "none"},
						},
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(MatchError(And(ContainSubstring("allowAnonymousRoutes"), Not(ContainSubstring("all routes")))))
		})

		It("Should let the application decide about routes with auth=none", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "whopen", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}},
						Network:    &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example.com"}}}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			network := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Name: "partial-none", Namespace: homeOf("default", app.Name, "payments")},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: app.Name,
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
						Auth: &choristerv1alpha1.NetworkAuthSpec{
							JWT: &choristerv1alpha1.JWTAuthSpec{
								Issuer:  "https://idp.example.com",
								JWKSUri: "https://idp.example.com/.well-known/jwks.json",
							},
						},
						Routes: []choristerv1alpha1.NetworkRouteSpec{
							{Path: "/api/*"},                 // inherits default auth
							{Path: "/healthz", Auth: "none"}, // explicit anonymous
						},
					},
					Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.stripe.com"}},
				},
			}
			Expect(k8sClient.Create(ctx, network)).To(MatchError(ContainSubstring(`path "/healthz" has auth "none", but the application doesn't allow`)))

			app.Spec.Policy.Network.Ingress.AllowAnonymousRoutes = true
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			// Only said, not refused: the administrator can allow the host afterwards.
			warnings, err := validator.ValidateUpdate(ctx, network, network)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(ConsistOf(And(ContainSubstring(`"api.stripe.com" is not in the application's approved allowlist`), ContainSubstring("can't be promoted"))))

			// Forbidden again, the ChoNetwork can still close something, but not open more.
			app.Spec.Policy.Network.Ingress.AllowAnonymousRoutes = false
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			network.Spec.Egress = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			network.Spec.Ingress.Routes = append(network.Spec.Ingress.Routes, choristerv1alpha1.NetworkRouteSpec{Path: "/more", Auth: "none"})
			Expect(k8sClient.Update(ctx, network)).To(MatchError(And(ContainSubstring(`path "/more"`), Not(ContainSubstring("/healthz")))))
			Expect(k8sClient.Delete(ctx, network)).To(Succeed())
		})

		It("Should admit specific egress destinations", func() {
			obj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "specific-egress"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Egress: &choristerv1alpha1.NetworkEgressSpec{
						Allowlist: []string{"api.stripe.com", "api.twilio.com"},
					},
				},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should validate on update with same rules", func() {
			oldObj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "valid-network"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Egress: &choristerv1alpha1.NetworkEgressSpec{
						Allowlist: []string{"api.stripe.com"},
					},
				},
			}
			newObj := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Namespace: homeOf("default", "myapp", "payments"), Name: "valid-network"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "payments",
					Egress: &choristerv1alpha1.NetworkEgressSpec{
						Allowlist: []string{"*"},
					},
				},
			}
			_, err := validator.ValidateUpdate(ctx, oldObj, newObj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("wildcard egress"))
		})
	})
})
