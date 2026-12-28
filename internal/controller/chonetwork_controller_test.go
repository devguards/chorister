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
	"slices"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("ChoNetwork Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default", // TODO(user):Modify as needed
		}
		chonetwork := &choristerv1alpha1.ChoNetwork{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ChoNetwork")
			err := k8sClient.Get(ctx, typeNamespacedName, chonetwork)
			if err != nil && errors.IsNotFound(err) {
				resource := &choristerv1alpha1.ChoNetwork{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
					// TODO(user): Specify other spec details if needed.
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			// TODO(user): Cleanup logic after each test, like removing the resource instance.
			resource := &choristerv1alpha1.ChoNetwork{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ChoNetwork")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ChoNetworkReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewMemoryLogger(),
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())
			// TODO(user): Add more specific assertions depending on your controller's reconciliation logic.
			// Example: If you expect a certain status condition after reconciliation, verify it here.
		})
	})

	// -----------------------------------------------------------------------
	// 1A.8 — Network policy reconciliation (envtest)
	// -----------------------------------------------------------------------

	Context("1A.8 — Network policy reconciliation", func() {
		It("should generate allow-rule when consumes declares a port", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "netpol-consumes", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:     "payments",
							Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"auth-svc"}, Port: 8080}},
						},
						{
							Name:     "auth",
							Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"auth-svc"}, Port: 8080},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, "chorister.dev/application-cleanup")
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			// Two reconciles: add finalizer + create resources
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert egress allow policy in payments namespace
			egressPolicy := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "allow-egress-to-auth-8080", Namespace: "netpol-consumes-payments",
			}, egressPolicy)).To(Succeed())
			Expect(egressPolicy.Spec.Egress).To(HaveLen(1))
			Expect(egressPolicy.Spec.Egress[0].Ports).To(HaveLen(1))

			// Assert ingress allow policy in auth namespace
			ingressPolicy := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "allow-ingress-from-payments-8080", Namespace: "netpol-consumes-auth",
			}, ingressPolicy)).To(Succeed())
			Expect(ingressPolicy.Spec.Ingress).To(HaveLen(1))
			Expect(ingressPolicy.Spec.Ingress[0].From).To(HaveLen(1))

			// Both sides must name the exact production namespace. Sandboxes carry
			// the same application and domain labels, so matching on those lets a
			// payments sandbox reach production auth.
			Expect(egressPolicy.Spec.Egress[0].To[0].NamespaceSelector.MatchLabels).To(Equal(
				map[string]string{"kubernetes.io/metadata.name": "netpol-consumes-auth"}))
			Expect(ingressPolicy.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels).To(Equal(
				map[string]string{"kubernetes.io/metadata.name": "netpol-consumes-payments"}))

			// Only the pods of the declared service, not the database next to them.
			services := metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "app", Operator: metav1.LabelSelectorOpIn, Values: []string{"auth-svc"}},
			}}
			Expect(egressPolicy.Spec.Egress[0].To).To(HaveLen(1))
			Expect(*egressPolicy.Spec.Egress[0].To[0].PodSelector).To(Equal(services))
			Expect(ingressPolicy.Spec.PodSelector).To(Equal(services))
		})

		It("should not generate allow-rule when no consumes declared", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "netpol-no-consumes", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "api"},
						{Name: "worker"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			putOnRecord(app)
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, "chorister.dev/application-cleanup")
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Only default-deny should exist, no consumes-egress policies
			npList := &networkingv1.NetworkPolicyList{}
			Expect(k8sClient.List(ctx, npList, client.InNamespace("netpol-no-consumes-api"),
				client.MatchingLabels{"chorister.dev/netpol-type": "consumes-egress"})).To(Succeed())
			Expect(npList.Items).To(BeEmpty())
		})

		It("should set error in status on supply mismatch", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "netpol-mismatch", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:     "payments",
							Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"auth-svc"}, Port: 8080}},
						},
						{
							Name: "auth",
							// No Supplies - mismatch
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			putOnRecord(app)
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, "chorister.dev/application-cleanup")
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Check status has validation error
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			var validCondition *metav1.Condition
			for i := range app.Status.Conditions {
				if app.Status.Conditions[i].Type == "Valid" {
					validCondition = &app.Status.Conditions[i]
					break
				}
			}
			Expect(validCondition).NotTo(BeNil())
			Expect(validCondition.Status).To(Equal(metav1.ConditionFalse))
			Expect(validCondition.Message).To(ContainSubstring("does not declare supplies"))
		})

		It("should not allow access on wrong port", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "netpol-wrong-port", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:     "payments",
							Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{"auth-svc"}, Port: 8080}},
						},
						{
							Name:     "auth",
							Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"auth-svc"}, Port: 9090}, // different port
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			putOnRecord(app)
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, "chorister.dev/application-cleanup")
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Port mismatch: no egress allow policy should be created
			egressPolicy := &networkingv1.NetworkPolicy{}
			err = k8sClient.Get(ctx, types.NamespacedName{
				Name: "allow-egress-to-auth-8080", Namespace: "netpol-wrong-port-payments",
			}, egressPolicy)
			Expect(errors.IsNotFound(err)).To(BeTrue())

			// Check validation error in status
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			var validCondition *metav1.Condition
			for i := range app.Status.Conditions {
				if app.Status.Conditions[i].Type == "Valid" {
					validCondition = &app.Status.Conditions[i]
					break
				}
			}
			Expect(validCondition).NotTo(BeNil())
			Expect(validCondition.Status).To(Equal(metav1.ConditionFalse))
			Expect(validCondition.Message).To(ContainSubstring("port"))
		})

		It("should allow DNS egress only for names of the cluster", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "netpol-dns-test", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "web"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			putOnRecord(app)
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, "chorister.dev/application-cleanup")
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// A plain rule for port 53 would let through every question.
			denyPolicy := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "default-deny", Namespace: "netpol-dns-test-web",
			}, denyPolicy)).To(Succeed())
			Expect(denyPolicy.Spec.Egress).To(BeEmpty())
			Expect(ciliumPolicyNames("netpol-dns-test-web")).To(ConsistOf("allow-dns"))
		})

		It("should generate CiliumNetworkPolicy FQDN rules for egress allowlist", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "egress-app-payments", Annotations: map[string]string{ownership.Annotation: "ChoApplication/egress-app-payments/egress-app"}}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, ns) }()

			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "egress-app", Namespace: ns.Name},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "standard",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
						Network: &choristerv1alpha1.AppNetworkPolicy{
							Egress: &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "api.stripe.com", Port: 443}}},
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			defer func() { _ = k8sClient.Delete(ctx, app) }()

			network := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Name: "external", Namespace: ns.Name},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: app.Name,
					Domain:      "payments",
					Egress:      &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.stripe.com"}},
				},
			}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, network) }()

			reconciler := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: network.Name, Namespace: network.Namespace}})
			Expect(err).NotTo(HaveOccurred())

			cnp := &unstructured.Unstructured{}
			cnp.SetAPIVersion("cilium.io/v2")
			cnp.SetKind("CiliumNetworkPolicy")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "external-egress", Namespace: ns.Name}, cnp)).To(Succeed())
			egress := cnp.Object["spec"].(map[string]any)["egress"].([]any)
			Expect(egress).To(HaveLen(2))
			fqdnRule := egress[1].(map[string]any)["toFQDNs"].([]any)
			Expect(fqdnRule[0].(map[string]any)["matchName"]).To(Equal("api.stripe.com"))
		})
	})

	It("says what only lacks an approval, and what the application doesn't allow", func() {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "waits-pay", Annotations: map[string]string{ownership.Annotation: "ChoApplication/waits-pay/waits"}}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		hosts := func(names ...string) *choristerv1alpha1.AppNetworkPolicy {
			policy := &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{}}
			for _, name := range names {
				policy.Egress.Allowlist = append(policy.Egress.Allowlist, choristerv1alpha1.EgressTarget{Host: name, Port: 443})
			}
			return policy
		}
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "waits", Namespace: ns.Name},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"owner@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Network: hosts("old.example.com"),
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}},
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, app) })
		approved(app)
		app.Spec.Policy.Network = hosts("old.example.com", "new.example.com")
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		putOnRecord(app)

		network := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "out", Namespace: ns.Name},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: app.Name, Domain: "pay",
				Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"old.example.com", "new.example.com"}}}}
		Expect(k8sClient.Create(ctx, network)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, network) })
		ready := func() *metav1.Condition {
			GinkgoHelper()
			key := client.ObjectKeyFromObject(network)
			_, err := (&ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}).Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, network)).To(Succeed())
			return meta.FindStatusCondition(network.Status.Conditions, "Ready")
		}

		By("one host that is approved and one that isn't yet")
		condition := ready()
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Reason).To(Equal("NotApproved"))
		Expect(condition.Message).To(And(ContainSubstring("new.example.com"), ContainSubstring("chorister requests --app waits"),
			Not(ContainSubstring("old.example.com")), Not(ContainSubstring("not in the application's approved allowlist"))))

		By("and one that the application doesn't name")
		network.Spec.Egress.Allowlist = append(network.Spec.Egress.Allowlist, "other.example.com")
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		condition = ready()
		Expect(condition.Reason).To(Equal("ValidationFailed"))
		Expect(condition.Message).To(And(ContainSubstring(`"other.example.com" is not in the application's approved allowlist`),
			Not(ContainSubstring(`"new.example.com" is not in`)), ContainSubstring("no approval for it is in force")))

		By("after the approval")
		approved(app)
		network.Spec.Egress.Allowlist = network.Spec.Egress.Allowlist[:2]
		Expect(k8sClient.Update(ctx, network)).To(Succeed())
		Expect(ready().Status).To(Equal(metav1.ConditionTrue))
	})

	It("closes what a ChoNetwork no longer declares", func() {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "closing-pay", Annotations: map[string]string{ownership.Annotation: "ChoApplication/closing-pay/closing"}}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "closing", Namespace: ns.Name},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"owner@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{
					Compliance: "essential",
					Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					Network: &choristerv1alpha1.AppNetworkPolicy{
						Egress:  &choristerv1alpha1.EgressPolicy{Allowlist: []choristerv1alpha1.EgressTarget{{Host: "api.stripe.com", Port: 443}}},
						Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}},
					},
				},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}},
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)

		key := types.NamespacedName{Name: "shop", Namespace: ns.Name}
		network := &choristerv1alpha1.ChoNetwork{}
		declare := func(change func()) {
			GinkgoHelper()
			err := k8sClient.Get(ctx, key, network)
			if errors.IsNotFound(err) {
				network = &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}
			} else {
				Expect(err).NotTo(HaveOccurred())
			}
			network.Spec = choristerv1alpha1.ChoNetworkSpec{
				Application: app.Name, Domain: "pay",
				Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Auth: &choristerv1alpha1.NetworkAuthSpec{
					JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/jwks", Issuer: "https://idp.example"},
				}, Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/healthz", Auth: "none"}, {Path: "/api/*"}}},
				Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.stripe.com"}},
			}
			change()
			if network.UID == "" {
				Expect(k8sClient.Create(ctx, network)).To(Succeed())
			} else {
				Expect(k8sClient.Update(ctx, network)).To(Succeed())
			}
		}
		made := func() (names []string) {
			GinkgoHelper()
			_, err := (&ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}).Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			for _, gvk := range []schema.GroupVersionKind{
				{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicyList"},
				{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "HTTPRouteList"},
			} {
				list := &unstructured.UnstructuredList{}
				list.SetGroupVersionKind(gvk)
				Expect(k8sClient.List(ctx, list, client.InNamespace(ns.Name))).To(Succeed())
				for i := range list.Items {
					names = append(names, list.Items[i].GetKind()+"/"+list.Items[i].GetName())
					if list.Items[i].GetName() != "mine-ingress" {
						Expect(metav1.IsControlledBy(&list.Items[i], network)).To(BeTrue())
					}
				}
			}
			return names
		}
		ingress, egress := []string{"CiliumNetworkPolicy/shop-ingress", "HTTPRoute/shop-ingress"}, []string{"CiliumNetworkPolicy/shop-egress"}
		both := append(slices.Clone(ingress), egress...)

		for _, tt := range []struct {
			name   string
			change func()
			want   []string
		}{
			{"ingress removed", func() { network.Spec.Ingress = nil }, egress},
			{"egress removed", func() { network.Spec.Egress = nil }, ingress},
			{"ingress from another service", func() { network.Spec.Ingress.From = "billing" }, egress},
			{"ingress without a public path", func() { network.Spec.Ingress.Routes = nil }, egress},
			{"ingress without login", func() { network.Spec.Ingress.Auth = nil }, egress},
			{"egress nobody approved", func() { network.Spec.Egress.Allowlist = []string{"evil.example"} }, ingress},
			{"egress with one host nobody approved", func() { network.Spec.Egress.Allowlist = []string{"api.stripe.com", "evil.example"} }, both},
		} {
			By(tt.name)
			declare(func() {})
			Expect(made()).To(ConsistOf(both))
			declare(tt.change)
			Expect(made()).To(ConsistOf(tt.want))
		}
		Expect(k8sClient.Get(ctx, key, network)).To(Succeed())
		Expect(network.Status.Ready).To(BeFalse())

		By("taking the host off the application's allowlist")
		declare(func() {})
		Expect(made()).To(ConsistOf(both))
		allowed := app.Spec.Policy.Network.DeepCopy()
		app.Spec.Policy.Network.Egress = nil
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(made()).To(ConsistOf(ingress))

		By("forbidding paths without a login, which closes them before the audit log knows")
		app.Spec.Policy.Network = allowed.DeepCopy()
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		putOnRecord(app)
		Expect(made()).To(ConsistOf(both))
		app.Spec.Policy.Network.Ingress.AllowAnonymousRoutes = false
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(made()).To(ConsistOf(egress))
		Expect(k8sClient.Get(ctx, key, network)).To(Succeed())
		Expect(meta.FindStatusCondition(network.Status.Conditions, "Ready").Message).To(ContainSubstring(`path "/healthz" has auth "none", but the application doesn't allow`))

		By("allowing them again, which waits for the audit log")
		app.Spec.Policy.Network = allowed
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		approved(app)
		Expect(made()).To(ConsistOf(egress))
		Expect(k8sClient.Get(ctx, key, network)).To(Succeed())
		Expect(meta.FindStatusCondition(network.Status.Conditions, "Ready").Reason).To(Equal("WaitingForAuditLog"))
		app.Status.Audited.Generation = app.Generation
		app.Status.Audited.Pending = []string{"{}"} // Saved, but the log is down.
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(made()).To(ConsistOf(egress))
		putOnRecord(app)
		Expect(made()).To(ConsistOf(both))

		By("refusing port 0, which Cilium reads as every port, and a host that isn't a name")
		for _, target := range []choristerv1alpha1.EgressTarget{{Host: "a.example"}, {Host: "*.example", Port: 443}, {Host: "10.0.0.1", Port: 443}} {
			bad := app.DeepCopy()
			bad.Spec.Policy.Network.Egress.Allowlist[0] = target
			Expect(k8sClient.Update(ctx, bad)).To(MatchError(ContainSubstring("Invalid value")), target.Host)
		}
		Expect(k8sClient.Get(ctx, key, network)).To(Succeed())
		noPort := network.DeepCopy()
		noPort.Spec.Ingress.Port = 0
		Expect(k8sClient.Update(ctx, noPort)).To(MatchError(ContainSubstring("Invalid value")))

		By("deleting the ChoNetwork, without touching what somebody else made")
		declare(func() {})
		Expect(made()).To(ConsistOf(both))
		Expect(k8sClient.Delete(ctx, network)).To(Succeed())
		Expect(made()).To(BeEmpty())
		key.Name = "mine"
		mine := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"endpointSelector": map[string]any{}, "egress": []any{}}}}
		mine.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"})
		mine.SetNamespace(ns.Name)
		mine.SetName("mine-ingress")
		Expect(k8sClient.Create(ctx, mine)).To(Succeed())
		Expect(made()).To(ConsistOf("CiliumNetworkPolicy/mine-ingress"))
	})

	// -----------------------------------------------------------------------
	// 10.3 — Compile-time guardrails (envtest integration)
	// -----------------------------------------------------------------------

	Context("10.3 — Compile-time guardrails", func() {
		It("should reject internet ingress without auth block", func() {
			// Create namespace for the test
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "guardrail-noauth-payments", Annotations: map[string]string{ownership.Annotation: "ChoApplication/guardrail-noauth-payments/guardrail-noauth"}}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, ns) }()
			newApplication("guardrail-noauth", ns.Name)

			network := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Name: "noauth-ingress", Namespace: "guardrail-noauth-payments"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "guardrail-noauth",
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
						// No Auth — should fail
					},
				},
			}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, network) }()

			reconciler := &ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: network.Name, Namespace: network.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Status should show validation failure
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: network.Name, Namespace: network.Namespace}, network)).To(Succeed())
			Expect(network.Status.Ready).To(BeFalse())

			var readyCondition *metav1.Condition
			for i := range network.Status.Conditions {
				if network.Status.Conditions[i].Type == "Ready" {
					readyCondition = &network.Status.Conditions[i]
					break
				}
			}
			Expect(readyCondition).NotTo(BeNil())
			Expect(readyCondition.Status).To(Equal(metav1.ConditionFalse))
			Expect(readyCondition.Reason).To(Equal("ValidationFailed"))
			Expect(readyCondition.Message).To(ContainSubstring("requires an auth block"))
		})

		It("should not publish internet ingress whose login nobody checks, and say so", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "guardrail-auth-payments", Annotations: map[string]string{ownership.Annotation: "ChoApplication/guardrail-auth-payments/guardrail-auth"}}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, ns) }()

			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "guardrail-auth", Namespace: ns.Name},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
						Network:    &choristerv1alpha1.AppNetworkPolicy{Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://auth.example.com"}}}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			approved(app)
			putOnRecord(app)
			defer func() { _ = k8sClient.Delete(ctx, app) }()

			network := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Name: "auth-ingress", Namespace: "guardrail-auth-payments"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "guardrail-auth",
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
						Auth: &choristerv1alpha1.NetworkAuthSpec{
							JWT: &choristerv1alpha1.JWTAuthSpec{
								Issuer:  "https://auth.example.com",
								JWKSUri: "https://auth.example.com/.well-known/jwks.json",
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, network) }()

			reconciler := &ChoNetworkReconciler{Client: everythingPromoted{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: network.Name, Namespace: network.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: network.Name, Namespace: network.Namespace}, network)).To(Succeed())
			Expect(network.Status.Ready).To(BeFalse())
			ready := meta.FindStatusCondition(network.Status.Conditions, "Ready")
			Expect(ready.Reason).To(Equal("PathsStayClosed"))
			enforced := meta.FindStatusCondition(network.Status.Conditions, "JWTEnforced")
			Expect(enforced).NotTo(BeNil())
			Expect(enforced.Status).To(Equal(metav1.ConditionFalse))
			Expect(enforced.Message).To(ContainSubstring("Nothing of this ingress is open"))
			Expect(ciliumPolicyNames(network.Namespace)).To(BeEmpty())

			network.Spec.Ingress.Routes = []choristerv1alpha1.NetworkRouteSpec{{Path: "/healthz", Auth: "none"}, {Path: "/api/*"}}
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
			Expect(err).NotTo(HaveOccurred())
			Expect(ciliumPolicyNames(network.Namespace)).To(ConsistOf("auth-ingress-ingress"))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
			Expect(network.Status.Ready).To(BeFalse())
			Expect(meta.FindStatusCondition(network.Status.Conditions, "JWTEnforced").Message).To(HaveSuffix("as declared: /healthz"))

			network.Spec.Ingress = nil
			Expect(k8sClient.Update(ctx, network)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(network)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(network), network)).To(Succeed())
			Expect(network.Status.Ready).To(BeTrue())
			Expect(meta.FindStatusCondition(network.Status.Conditions, "JWTEnforced")).To(BeNil())
		})

		It("should reject wildcard egress", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "guardrail-egress-payments", Annotations: map[string]string{ownership.Annotation: "ChoApplication/guardrail-egress-payments/guardrail-egress"}}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, ns) }()
			newApplication("guardrail-egress", ns.Name)

			network := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Name: "wildcard-egress", Namespace: "guardrail-egress-payments"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "guardrail-egress",
					Domain:      "payments",
					Egress: &choristerv1alpha1.NetworkEgressSpec{
						Allowlist: []string{"*"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, network) }()

			reconciler := &ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: network.Name, Namespace: network.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: network.Name, Namespace: network.Namespace}, network)).To(Succeed())
			Expect(network.Status.Ready).To(BeFalse())
			var readyCondition *metav1.Condition
			for i := range network.Status.Conditions {
				if network.Status.Conditions[i].Type == "Ready" {
					readyCondition = &network.Status.Conditions[i]
					break
				}
			}
			Expect(readyCondition).NotTo(BeNil())
			Expect(readyCondition.Message).To(ContainSubstring("wildcard egress"))
		})

		It("should reject internet ingress where all routes have auth=none if the application does not allow that", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "guardrail-allnone-payments", Annotations: map[string]string{ownership.Annotation: "ChoApplication/guardrail-allnone-payments/guardrail-allnone"}}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, ns) }()
			newApplication("guardrail-allnone", ns.Name)

			network := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Name: "allnone-ingress", Namespace: "guardrail-allnone-payments"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "guardrail-allnone",
					Domain:      "payments",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
						Auth: &choristerv1alpha1.NetworkAuthSpec{
							JWT: &choristerv1alpha1.JWTAuthSpec{
								Issuer:  "https://auth.example.com",
								JWKSUri: "https://auth.example.com/.well-known/jwks.json",
							},
						},
						Routes: []choristerv1alpha1.NetworkRouteSpec{
							{Path: "/api/*", Auth: "none"},
							{Path: "/healthz", Auth: "none"},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, network)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, network) }()

			reconciler := &ChoNetworkReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewMemoryLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: network.Name, Namespace: network.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: network.Name, Namespace: network.Namespace}, network)).To(Succeed())
			Expect(network.Status.Ready).To(BeFalse())

			var readyCondition *metav1.Condition
			for i := range network.Status.Conditions {
				if network.Status.Conditions[i].Type == "Ready" {
					readyCondition = &network.Status.Conditions[i]
					break
				}
			}
			Expect(readyCondition).NotTo(BeNil())
			Expect(readyCondition.Status).To(Equal(metav1.ConditionFalse))
			Expect(readyCondition.Reason).To(Equal("ValidationFailed"))
			Expect(readyCondition.Message).To(And(ContainSubstring("allowAnonymousRoutes"), Not(ContainSubstring("all routes"))))
		})
	})

	// -----------------------------------------------------------------------
	// Gap 2 — Revision filtering on ChoNetwork controller
	// -----------------------------------------------------------------------
	Context("Gap 2 — Controller revision filtering", func() {
		It("should skip ChoNetwork in non-matching-revision namespace", func() {
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "network-rev-mismatch",
					Labels: map[string]string{LabelRevision: "2-0"},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "network-rev-mismatch"}, ns)).To(Succeed())
			if ns.Labels == nil {
				ns.Labels = map[string]string{}
			}
			ns.Labels[LabelRevision] = "2-0"
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			network := &choristerv1alpha1.ChoNetwork{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-skip-net", Namespace: "network-rev-mismatch"},
				Spec: choristerv1alpha1.ChoNetworkSpec{
					Application: "myapp",
					Domain:      "api",
					Ingress: &choristerv1alpha1.NetworkIngressSpec{
						From: "internet",
						Port: 443,
					},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, network))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, network) }()

			reconciler := &ChoNetworkReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "1-0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: network.Name, Namespace: network.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Should have skipped — status untouched
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: network.Name, Namespace: network.Namespace}, network)).To(Succeed())
			Expect(network.Status.Ready).To(BeFalse())
			Expect(network.Status.Conditions).To(BeEmpty())
		})
	})
})

// putOnRecord does what the controller of an application or sandbox does when the audit
// log has taken the latest change.
func putOnRecord(obj client.Object) {
	GinkgoHelper()
	audited := &choristerv1alpha1.AuditedState{Generation: obj.GetGeneration(), Edits: edits.Last(edits.Of(obj))}
	if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok {
		audited.Facts = isolatedDomains(app)
	}
	*auditSubjectOf(obj).audited = audited
	Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed())
}

// newDomainNamespace makes a namespace as the controller of the application does.
func newDomainNamespace(app, domain string) {
	GinkgoHelper()
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: app + "-" + domain, Annotations: madeByChorister(app + "-" + domain),
		Labels: map[string]string{labelApplication: app, labelDomain: domain}}})).To(Succeed())
}

// homeOf returns the namespace of a sandbox, and makes it, its ChoSandbox and its application if they aren't
// there. A component anywhere else is refused, and in production it needs a promotion.
func homeOf(app, domain string) string {
	GinkgoHelper()
	const home = "homes" // Other tests have applications with these names.
	sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: app + "-" + domain, Namespace: home},
		Spec: choristerv1alpha1.ChoSandboxSpec{Application: app, Domain: domain, Name: "dana", Owner: "dana@example.com"}}
	claim := ownership.ForSandbox(sandbox)
	if err := k8sClient.Get(ctx, client.ObjectKey{Name: claim.Namespace}, &corev1.Namespace{}); err == nil {
		return claim.Namespace
	}
	Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: home}}))).To(Succeed())
	known := &choristerv1alpha1.ChoApplication{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: home, Name: app}, known); err != nil {
		known = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: app, Namespace: home},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: domain}},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}}}}
		Expect(k8sClient.Create(ctx, known)).To(Succeed())
	} else {
		known.Spec.Domains = append(known.Spec.Domains, choristerv1alpha1.DomainSpec{Name: domain})
		Expect(k8sClient.Update(ctx, known)).To(Succeed())
	}
	approved(known)
	putOnRecord(known)
	Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace, Labels: claim.Labels, Annotations: map[string]string{ownership.Annotation: claim.Owner}}})).To(Succeed())
	return claim.Namespace
}

// newApplication makes one with the domain payments, that allows nothing.
func newApplication(name, home string) {
	GinkgoHelper()
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: home},
		Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
			Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}}}}
	Expect(k8sClient.Create(ctx, app)).To(Succeed())
	putOnRecord(app)
	DeferCleanup(func() { Expect(k8sClient.Delete(ctx, app)).To(Succeed()) })
}
