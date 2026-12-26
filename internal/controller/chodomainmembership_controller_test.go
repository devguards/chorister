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
	"fmt"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("ChoDomainMembership Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default",
		}
		chodomainmembership := &choristerv1alpha1.ChoDomainMembership{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ChoDomainMembership")
			err := k8sClient.Get(ctx, typeNamespacedName, chodomainmembership)
			if err != nil && errors.IsNotFound(err) {
				resource := &choristerv1alpha1.ChoDomainMembership{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
					Spec: choristerv1alpha1.ChoDomainMembershipSpec{
						Application: "test-app",
						Domain:      "payments",
						Identity:    "alice@example.com",
						Role:        "developer",
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			resource := &choristerv1alpha1.ChoDomainMembership{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ChoDomainMembership")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ChoDomainMembershipReconciler{
				AuditLogger: audit.NewNoopLogger(),
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())
		})
	})

	// -----------------------------------------------------------------------
	// 1A.11 — RBAC & membership (envtest)
	// -----------------------------------------------------------------------

	Context("1A.11 — RBAC & membership", func() {
		var (
			ctx        = context.Background()
			reconciler *ChoDomainMembershipReconciler
		)

		// Helper to create the test application and its domain namespace
		setupAppAndNamespace := func(appName, domainName string, sensitivity string) func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: appName, Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: domainName, Sensitivity: sensitivity},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			putOnRecord(app)

			// Create domain namespace
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("%s-%s", appName, domainName),
					Labels: map[string]string{
						labelApplication: appName,
						labelDomain:      domainName,
					},
					Annotations: madeByChorister(appName + "-" + domainName),
				},
			}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())

			return func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
				_ = k8sClient.Delete(ctx, ns)
			}
		}

		BeforeEach(func() {
			reconciler = &ChoDomainMembershipReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}
		})

		It("should give no access to a namespace that belongs to another application of the same name", func() {
			cleanup := setupAppAndNamespace("rbac-same-app", "payments", "internal")
			defer cleanup()
			key := types.NamespacedName{Name: "rbac-same-app-payments"}
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, key, ns)).To(Succeed())
			ns.Annotations[ownership.Annotation] = "ChoApplication/team/rbac-same-app"
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "same-membership", Namespace: "default"},
				Spec:       choristerv1alpha1.ChoDomainMembershipSpec{Application: "rbac-same-app", Domain: "payments", Identity: "m@example.com", Role: "developer"},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(membership)})
			Expect(err).NotTo(HaveOccurred())

			bindings := &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, bindings, client.InNamespace(ns.Name))).To(Succeed())
			Expect(bindings.Items).To(BeEmpty())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(membership), membership)).To(Succeed())
			Expect(membership.Status.Phase).To(BeEmpty())
			Expect(membership.Status.Conditions[0].Reason).To(Equal("NamespaceRefused"))
		})

		It("should create edit RoleBinding for developer", func() {
			cleanup := setupAppAndNamespace("rbac-dev-app", "payments", "internal")
			defer cleanup()

			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "dev-membership", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "rbac-dev-app",
					Domain:      "payments",
					Identity:    "alice@example.com",
					Role:        "developer",
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Check that the prod-view RoleBinding was created in the domain namespace
			prodRb := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "membership-dev-membership-prod", Namespace: "rbac-dev-app-payments",
			}, prodRb)).To(Succeed())
			Expect(prodRb.RoleRef.Name).To(Equal("view"))

			// Status should be Active
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace}, membership)).To(Succeed())
			Expect(membership.Status.Phase).To(Equal("Active"))
		})

		It("should create view RoleBinding for viewer", func() {
			cleanup := setupAppAndNamespace("rbac-viewer-app", "auth", "internal")
			defer cleanup()

			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "viewer-membership", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "rbac-viewer-app",
					Domain:      "auth",
					Identity:    "bob@example.com",
					Role:        "viewer",
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Prod binding should be view
			prodRb := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "membership-viewer-membership-prod", Namespace: "rbac-viewer-app-auth",
			}, prodRb)).To(Succeed())
			Expect(prodRb.RoleRef.Name).To(Equal("view"))
			Expect(prodRb.Subjects[0].Name).To(Equal("bob@example.com"))
		})

		It("should grant view-only in production namespace for all human roles", func() {
			cleanup := setupAppAndNamespace("rbac-prod-app", "data", "internal")
			defer cleanup()

			// Create an org-admin membership
			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "admin-prod-membership", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "rbac-prod-app",
					Domain:      "data",
					Identity:    "admin@example.com",
					Role:        "org-admin",
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Production namespace should have a view-only RoleBinding
			prodRb := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "membership-admin-prod-membership-prod", Namespace: "rbac-prod-app-data",
			}, prodRb)).To(Succeed())
			Expect(prodRb.RoleRef.Name).To(Equal("view"))
		})

		It("should delete RoleBinding when membership expires", func() {
			cleanup := setupAppAndNamespace("rbac-expiry-app", "billing", "internal")
			defer cleanup()

			pastTime := metav1.NewTime(time.Now().Add(-24 * time.Hour))
			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "expired-membership", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "rbac-expiry-app",
					Domain:      "billing",
					Identity:    "bob@example.com",
					Role:        "developer",
					ExpiresAt:   &pastTime,
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Re-fetch and check status
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace}, membership)).To(Succeed())
			Expect(membership.Status.Phase).To(Equal("Expired"))

			// No RoleBindings should exist for this membership
			rbList := &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, rbList, client.MatchingLabels{labelMembership: membership.Name})).To(Succeed())
			Expect(rbList.Items).To(BeEmpty())
		})

		It("should reject restricted domain membership without expiresAt", func() {
			cleanup := setupAppAndNamespace("rbac-restricted-app", "secrets", "restricted")
			defer cleanup()

			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "restricted-no-expiry", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "rbac-restricted-app",
					Domain:      "secrets",
					Identity:    "charlie@example.com",
					Role:        "developer",
					// No ExpiresAt — should be rejected
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Status should show error
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace}, membership)).To(Succeed())
			Expect(membership.Status.Phase).To(BeEmpty())

			// Check conditions for ExpiryRequired
			var found bool
			for _, c := range membership.Status.Conditions {
				if c.Type == "Ready" && c.Reason == "ExpiryRequired" {
					Expect(c.Message).To(And(ContainSubstring("spec.expiresAt"), ContainSubstring("secrets is restricted")))
					found = true
					break
				}
			}
			Expect(found).To(BeTrue(), "expected ExpiryRequired condition")
		})

		It("gives nothing in a regulated application without an end, and says so", func() {
			defer setupAppAndNamespace("rbac-regulated-app", "books", "confidential")()
			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "regulated-no-expiry", Namespace: "default"},
				Spec:       choristerv1alpha1.ChoDomainMembershipSpec{Application: "rbac-regulated-app", Domain: "books", Identity: "charlie@example.com", Role: "developer"},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()
			ready := func() *metav1.Condition {
				GinkgoHelper()
				key := client.ObjectKeyFromObject(membership)
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, key, membership)).To(Succeed())
				return meta.FindStatusCondition(membership.Status.Conditions, "Ready")
			}
			bindings := func() int {
				GinkgoHelper()
				list := &rbacv1.RoleBindingList{}
				Expect(k8sClient.List(ctx, list, client.MatchingLabels{labelMembership: membership.Name})).To(Succeed())
				return len(list.Items)
			}
			Expect(ready().Status).To(Equal(metav1.ConditionTrue))
			Expect(bindings()).NotTo(BeZero())

			By("the application becomes regulated")
			app := &choristerv1alpha1.ChoApplication{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "rbac-regulated-app", Namespace: "default"}, app)).To(Succeed())
			app.Spec.Policy.Compliance = "regulated"
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			condition := ready()
			Expect(condition.Reason).To(Equal("ExpiryRequired"))
			Expect(condition.Message).To(And(ContainSubstring("spec.expiresAt"), ContainSubstring("rbac-regulated-app is regulated")))
			Expect(bindings()).To(BeZero())
		})

		It("should deprovision bindings when OIDC group removes subject", func() {
			cleanup := setupAppAndNamespace("rbac-oidc-app", "sync", "internal")
			defer cleanup()

			// Create a membership sourced from an OIDC group
			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "oidc-membership", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "rbac-oidc-app",
					Domain:      "sync",
					Identity:    "alice@example.com",
					Role:        "developer",
					Source:      "oidc-group",
					OIDCGroup:   "team-payments",
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			// Phase 1: identity IS in the OIDC group → RoleBindings should be created
			mockChecker := &mockOIDCGroupChecker{members: map[string]map[string]bool{
				"team-payments": {"alice@example.com": true},
			}}
			reconciler.OIDCGroupChecker = mockChecker

			result, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(5*time.Minute), "OIDC memberships should requeue for periodic sync")

			// Verify RoleBindings were created
			rbList := &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, rbList, client.MatchingLabels{labelMembership: membership.Name})).To(Succeed())
			Expect(rbList.Items).NotTo(BeEmpty())

			// Verify status is Active
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace}, membership)).To(Succeed())
			Expect(membership.Status.Phase).To(Equal("Active"))

			// Without a checker, as chorister runs today, the status says that nobody looks.
			Expect(meta.FindStatusCondition(membership.Status.Conditions, conditionSpecEnforced)).To(BeNil())
			reconciler.OIDCGroupChecker = nil
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(membership)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(membership), membership)).To(Succeed())
			Expect(meta.FindStatusCondition(membership.Status.Conditions, conditionSpecEnforced).Message).To(ContainSubstring("spec.oidcGroup"))
			reconciler.OIDCGroupChecker = mockChecker

			// Phase 2: identity REMOVED from the OIDC group → RoleBindings should be deleted
			mockChecker.members["team-payments"]["alice@example.com"] = false

			result, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(5*time.Minute), "Deprovisioned OIDC memberships should still requeue")

			// Verify RoleBindings were deleted
			rbList = &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, rbList, client.MatchingLabels{labelMembership: membership.Name})).To(Succeed())
			Expect(rbList.Items).To(BeEmpty())

			// Verify status is Deprovisioned with correct condition
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace}, membership)).To(Succeed())
			Expect(membership.Status.Phase).To(Equal("Deprovisioned"))

			var found bool
			for _, c := range membership.Status.Conditions {
				if c.Type == "Ready" && c.Reason == "OIDCGroupRemoved" {
					found = true
					break
				}
			}
			Expect(found).To(BeTrue(), "expected OIDCGroupRemoved condition")

			// Phase 3: identity RE-ADDED to the OIDC group → RoleBindings should be re-created
			mockChecker.members["team-payments"]["alice@example.com"] = true

			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify RoleBindings were re-created
			rbList = &rbacv1.RoleBindingList{}
			Expect(k8sClient.List(ctx, rbList, client.MatchingLabels{labelMembership: membership.Name})).To(Succeed())
			Expect(rbList.Items).NotTo(BeEmpty())

			// Verify status is Active again
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace}, membership)).To(Succeed())
			Expect(membership.Status.Phase).To(Equal("Active"))
		})

		It("should create admin RoleBinding for org-admin", func() {
			cleanup := setupAppAndNamespace("rbac-admin-app", "core", "internal")
			defer cleanup()

			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "orgadmin-membership", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "rbac-admin-app",
					Domain:      "core",
					Identity:    "admin@example.com",
					Role:        "org-admin",
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// RBAC is additive: the production (domain) namespace must NOT
			// carry a full-role binding — view-only is the only binding there,
			// even for org-admin.
			rb := &rbacv1.RoleBinding{}
			err = k8sClient.Get(ctx, types.NamespacedName{
				Name: "membership-orgadmin-membership", Namespace: "rbac-admin-app-core",
			}, rb)
			Expect(errors.IsNotFound(err)).To(BeTrue(), "full-role binding must not exist in the production namespace")

			prodRb := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "membership-orgadmin-membership-prod", Namespace: "rbac-admin-app-core",
			}, prodRb)).To(Succeed())
			Expect(prodRb.RoleRef.Name).To(Equal("view"))
		})

		// -----------------------------------------------------------------------
		// Gap 21 — Sandbox ownership enforcement
		// -----------------------------------------------------------------------

		It("should only grant RoleBinding in sandbox owned by the member (Gap 21)", func() {
			cleanup := setupAppAndNamespace("gap21-app", "eng", "internal")
			defer cleanup()

			// Create two sandboxes: alice's and bob's
			aliceSbNs := "gap21-app-eng-sandbox-alice"
			bobSbNs := "gap21-app-eng-sandbox-bob"
			for ns, owner := range map[string]string{aliceSbNs: "ChoSandbox/default/gap21-alice-sb", bobSbNs: "ChoSandbox/default/gap21-bob-sb"} {
				Expect(k8sClient.Create(ctx, &corev1.Namespace{
					ObjectMeta: metav1.ObjectMeta{Name: ns, Annotations: map[string]string{ownership.Annotation: owner}},
				})).To(Succeed())
			}
			defer func() {
				for _, ns := range []string{aliceSbNs, bobSbNs} {
					_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
				}
			}()

			aliceSandbox := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{Name: "gap21-alice-sb", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "gap21-app",
					Domain:      "eng",
					Name:        "alice",
					Owner:       "alice@example.com",
				},
			}
			bobSandbox := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{Name: "gap21-bob-sb", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "gap21-app",
					Domain:      "eng",
					Name:        "bob",
					Owner:       "bob@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, aliceSandbox)).To(Succeed())
			Expect(k8sClient.Create(ctx, bobSandbox)).To(Succeed())
			putOnRecord(aliceSandbox)
			putOnRecord(bobSandbox)
			defer func() {
				_ = k8sClient.Delete(ctx, aliceSandbox)
				_ = k8sClient.Delete(ctx, bobSandbox)
			}()

			// Alice's membership
			membership := &choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "gap21-alice-membership", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: "gap21-app",
					Domain:      "eng",
					Identity:    "alice@example.com",
					Role:        "developer",
				},
			}
			Expect(k8sClient.Create(ctx, membership)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, membership) }()

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: membership.Name, Namespace: membership.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Alice should have a RoleBinding in her own sandbox
			aliceRb := &rbacv1.RoleBinding{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "membership-gap21-alice-membership", Namespace: aliceSbNs,
			}, aliceRb)).To(Succeed(), "alice should have RoleBinding in her own sandbox")

			// Alice should NOT have a RoleBinding in Bob's sandbox
			bobRb := &rbacv1.RoleBinding{}
			err = k8sClient.Get(ctx, types.NamespacedName{
				Name: "membership-gap21-alice-membership", Namespace: bobSbNs,
			}, bobRb)
			Expect(errors.IsNotFound(err)).To(BeTrue(),
				"alice should NOT have a RoleBinding in bob's sandbox")
		})

		// Each of these must leave nothing behind for the old access, wherever it was.
		// envtest's API server enforces RBAC, so these are the rights that members really get.
		It("lets members request and approve promotions, and gives nothing else there", func() {
			const name, ns = "rights-app", "default"
			defer setupAppAndNamespace(name, "eng", "internal")()
			sandboxNs := name + "-eng-sandbox-s"
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sandboxNs, Annotations: madeByChorister(sandboxNs)}})).To(Succeed())
			as := func(user string) client.Client {
				own := rest.CopyConfig(cfg)
				own.Impersonate = rest.ImpersonationConfig{UserName: user}
				c, err := client.New(own, client.Options{Scheme: k8sClient.Scheme()})
				Expect(err).NotTo(HaveOccurred())
				return c
			}
			rights := func(user string) []string {
				review := &authorizationv1.SelfSubjectRulesReview{Spec: authorizationv1.SelfSubjectRulesReviewSpec{Namespace: ns}}
				Expect(as(user).Create(ctx, review)).To(Succeed())
				got := []string{}
				for _, rule := range review.Status.ResourceRules {
					if !slices.Contains(rule.APIGroups, "authorization.k8s.io") && !slices.Contains(rule.APIGroups, "authentication.k8s.io") {
						got = append(got, fmt.Sprint(rule.Verbs, rule.Resources, rule.ResourceNames))
					}
				}
				return got
			}
			settle := func(m *choristerv1alpha1.ChoDomainMembership) {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
				Expect(err).NotTo(HaveOccurred())
			}
			member := func(user, role string) *choristerv1alpha1.ChoDomainMembership {
				m := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "rights-" + user, Namespace: ns},
					Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: name, Domain: "eng", Identity: user, Role: role}}
				Expect(k8sClient.Create(ctx, m)).To(Succeed())
				settle(m)
				return m
			}
			gone := func(m *choristerv1alpha1.ChoDomainMembership) {
				Expect(k8sClient.Delete(ctx, m)).To(Succeed())
				settle(m)
			}

			asks, watches, approves := member("asks", "domain-admin"), member("watches", "viewer"), member("approves", "developer")
			defer gone(asks)
			defer gone(watches)
			Expect(rights("watches")).To(BeEmpty())
			Expect(rights("asks")).To(ConsistOf("[get list create] [chopromotionrequests] []",
				"[update] [chopromotionrequests/status] []", "[get] [chodomainmemberships] [rights-asks]",
				"[get list] [choopeningrequests] []"), "the update is to withdraw a request; the webhook allows nothing else")
			Expect(rights("approves")).To(ConsistOf("[get list create] [chopromotionrequests] []",
				"[update] [chopromotionrequests/status] []", "[get] [chodomainmemberships] [rights-approves]",
				"[get list] [choopeningrequests] []", "[update] [choopeningrequests/status] []"))

			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "rights", Namespace: ns},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: name, Domain: "eng", Sandbox: "s", RequestedBy: "asks"}}
			pr.Annotations = map[string]string{approval.AskedAnnotation: approval.AskedNote(pr, "asks")}
			Expect(as("asks").Create(ctx, pr)).To(Succeed())
			promotions := &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			key := client.ObjectKeyFromObject(pr)
			_, err := promotions.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())

			approver := as("approves")
			Expect(approver.Get(ctx, key, pr)).To(Succeed())
			role, err := approval.Approve(ctx, approver, pr, "approves", time.Now())
			Expect(err).NotTo(HaveOccurred())
			Expect(role).To(Equal("developer"))
			Expect(approver.Status().Update(ctx, decided(pr))).To(Succeed())
			_, err = promotions.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, pr)).To(Succeed())
			Expect(pr.Status.Phase).To(Equal("Completed"))

			By("following the policy of the application")
			app := &choristerv1alpha1.ChoApplication{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name, Namespace: ns}, app)).To(Succeed())
			approved(app)
			app.Spec.Policy.Promotion.AllowedRoles = []string{"org-admin"}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			settle(approves)
			Expect(rights("approves")).To(ContainElement("[update] [choopeningrequests/status] []"), "somebody has to approve the new role")
			approved(app)
			settle(approves)
			Expect(rights("approves")).To(ConsistOf("[get list create] [chopromotionrequests] []",
				"[update] [chopromotionrequests/status] []", "[get] [chodomainmemberships] [rights-approves]", "[get list] [choopeningrequests] []"))

			gone(approves)
			Expect(rights("approves")).To(BeEmpty())
		})

		Describe("access that ends", func() {
			var (
				// envtest never finishes deleting a namespace, so every spec needs its own.
				specs               int
				appName, prod, sbNs string

				membership *choristerv1alpha1.ChoDomainMembership
				sandbox    *choristerv1alpha1.ChoSandbox
				cleanup    func()
			)
			run := func() error {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(membership)})
				return err
			}
			refetch := func() {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(membership), membership)).To(Succeed())
			}
			const promotions, role = "default alice@example.com membership-ends-alice-promotions", "Role membership-ends-alice-promotions"
			const reads = "may [get] sandbox [ends-alice-sb]"
			// access lists "namespace identity role" of every binding of the membership,
			// and its Role.
			access := func() []string {
				rbs := &rbacv1.RoleBindingList{}
				Expect(k8sClient.List(ctx, rbs, client.MatchingLabels{labelMembership: "ends-alice"})).To(Succeed())
				got := make([]string, 0, len(rbs.Items))
				for _, rb := range rbs.Items {
					got = append(got, rb.Namespace+" "+rb.Subjects[0].Name+" "+rb.RoleRef.Name)
				}
				roles := &rbacv1.RoleList{}
				Expect(k8sClient.List(ctx, roles, client.MatchingLabels{labelMembership: "ends-alice"})).To(Succeed())
				for _, role := range roles.Items {
					got = append(got, "Role "+role.Name)
					for _, rule := range role.Rules {
						if slices.Contains(rule.Resources, "chosandboxes") {
							got = append(got, fmt.Sprint("may ", rule.Verbs, " sandbox ", rule.ResourceNames))
						}
					}
				}
				return got
			}

			BeforeEach(func() {
				specs++
				appName = fmt.Sprintf("ends-app-%d", specs)
				prod, sbNs = appName+"-eng", appName+"-eng-sandbox-alice"
				cleanup = setupAppAndNamespace(appName, "eng", "internal")
				Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sbNs,
					Annotations: map[string]string{ownership.Annotation: "ChoSandbox/default/ends-alice-sb"}}})).To(Succeed())
				sandbox = &choristerv1alpha1.ChoSandbox{
					ObjectMeta: metav1.ObjectMeta{Name: "ends-alice-sb", Namespace: "default"},
					Spec: choristerv1alpha1.ChoSandboxSpec{
						Application: appName, Domain: "eng", Name: "alice", Owner: "alice@example.com",
					},
				}
				Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
				putOnRecord(sandbox)
				membership = &choristerv1alpha1.ChoDomainMembership{
					ObjectMeta: metav1.ObjectMeta{Name: "ends-alice", Namespace: "default"},
					Spec: choristerv1alpha1.ChoDomainMembershipSpec{
						Application: appName, Domain: "eng", Identity: "alice@example.com", Role: "developer",
					},
				}
				Expect(k8sClient.Create(ctx, membership)).To(Succeed())
				Expect(run()).To(Succeed())
				refetch()
				Expect(access()).To(ConsistOf(prod+" alice@example.com view", sbNs+" alice@example.com edit", promotions, role, reads))
			})
			AfterEach(func() {
				_ = k8sClient.Delete(ctx, membership)
				Expect(run()).To(Succeed())
				Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
				cleanup()
			})

			declare := func(domain string) {
				app := &choristerv1alpha1.ChoApplication{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: appName, Namespace: "default"}, app)).To(Succeed())
				app.Spec.Domains = append(app.Spec.Domains, choristerv1alpha1.DomainSpec{Name: domain})
				Expect(k8sClient.Update(ctx, app)).To(Succeed())
			}

			It("removes every binding of a deleted membership, even without its application", func() {
				cleanup() // the application goes first
				Expect(k8sClient.Delete(ctx, membership)).To(Succeed())
				Expect(run()).To(Succeed())
				Expect(access()).To(BeEmpty())
				Expect(errors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(membership), membership))).To(BeTrue())
			})

			It("leaves a membership of the same name in another namespace alone", func() {
				other := membershipRoleBinding(membership, "membership-other", sbNs, "view")
				other.Labels[labelMembershipNamespace] = "team-b"
				Expect(k8sClient.Create(ctx, other)).To(Succeed())
				defer func() { _ = k8sClient.Delete(ctx, other) }()
				Expect(k8sClient.Delete(ctx, membership)).To(Succeed())
				Expect(run()).To(Succeed())
				Expect(access()).To(ConsistOf(sbNs + " alice@example.com view"))
			})

			It("replaces the access when identity or role change", func() {
				membership.Spec.Role = "viewer"
				Expect(k8sClient.Update(ctx, membership)).To(Succeed())
				Expect(run()).To(Succeed())
				Expect(access()).To(ConsistOf(prod+" alice@example.com view", sbNs+" alice@example.com view"))

				refetch()
				membership.Spec.Role = "developer"
				membership.Spec.Identity = "carol@example.com" // doesn't own the sandbox
				Expect(k8sClient.Update(ctx, membership)).To(Succeed())
				Expect(run()).To(Succeed())
				Expect(access()).To(ConsistOf(prod+" carol@example.com view",
					"default carol@example.com membership-ends-alice-promotions", role))
			})

			It("takes the old access away even when the new domain has no namespace", func() {
				declare("nowhere")
				membership.Spec.Domain = "nowhere"
				Expect(k8sClient.Update(ctx, membership)).To(Succeed())
				Expect(run()).To(Succeed())
				Expect(access()).To(BeEmpty())
				refetch()
				Expect(membership.Status.Conditions[0].Message).To(ContainSubstring("doesn't exist yet"))
			})

			It("gives nothing in a sandbox of somebody else, and is told when a namespace changes hands", func() {
				ns := &corev1.Namespace{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Name: sbNs}, ns)).To(Succeed())
				ns.Labels[labelApplication] = appName
				Expect(reconciler.membershipsFor(ctx, ns)).To(HaveLen(1))
				ns.Annotations[ownership.Annotation] = "ChoSandbox/team-b/alice"
				Expect(k8sClient.Update(ctx, ns)).To(Succeed())
				Expect(run()).To(Succeed())
				Expect(access()).To(ConsistOf(prod+" alice@example.com view", promotions, role))
			})

			It("replaces what a membership of the same name left before it was made anew", func() {
				old := &rbacv1.RoleBinding{}
				key := types.NamespacedName{Namespace: prod, Name: "membership-ends-alice-prod"}
				Expect(k8sClient.Get(ctx, key, old)).To(Succeed())
				old.Labels[labelMembershipUID] = "of-the-one-in-the-backup"
				Expect(k8sClient.Update(ctx, old)).To(Succeed())
				Expect(run()).To(Succeed())
				current := &rbacv1.RoleBinding{}
				Expect(k8sClient.Get(ctx, key, current)).To(Succeed())
				Expect(current.UID).NotTo(Equal(old.UID))
				Expect(current.Labels).To(HaveKeyWithValue(labelMembershipUID, string(membership.UID)))
			})

			It("doesn't touch a RoleBinding somebody else made under its name", func() {
				declare("ops")
				membership.Spec.Domain = "ops"
				Expect(k8sClient.Update(ctx, membership)).To(Succeed())
				ops := appName + "-ops"
				Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ops, Annotations: madeByChorister(ops)}})).To(Succeed())
				foreign := &rbacv1.RoleBinding{
					ObjectMeta: metav1.ObjectMeta{Namespace: ops, Name: "membership-ends-alice-prod"},
					RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "edit"},
				}
				Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
				Expect(run()).To(Succeed())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreign), foreign)).To(Succeed())
				Expect(foreign.RoleRef.Name).To(Equal("edit"))
				Expect(access()).To(BeEmpty())
				refetch()
				Expect(membership.Status.Conditions[0].Reason).To(Equal(reasonNamespaceRefused))
			})

			It("revokes when the domain turns restricted, and is told about it", func() {
				app := &choristerv1alpha1.ChoApplication{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: appName, Namespace: "default"}, app)).To(Succeed())
				app.Spec.Domains[0].Sensitivity = "restricted"
				Expect(k8sClient.Update(ctx, app)).To(Succeed())

				Expect(reconciler.membershipsFor(ctx, app)).To(ConsistOf(
					reconcile.Request{NamespacedName: client.ObjectKeyFromObject(membership)}))
				Expect(run()).To(Succeed())
				Expect(access()).To(BeEmpty())
				refetch()
				Expect(membership.Status.RoleBindingRef).To(BeEmpty())
			})

			It("revokes the sandbox when its owner changes", func() {
				sandbox.Spec.Owner = "bob@example.com"
				Expect(k8sClient.Update(ctx, sandbox)).To(Succeed())
				Expect(reconciler.membershipsFor(ctx, sandbox)).To(HaveLen(1))
				Expect(run()).To(Succeed())
				Expect(access()).To(ConsistOf(prod+" alice@example.com view", promotions, role))
			})

			// change edits an object without telling the audit log, and looks what comes of it. What gets
			// easier in an application counts once somebody else approved it, so it does that too.
			change := func(obj client.Object, edit func()) *metav1.Condition {
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
				edit()
				Expect(k8sClient.Update(ctx, obj)).To(Succeed())
				if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok {
					approved(app)
				}
				Expect(run()).To(Succeed())
				refetch()
				return meta.FindStatusCondition(membership.Status.Conditions, "Ready")
			}

			It("gives what a change of the application allows once the log has that change", func() {
				app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: appName, Namespace: "default"}}
				waits := And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "WaitingForAuditLog"),
					HaveField("Message", ContainSubstring("the latest change of application "+appName)))

				By("a role that counts for approvals")
				change(membership, func() { membership.Spec.Role = "viewer" })
				viewer := []string{prod + " alice@example.com view", sbNs + " alice@example.com view"}
				Expect(access()).To(ConsistOf(viewer))
				Expect(change(app, func() { app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"} })).To(waits)
				Expect(access()).To(ConsistOf(viewer), "what was there stays")
				putOnRecord(app)
				Expect(run()).To(Succeed())
				Expect(access()).To(ConsistOf(append(viewer, promotions, role, reads)))

				By("a domain that is no longer restricted")
				sensitivity := func(value string) func() { return func() { app.Spec.Domains[0].Sensitivity = value } }
				change(app, sensitivity("restricted"))
				Expect(access()).To(BeEmpty(), "that doesn't wait")
				Expect(change(app, sensitivity("internal"))).To(waits)
				Expect(access()).To(BeEmpty())
				Expect(membership.Status.Audited.Facts).To(ContainElement("state=Invalid"), "not on record as granted before the reason is")
				putOnRecord(app)
				Expect(run()).To(Succeed())
				Expect(access()).To(HaveLen(5))
			})

			It("lets a new owner into a sandbox once the log has who that is", func() {
				owner := func(who string) func() { return func() { sandbox.Spec.Owner = who } }
				others := []string{prod + " alice@example.com view", promotions, role}
				change(sandbox, owner("bob@example.com"))
				Expect(access()).To(ConsistOf(others), "that doesn't wait")
				Expect(change(sandbox, owner("alice@example.com"))).To(And(HaveField("Status", metav1.ConditionTrue),
					HaveField("Message", HaveSuffix("the audit log doesn't have: "+sbNs))))
				Expect(access()).To(ConsistOf(others))

				before := sandbox.DeepCopy()
				putOnRecord(sandbox)
				Expect(getsOnRecord.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: sandbox})).To(BeTrue(), "this wakes the membership")
				Expect(getsOnRecord.Update(event.UpdateEvent{ObjectOld: sandbox, ObjectNew: sandbox})).To(BeFalse())
				Expect(run()).To(Succeed())
				Expect(access()).To(ConsistOf(append(others, sbNs+" alice@example.com edit", reads)))
			})
		})
	})
})

// mockOIDCGroupChecker is a test double for OIDCGroupChecker.
type mockOIDCGroupChecker struct {
	members map[string]map[string]bool // group → identity → isMember
}

func (m *mockOIDCGroupChecker) IsMember(_ context.Context, group, identity string) (bool, error) {
	if identities, ok := m.members[group]; ok {
		return identities[identity], nil
	}
	return false, nil
}
