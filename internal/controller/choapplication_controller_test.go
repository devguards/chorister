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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

var _ = Describe("ChoApplication Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default", // TODO(user):Modify as needed
		}
		choapplication := &choristerv1alpha1.ChoApplication{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ChoApplication")
			err := k8sClient.Get(ctx, typeNamespacedName, choapplication)
			if err != nil && errors.IsNotFound(err) {
				resource := &choristerv1alpha1.ChoApplication{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
					Spec: choristerv1alpha1.ChoApplicationSpec{
						Owners: []string{"owner@example.com"},
						Policy: choristerv1alpha1.ApplicationPolicy{
							Compliance: "essential",
							Promotion: choristerv1alpha1.PromotionPolicy{
								RequiredApprovers: 1,
								AllowedRoles:      []string{"developer"},
							},
						},
						Domains: []choristerv1alpha1.DomainSpec{{
							Name: "payments",
						}},
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			// TODO(user): Cleanup logic after each test, like removing the resource instance.
			resource := &choristerv1alpha1.ChoApplication{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ChoApplication")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ChoApplicationReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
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
	// 12.1 — Audit fail-fast for ChoApplication (envtest)
	// -----------------------------------------------------------------------

	Context("12.1 — Audit fail-fast", func() {
		It("should block reconciliation on audit write failure", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "audit-fail-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewFailingLogger(fmt.Errorf("loki unavailable")),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("audit write failed"))

			// Verify AuditReady condition is set to False
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			var auditCondition *metav1.Condition
			for i, c := range app.Status.Conditions {
				if c.Type == "AuditReady" {
					auditCondition = &app.Status.Conditions[i]
				}
			}
			Expect(auditCondition).NotTo(BeNil())
			Expect(auditCondition.Status).To(Equal(metav1.ConditionFalse))
			Expect(auditCondition.Reason).To(Equal("AuditWriteFailed"))
		})

		It("should block reconciliation on audit write failure with connection refused", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "audit-block-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewFailingLogger(fmt.Errorf("loki connection refused")),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("audit write failed"))
		})
	})

	// -----------------------------------------------------------------------
	// 1A.4 — ChoApplication lifecycle (envtest)
	// -----------------------------------------------------------------------

	Context("1A.4 — ChoApplication lifecycle", func() {
		It("should create namespaces for each domain", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "ns-test-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments"},
						{Name: "auth"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				// Clean up: remove finalizer and delete
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Re-fetch after finalizer add, then reconcile again for the actual logic
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert 2 namespaces created with correct labels
			for _, domainName := range []string{"payments", "auth"} {
				ns := &corev1.Namespace{}
				nsName := app.Name + "-" + domainName
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: nsName}, ns)).To(Succeed())
				Expect(ns.Labels).To(HaveKeyWithValue("chorister.dev/application", app.Name))
				Expect(ns.Labels).To(HaveKeyWithValue("chorister.dev/domain", domainName))
			}

			// Assert status updated
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			Expect(app.Status.DomainNamespaces).To(HaveLen(2))
			Expect(app.Status.DomainNamespaces).To(HaveKeyWithValue("payments", "ns-test-app-payments"))
			Expect(app.Status.DomainNamespaces).To(HaveKeyWithValue("auth", "ns-test-app-auth"))
			Expect(app.Status.Phase).To(Equal("Active"))
			auditReady := meta.FindStatusCondition(app.Status.Conditions, "AuditReady")
			Expect(auditReady).NotTo(BeNil(), "it must say that the events are discarded")
			Expect(auditReady.Status).To(Equal(metav1.ConditionFalse))
			Expect(auditReady.Reason).To(Equal("Disabled"))
		})

		It("should delete namespaces when application is deleted", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "del-test-app",
					Namespace: "default",
				},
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

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			// First reconcile adds finalizer
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())
			// Second reconcile creates namespaces
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Namespace should exist
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "del-test-app-web"}, ns)).To(Succeed())

			// Delete application
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())

			// Reconcile handles finalizer cleanup
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Namespace should be deleted (or in Terminating phase)
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "del-test-app-web"}, ns)
			if err == nil {
				// In envtest, namespace deletion is asynchronous. Check it's terminating.
				Expect(ns.DeletionTimestamp).NotTo(BeNil())
			}
		})

		It("should handle domain add and remove", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "domain-change-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "api"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			// Two reconciles: add finalizer + create resources
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})

			// Assert "api" namespace exists
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "domain-change-app-api"}, ns)).To(Succeed())

			// Add "frontend" domain, remove "api"
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "frontend"}}
			Expect(k8sClient.Update(ctx, app)).To(Succeed())

			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// "frontend" namespace should exist
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "domain-change-app-frontend"}, ns)).To(Succeed())

			// "api" namespace should be deleted or terminating
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "domain-change-app-api"}, ns)
			if err == nil {
				Expect(ns.DeletionTimestamp).NotTo(BeNil())
			}
		})

		It("should create default deny NetworkPolicy per namespace", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "netpol-test-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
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

			// Assert deny-all NetworkPolicy, and that DNS has a policy of its own
			np := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "default-deny", Namespace: app.Name + "-payments"}, np)).To(Succeed())
			Expect(np.Spec.PolicyTypes).To(ContainElements(
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			))
			// Ingress should be empty (deny all)
			Expect(np.Spec.Ingress).To(BeEmpty())
			Expect(np.Spec.Egress).To(BeEmpty())
			Expect(ciliumPolicyNames(app.Name + "-payments")).To(ConsistOf("allow-dns"))
		})

		It("should create ResourceQuota from application policy", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "quota-test-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
						Quotas: &choristerv1alpha1.QuotaPolicy{
							DefaultPerDomain: &choristerv1alpha1.DomainQuota{
								CPU:    resource.MustParse("4"),
								Memory: resource.MustParse("8Gi"),
							},
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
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

			// Assert ResourceQuota exists in domain namespace
			rqList := &corev1.ResourceQuotaList{}
			nsName := app.Name + "-payments"
			Expect(k8sClient.List(ctx, rqList, client.InNamespace(nsName))).To(Succeed())
			Expect(rqList.Items).NotTo(BeEmpty())

			rq := rqList.Items[0]
			Expect(rq.Name).To(Equal("domain-quota"))
			Expect(rq.Spec.Hard[corev1.ResourceLimitsCPU]).To(Equal(resource.MustParse("4")))
			Expect(rq.Spec.Hard[corev1.ResourceLimitsMemory]).To(Equal(resource.MustParse("8Gi")))
		})

		It("should create LimitRange from application policy", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "lr-test-app",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
						Quotas: &choristerv1alpha1.QuotaPolicy{
							DefaultPerDomain: &choristerv1alpha1.DomainQuota{
								CPU:    resource.MustParse("4"),
								Memory: resource.MustParse("8Gi"),
							},
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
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

			// Assert LimitRange exists in domain namespace
			lrList := &corev1.LimitRangeList{}
			nsName := app.Name + "-api"
			Expect(k8sClient.List(ctx, lrList, client.InNamespace(nsName))).To(Succeed())
			Expect(lrList.Items).NotTo(BeEmpty())

			lr := lrList.Items[0]
			Expect(lr.Name).To(Equal("domain-limit-range"))
			Expect(lr.Spec.Limits).To(HaveLen(1))
			Expect(lr.Spec.Limits[0].Type).To(Equal(corev1.LimitTypeContainer))
			Expect(lr.Spec.Limits[0].Default).To(HaveKey(corev1.ResourceCPU))
			Expect(lr.Spec.Limits[0].Default).To(HaveKey(corev1.ResourceMemory))
			Expect(lr.Spec.Limits[0].DefaultRequest).To(HaveKey(corev1.ResourceCPU))
			Expect(lr.Spec.Limits[0].DefaultRequest).To(HaveKey(corev1.ResourceMemory))
		})
	})

	Context("Phase 15.2 — Tetragon TracingPolicy", func() {
		It("should create TracingPolicy for regulated applications with restricted domains", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "tetragon-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"sec@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "regulated",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"sre"}},
						Quotas:     &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("4")}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:        "pci",
							Sensitivity: "restricted",
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			By("saying where audit events go before Tetragon is installed")
			base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			without := interceptor.NewClient(base, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if gvk := obj.GetObjectKind().GroupVersionKind(); gvk.Kind == "TracingPolicyNamespaced" {
						return &meta.NoKindMatchError{GroupKind: gvk.GroupKind(), SearchedVersions: []string{gvk.Version}}
					}
					return c.Create(ctx, obj, opts...)
				}})
			reconciler := &ChoApplicationReconciler{Client: without, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace}})
			Expect(err).To(MatchError(ContainSubstring("no matches for kind")))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			Expect(meta.FindStatusCondition(app.Status.Conditions, conditionAuditReady)).To(HaveField("Reason", string(audit.StateDisabled)))
			By("limiting what the domain can use all the same")
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "tetragon-app-pci", Name: "domain-quota"}, &corev1.ResourceQuota{})).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "tetragon-app-pci", Name: "domain-limit-range"}, &corev1.LimitRange{})).To(Succeed())

			reconciler.Client = k8sClient
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace}})
			Expect(err).NotTo(HaveOccurred())

			// Verify TracingPolicy was created
			tp := &unstructured.Unstructured{}
			tp.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v1alpha1", Kind: "TracingPolicyNamespaced"})
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "pci-runtime-tracing", Namespace: "tetragon-app-pci"}, tp)
			Expect(err).NotTo(HaveOccurred())
			Expect(tp.GetLabels()["chorister.dev/component"]).To(Equal("runtime-security"))
		})

		It("should NOT create TracingPolicy for non-regulated non-restricted domains", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "no-tetragon-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"dev@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:        "web",
							Sensitivity: "public",
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace}})
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace}})
			Expect(err).NotTo(HaveOccurred())

			// TracingPolicy should NOT exist
			tp := &unstructured.Unstructured{}
			tp.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v1alpha1", Kind: "TracingPolicyNamespaced"})
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "web-runtime-tracing", Namespace: "no-tetragon-app-web"}, tp)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		})
	})

	Context("Phase 15.3 — Domain health monitoring", func() {
		It("should set DomainHealth condition", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "health-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"ops@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "standard",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"dev"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "api", Sensitivity: "internal"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, _ = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace}})
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace}})
			Expect(err).NotTo(HaveOccurred())

			// Check domain health condition exists
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			var healthCondition *metav1.Condition
			for i := range app.Status.Conditions {
				if app.Status.Conditions[i].Type == "DomainHealthy-api" {
					healthCondition = &app.Status.Conditions[i]
					break
				}
			}
			Expect(healthCondition).NotTo(BeNil())
			Expect(healthCondition.Status).To(Equal(metav1.ConditionUnknown), "it runs no pods that could be healthy")
			Expect(healthCondition.Reason).To(Equal("NoPods"))
		})

		It("judges pods by whether they are ready, and leaves out those that are done", func() {
			pod := func(name string, phase corev1.PodPhase, ready ...corev1.ConditionStatus) corev1.Pod {
				p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: corev1.PodStatus{Phase: phase}}
				for _, status := range ready {
					p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: corev1.PodReady, Status: status})
				}
				return p
			}
			runs := pod("runs", corev1.PodRunning, corev1.ConditionTrue)
			crashes := pod("crashes", corev1.PodRunning, corev1.ConditionFalse)
			noNode := pod("a-no-node", corev1.PodPending)
			noNode.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: corev1.PodReasonUnschedulable}}
			finished := pod("finished", corev1.PodSucceeded, corev1.ConditionFalse)
			failed := pod("failed", corev1.PodFailed, corev1.ConditionFalse)
			goes := pod("goes", corev1.PodRunning, corev1.ConditionFalse)
			goes.DeletionTimestamp = &metav1.Time{}
			lost := *goes.DeepCopy() // Its machine is gone, so it stays, and nothing takes its place
			lost.Name = "main-0"
			lost.OwnerReferences = []metav1.OwnerReference{{Kind: "StatefulSet", Name: "main", Controller: ptr.To(true)}}

			stopped := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))}}
			stopped.Status.Conditions = []appsv1.DeploymentCondition{{Type: appsv1.DeploymentReplicaFailure, Status: corev1.ConditionTrue,
				Message: `pods "web-5d-x7k2p" is forbidden: exceeded quota: mine`}}
			full := stopped.DeepCopy()
			full.Status = appsv1.DeploymentStatus{Replicas: 2}
			Expect(missingPods(full)).To(BeEmpty())
			for _, c := range []struct {
				pods   []corev1.Pod
				status metav1.ConditionStatus
				says   string
				lacks  client.Object
			}{
				{[]corev1.Pod{runs}, metav1.ConditionTrue, "Domain api is healthy", nil},
				{[]corev1.Pod{runs, crashes, noNode}, metav1.ConditionFalse, "2 of 3 pods of domain api aren't ready, such as a-no-node", nil},
				{[]corev1.Pod{runs, finished, goes}, metav1.ConditionTrue, "Domain api is healthy", nil},
				{[]corev1.Pod{runs, goes, lost}, metav1.ConditionFalse, "1 of 2 pods of domain api aren't ready, such as main-0", nil},
				{[]corev1.Pod{runs, failed}, metav1.ConditionFalse, "1 of 2 pods of domain api aren't ready, such as failed", nil},
				{[]corev1.Pod{finished}, metav1.ConditionUnknown, "Domain api runs no pods", nil},
				{[]corev1.Pod{runs}, metav1.ConditionFalse, "Pods of domain api are missing: web has 0 of 2 pods. Kubernetes can't make more: a pod is forbidden: exceeded quota: mine", stopped},
				{nil, metav1.ConditionFalse, "Pods of domain api are missing: jobs has 0 of 1 pods", &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "jobs"}}},
			} {
				var lacking []string
				if c.lacks != nil {
					lacking = []string{missingPods(c.lacks)}
				}
				condition := healthOf("api", c.pods, lacking)
				Expect(condition.Message).To(Equal(c.says))
				Expect(condition.Status).To(Equal(c.status), c.says)
			}
		})

		It("should detect isolated domains", func() {
			app := &choristerv1alpha1.ChoApplication{}
			Expect(app.IsIsolated("payments")).To(BeFalse())
			app.Annotations = map[string]string{"chorister.dev/isolate-payments": "true"}
			Expect(app.IsIsolated("payments")).To(BeTrue())
			Expect(app.IsIsolated("auth")).To(BeFalse())
		})
	})

	// -----------------------------------------------------------------------
	// Not-found handling
	// -----------------------------------------------------------------------
	Context("Not-found handling", func() {
		It("should return nil when ChoApplication does not exist", func() {
			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: "nonexistent-app", Namespace: "default"},
			})
			Expect(err).NotTo(HaveOccurred())
		})
	})

	// -----------------------------------------------------------------------
	// Owner reference tests
	// -----------------------------------------------------------------------
	Context("Owner references", func() {
		It("should set owner reference on namespace", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "owner-ref-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{
							Name:        "web",
							Sensitivity: "public",
							Supplies:    &choristerv1alpha1.SupplySpec{Port: 8080, Services: []string{"http"}},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify app has finalizer set
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			Expect(controllerutil.ContainsFinalizer(app, applicationFinalizerName)).To(BeTrue())
		})
	})

	// -----------------------------------------------------------------------
	// Gap 19 — Egress health monitoring
	// -----------------------------------------------------------------------
	Context("Gap 19 — Egress health monitoring", func() {
		It("should initialise egressHealth entries for declared egress targets", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "egress-health-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
						Network: &choristerv1alpha1.AppNetworkPolicy{
							Egress: &choristerv1alpha1.EgressPolicy{
								Allowlist: []choristerv1alpha1.EgressTarget{
									{Host: "api.stripe.com", Port: 443},
									{Host: "logs.datadog.com", Port: 443},
								},
							},
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			Expect(app.Status.EgressHealth).NotTo(BeNil())
			Expect(app.Status.EgressHealth).To(HaveKey("api.stripe.com:443"))
			Expect(app.Status.EgressHealth).To(HaveKey("logs.datadog.com:443"))
			// Health is Unknown until real flow data (Hubble) is wired in:
			// the controller must not fabricate a Healthy measurement.
			Expect(app.Status.EgressHealth["api.stripe.com:443"].Status).To(Equal("Unknown"))
			Expect(app.Status.EgressHealth["api.stripe.com:443"].LastChecked).To(BeNil())
		})

		It("should set DomainHealthy condition to False when a pod is not ready (Gap 18/19 degraded path)", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "degraded-domain-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"owner@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)
				controllerutil.RemoveFinalizer(app, applicationFinalizerName)
				_ = k8sClient.Update(ctx, app)
				_ = k8sClient.Delete(ctx, app)
			}()

			reconciler := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			// First reconcile creates domain namespace
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Create a pod in the domain namespace with Ready=False
			allowPrivEsc := false
			runAsNonRoot := true
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "crash-pod",
					Namespace: "degraded-domain-app-api",
					Labels:    map[string]string{"app": "crash"},
				},
				Spec: corev1.PodSpec{
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: &runAsNonRoot,
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
					},
					Containers: []corev1.Container{{
						Name:  "app",
						Image: "nginx:latest",
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: &allowPrivEsc,
							Capabilities: &corev1.Capabilities{
								Drop: []corev1.Capability{"ALL"},
							},
						},
					}},
				},
			}
			Expect(k8sClient.Create(ctx, pod)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, pod) }()

			// Patch pod status to Ready=False
			pod.Status.Conditions = []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionFalse,
				Reason: "ContainersNotReady",
			}}
			Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())

			// Second reconcile — should detect unhealthy pod
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: app.Name, Namespace: app.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: app.Name, Namespace: app.Namespace}, app)).To(Succeed())
			var found bool
			for _, c := range app.Status.Conditions {
				if c.Type == "DomainHealthy-api" {
					Expect(c.Status).To(Equal(metav1.ConditionFalse))
					Expect(c.Reason).To(Equal("Degraded"))
					found = true
					break
				}
			}
			Expect(found).To(BeTrue(), "expected DomainHealthy-api condition with Degraded reason")
		})
	})
})
