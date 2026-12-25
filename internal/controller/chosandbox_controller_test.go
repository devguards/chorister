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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// webhooksSeen makes a ChoCluster that says that the webhooks are as they should be for so long.
func webhooksSeen(since time.Duration) *choristerv1alpha1.ChoCluster {
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{GenerateName: "webhooks-"}}
	ExpectWithOffset(1, k8sClient.Create(ctx, cluster)).To(Succeed())
	DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })
	setWebhooksSeen(cluster, since)
	return cluster
}

func setWebhooksSeen(cluster *choristerv1alpha1.ChoCluster, since time.Duration) {
	record := ruleRecord{uid: "u", generation: 1, version: "v", trusts: "t", at: time.Now().Add(-since).UTC().Format(time.RFC3339)}
	older := record
	older.at = time.Now().Add(-100 * 24 * time.Hour).UTC().Format(time.RFC3339)
	cluster.Status.Audited = &choristerv1alpha1.AuditedState{Facts: []string{
		older.fact("MutatingWebhookConfiguration a"), record.fact("ValidatingWebhookConfiguration b")}}
	meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{Type: conditionWebhooks, Status: metav1.ConditionTrue, Reason: "Installed"})
	sealRecord(cluster)
	ExpectWithOffset(1, k8sClient.Status().Update(ctx, cluster)).To(Succeed())
}

// longIdle makes a sandbox one that nobody used for two days and whose owner knows since then.
func longIdle(sandbox *choristerv1alpha1.ChoSandbox) {
	long := metav1.NewTime(time.Now().Add(-48 * time.Hour))
	sandbox.Status.LastApplyTime = &long
	meta.SetStatusCondition(&sandbox.Status.Conditions, metav1.Condition{
		Type: conditionIdleWarning, Status: metav1.ConditionTrue, Reason: "ApproachingIdleThreshold", LastTransitionTime: long})
}

var _ = Describe("ChoSandbox Controller", func() {

	// -----------------------------------------------------------------------
	// 1A.9 — Sandbox lifecycle (envtest)
	// -----------------------------------------------------------------------

	Context("1A.9 — Sandbox lifecycle", func() {
		It("should create isolated sandbox namespace", func() {
			ctx := context.Background()

			sandbox := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sandbox-create-test",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "myapp",
					Domain:      "payments",
					Name:        "alice",
					Owner:       "alice@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())

			reconciler := &ChoSandboxReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}

			// Reconcile multiple times (finalizer add, then actual reconcile)
			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			// Assert sandbox namespace created: {app}-{domain}-sandbox-{name}
			expectedNS := "myapp-payments-sandbox-alice"
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: expectedNS}, ns)).To(Succeed())
			Expect(ns.Labels[labelApplication]).To(Equal("myapp"))
			Expect(ns.Labels[labelDomain]).To(Equal("payments"))
			Expect(ns.Labels[labelSandbox]).To(Equal("alice"))

			// Check status
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace}, sandbox)).To(Succeed())
			Expect(sandbox.Status.Namespace).To(Equal(expectedNS))
			Expect(sandbox.Status.Phase).To(Equal("Active"))

			// Cleanup
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		})

		It("should have own NetworkPolicy", func() {
			ctx := context.Background()

			sandbox := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sandbox-netpol-test",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "myapp2",
					Domain:      "auth",
					Name:        "bob",
					Owner:       "bob@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())

			reconciler := &ChoSandboxReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}
			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			expectedNS := "myapp2-auth-sandbox-bob"
			npList := &networkingv1.NetworkPolicyList{}
			Expect(k8sClient.List(ctx, npList, client.InNamespace(expectedNS))).To(Succeed())
			Expect(npList.Items).NotTo(BeEmpty())

			// Verify the default-deny policy
			found := false
			for _, np := range npList.Items {
				if np.Name == "default-deny" {
					found = true
					Expect(np.Spec.PolicyTypes).To(ContainElements(
						networkingv1.PolicyTypeIngress,
						networkingv1.PolicyTypeEgress,
					))
					Expect(np.Spec.Egress).To(BeEmpty())
				}
			}
			Expect(found).To(BeTrue(), "expected default-deny NetworkPolicy")
			Expect(ciliumPolicyNames(expectedNS)).To(ConsistOf("allow-dns"))

			// Cleanup
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		})

		It("should remove namespace and resources on destruction", func() {
			ctx := context.Background()

			sandbox := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sandbox-destroy-test",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "myapp3",
					Domain:      "billing",
					Name:        "carol",
					Owner:       "carol@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())

			reconciler := &ChoSandboxReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}
			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			expectedNS := "myapp3-billing-sandbox-carol"
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: expectedNS}, ns)).To(Succeed())

			// Delete sandbox
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())

			// Reconcile deletion
			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			// Namespace should be deleted (or marked for deletion)
			err := k8sClient.Get(ctx, types.NamespacedName{Name: expectedNS}, ns)
			if err == nil {
				// envtest may not fully delete namespaces, but DeletionTimestamp should be set
				Expect(ns.DeletionTimestamp).NotTo(BeNil())
			}
		})

		It("should delete stateful resources immediately (no archive)", func() {
			// Create a sandbox namespace with the sandbox label
			sandboxNS := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: "myapp-payments-sandbox-delete-test",
					Labels: map[string]string{
						"chorister.dev/sandbox": "delete-test",
					},
				},
			}
			err := k8sClient.Get(ctx, types.NamespacedName{Name: sandboxNS.Name}, sandboxNS)
			if errors.IsNotFound(err) {
				Expect(k8sClient.Create(ctx, sandboxNS)).To(Succeed())
			}

			// Create a ChoDatabase in the sandbox namespace
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sandbox-db",
					Namespace: sandboxNS.Name,
				},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())

			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}

			// First reconcile: adds finalizer
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify finalizer was added
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())
			Expect(db.Finalizers).To(ContainElement("chorister.dev/database-archive"))

			// Delete the resource
			Expect(k8sClient.Delete(ctx, db)).To(Succeed())

			// Reconcile deletion: sandbox resources should be allowed to delete immediately
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify the resource is gone (finalizer removed, deletion proceeds)
			err = k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)
			Expect(errors.IsNotFound(err)).To(BeTrue(), "sandbox ChoDatabase should be fully deleted (no archive)")
		})

		It("should auto-destroy idle sandbox past threshold", func() {
			ctx := context.Background()

			// Create ChoApplication with maxIdleDays=1
			maxIdleDays := 1
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "idle-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"test@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion: choristerv1alpha1.PromotionPolicy{
							RequiredApprovers: 1,
							AllowedRoles:      []string{"developer"},
						},
						Sandbox: &choristerv1alpha1.SandboxPolicy{
							MaxIdleDays: &maxIdleDays,
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			putOnRecord(app)
			defer func() { _ = k8sClient.Delete(ctx, app) }()

			sandbox := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sandbox-idle-test",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "idle-app",
					Domain:      "payments",
					Name:        "idle",
					Owner:       "test@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())

			reconciler := &ChoSandboxReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}

			// Reconcile to set up sandbox and initialize lastApplyTime
			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			// Verify sandbox is active
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace}, sandbox)).To(Succeed())
			Expect(sandbox.Status.Phase).To(Equal("Active"))

			// after says what the sandbox tells its owner once it was used and warned so long ago.
			after := func(used, warned time.Duration) string {
				sandbox.Status.LastApplyTime = &metav1.Time{Time: time.Now().Add(-used)}
				for i := range sandbox.Status.Conditions {
					sandbox.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now().Add(-warned))
				}
				ExpectWithOffset(1, k8sClient.Status().Update(ctx, sandbox)).To(Succeed())
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
				ExpectWithOffset(1, err).NotTo(HaveOccurred())
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox); errors.IsNotFound(err) || err == nil && sandbox.DeletionTimestamp != nil {
					return "removed"
				}
				warning := meta.FindStatusCondition(sandbox.Status.Conditions, conditionIdleWarning)
				if warning == nil {
					return "nothing"
				}
				return string(warning.Status) + " " + warning.Message
			}
			const day = 24 * time.Hour

			By("not knowing whether anybody uses it")
			Expect(after(9*day, 9*day)).To(And(HavePrefix("Unknown"), ContainSubstring("no ChoCluster says that the webhooks are installed")))
			cluster := webhooksSeen(9 * day)
			sandbox.Status.Cluster = "far"
			Expect(after(9*day, 9*day)).To(And(HavePrefix("Unknown"), ContainSubstring("on another cluster")))

			By("telling the owner a day before, also if nobody could before")
			Expect(after(9*day, 0)).To(And(HavePrefix("True chorister removes this sandbox"), ContainSubstring(time.Now().Add(day).UTC().Format("2006-01-02T"))))
			Expect(after(9*day, 23*time.Hour)).To(HavePrefix("True"))

			By("somebody using it")
			maxIdleDays = 3
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Spec.Policy.Sandbox.MaxIdleDays = &maxIdleDays
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			putOnRecord(app)
			Expect(after(time.Minute, 2*day)).To(Equal("nothing"))

			By("the webhooks being away for a while, when nobody noted who uses it")
			setWebhooksSeen(cluster, time.Hour)
			Expect(after(9*day, 0)).To(Equal("nothing"))
			setWebhooksSeen(cluster, 9*day)
			meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{Type: conditionWebhooks, Status: metav1.ConditionFalse, Reason: "Missing"})
			Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
			Expect(after(9*day, 0)).To(HavePrefix("Unknown"))

			By("somebody else having written since when the webhooks are there")
			setWebhooksSeen(cluster, 9*day)
			cluster.Status.Seal = "forged"
			Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
			Expect(after(9*day, 0)).To(HavePrefix("Unknown"))

			By("nobody using it, and the owner knowing for a day")
			setWebhooksSeen(cluster, 9*day)
			Expect(after(9*day, 0)).To(HavePrefix("True"))
			Expect(after(9*day, 25*time.Hour)).To(Equal("removed"))
		})
	})

	// -----------------------------------------------------------------------
	// Phase 20.2 — FinOps cost estimation
	// -----------------------------------------------------------------------

	Context("Phase 20.2 — FinOps cost estimation", func() {
		It("should estimate sandbox cost from resource declarations", func() {
			ctx := context.Background()

			// Create ChoCluster with cost rates
			cpuRate := resource.MustParse("0.05")
			memRate := resource.MustParse("0.01")
			storageRate := resource.MustParse("0.10")
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "cost-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					FinOps: &choristerv1alpha1.FinOpsSpec{
						Rates: &choristerv1alpha1.CostRates{
							CPUPerHour:        &cpuRate,
							MemoryPerGBHour:   &memRate,
							StoragePerGBMonth: &storageRate,
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, cluster) }()

			// Create sandbox
			sandbox := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sandbox-cost-test",
					Namespace: "default",
				},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "costapp",
					Domain:      "payments",
					Name:        "cost",
					Owner:       "test@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, sandbox) }()

			reconciler := &ChoSandboxReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}
			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			// Create a ChoCompute resource in sandbox namespace
			nsName := SandboxNamespace("costapp", "payments", "cost")
			replicas := int32(2)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "web",
					Namespace: nsName,
				},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "costapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Resources: &corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("500m"),
							corev1.ResourceMemory: resource.MustParse("1Gi"),
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			// Re-reconcile to pick up cost
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: sandbox.Name, Namespace: sandbox.Namespace}, sandbox)).To(Succeed())
			Expect(sandbox.Status.EstimatedMonthlyCost).NotTo(Equal("0.00"))
			Expect(sandbox.Status.EstimatedMonthlyCost).NotTo(BeEmpty())
		})
	})

	// -----------------------------------------------------------------------
	// Phase 20.3 — Domain sandbox budget enforcement
	// -----------------------------------------------------------------------

	Context("Phase 20.3 — Domain sandbox budget enforcement", func() {
		It("should set BudgetExceeded when domain budget is exceeded", func() {
			ctx := context.Background()

			// Create ChoCluster with cost rates (high rates so even small resources cost a lot)
			cpuRate := resource.MustParse("100")
			memRate := resource.MustParse("50")
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "budget-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					FinOps: &choristerv1alpha1.FinOpsSpec{
						Rates: &choristerv1alpha1.CostRates{
							CPUPerHour:      &cpuRate,
							MemoryPerGBHour: &memRate,
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, cluster) }()

			// Create ChoApplication with a small budget ($10)
			budget := int64(10)
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "budget-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"test@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion: choristerv1alpha1.PromotionPolicy{
							RequiredApprovers: 1,
							AllowedRoles:      []string{"developer"},
						},
						Sandbox: &choristerv1alpha1.SandboxPolicy{
							DefaultBudgetPerDomain: &budget,
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, app) }()

			// Create first sandbox (will set up namespace and resources)
			sandbox1 := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{Name: "budget-sandbox-1", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "budget-app",
					Domain:      "payments",
					Name:        "expensive1",
					Owner:       "test@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, sandbox1)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, sandbox1) }()

			reconciler := &ChoSandboxReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}
			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox1.Name, Namespace: sandbox1.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			// Create expensive ChoCompute in sandbox1 namespace
			nsName := SandboxNamespace("budget-app", "payments", "expensive1")
			replicas := int32(4)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "big-compute", Namespace: nsName},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "budget-app",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Resources: &corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("2"),
							corev1.ResourceMemory: resource.MustParse("4Gi"),
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			// Re-reconcile sandbox1 to compute its cost
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: sandbox1.Name, Namespace: sandbox1.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Now create a second sandbox — should trigger budget exceeded
			sandbox2 := &choristerv1alpha1.ChoSandbox{
				ObjectMeta: metav1.ObjectMeta{Name: "budget-sandbox-2", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: "budget-app",
					Domain:      "payments",
					Name:        "expensive2",
					Owner:       "test@example.com",
				},
			}
			Expect(k8sClient.Create(ctx, sandbox2)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, sandbox2) }()

			for range 3 {
				_, err := reconciler.Reconcile(ctx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: sandbox2.Name, Namespace: sandbox2.Namespace},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			// Check that the cost of sandbox1 causes budget check for domain to fail
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: sandbox1.Name, Namespace: sandbox1.Namespace}, sandbox1)).To(Succeed())
			// The first sandbox has expensive resources, but itself was created before budget check
			// The budget enforcement checks the total across all domain sandboxes
			// Since sandbox1 alone likely exceeds the $10 budget with $100/CPU/hr rates:
			// 4 replicas * 2 CPU * $100/hr * 730h = $584,000 — way over $10

			// An over-budget sandbox keeps running, so it must stay isolated as well.
			deny := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{
				Name: "default-deny", Namespace: SandboxNamespace(sandbox1.Spec.Application, sandbox1.Spec.Domain, sandbox1.Spec.Name)}}
			Expect(k8sClient.Delete(ctx, deny)).To(Succeed())

			// Re-reconcile sandbox1 — now that budget is exceeded, it should get BudgetExceeded
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: sandbox1.Name, Namespace: sandbox1.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: sandbox1.Name, Namespace: sandbox1.Namespace}, sandbox1)).To(Succeed())
			Expect(sandbox1.Status.Phase).To(Equal("BudgetExceeded"))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(deny), deny)).To(Succeed())

			// Check BudgetExceeded condition
			var budgetCondition *metav1.Condition
			for i := range sandbox1.Status.Conditions {
				if sandbox1.Status.Conditions[i].Type == "BudgetExceeded" {
					budgetCondition = &sandbox1.Status.Conditions[i]
					break
				}
			}
			Expect(budgetCondition).NotTo(BeNil(), "expected BudgetExceeded condition")
			Expect(budgetCondition.Status).To(Equal(metav1.ConditionTrue))

			// It is there, so whoever gets it is on record. The access of the new owner waits for that.
			sandbox1.Spec.Owner = "other@example.com"
			Expect(k8sClient.Update(ctx, sandbox1)).To(Succeed())
			log := audit.NewMemoryLogger()
			reconciler.AuditLogger = log
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox1)})
			Expect(err).NotTo(HaveOccurred())
			Expect(log.GetEvents()).To(ConsistOf(HaveField("Details", HaveKeyWithValue("owner", "other@example.com"))))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox1), sandbox1)).To(Succeed())
			Expect(onRecord(sandbox1)).To(BeTrue())

			// Being over budget doesn't keep it for good.
			days := 1
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Spec.Policy.Sandbox.MaxIdleDays = &days
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			putOnRecord(app)
			webhooksSeen(48 * time.Hour)
			longIdle(sandbox1)
			Expect(k8sClient.Status().Update(ctx, sandbox1)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox1)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox1), sandbox1)).To(Succeed())
			Expect(sandbox1.DeletionTimestamp).NotTo(BeNil())
		})
	})
})

var _ = Describe("What a sandbox costs", func() {
	ctx := context.Background()
	one := resource.MustParse("1")
	size := func(s string) *resource.Quantity { return ptr.To(resource.MustParse(s)) }
	asks := func(cpu, memory string) corev1.ResourceList {
		return corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(memory)}
	}

	DescribeTable("counts what each component asks for", func(obj client.Object, cpu, memory, storage string, instances int) {
		got, count, err := requestedBy(obj)
		Expect(err).NotTo(HaveOccurred())
		for name, want := range map[corev1.ResourceName]string{corev1.ResourceCPU: cpu, corev1.ResourceMemory: memory, corev1.ResourceStorage: storage} {
			quantity := got[name]
			Expect(quantity.Cmp(resource.MustParse(want))).To(BeZero(), "%s: %s", name, &quantity)
		}
		Expect(count).To(BeEquivalentTo(instances))
	},
		Entry("compute", &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{Replicas: ptr.To(int32(3)),
			Resources: &corev1.ResourceRequirements{Requests: asks("500m", "1Gi")}}}, "500m", "1Gi", "0", 3),
		Entry("compute with limits only", &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{
			Resources: &corev1.ResourceRequirements{Limits: asks("2", "4Gi")}}}, "2", "4Gi", "0", 1),
		Entry("compute that grows", &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{
			Autoscaling: &choristerv1alpha1.AutoscalingSpec{MinReplicas: 4, MaxReplicas: 9}}}, "0", "0", "0", 4),
		Entry("database", &choristerv1alpha1.ChoDatabase{Spec: choristerv1alpha1.ChoDatabaseSpec{Size: "medium", HA: true}}, "2", "4Gi", "50Gi", 2),
		Entry("queue", &choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Type: "nats", Size: "large", StorageSize: "20Gi"}}, "500m", "1Gi", "20Gi", 1),
		Entry("queue without a size", &choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Type: "nats"}}, "100m", "128Mi", "1Gi", 1),
		Entry("queue that isn't made", &choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Type: "streaming", Size: "large"}}, "0", "0", "0", 0),
		Entry("cache", &choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{Size: "medium", Replicas: ptr.To(int32(3))}}, "250m", "512Mi", "0", 3),
		Entry("cache with a volume", &choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{Size: "small", HA: true,
			Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true, Size: "8Gi"}}}, "100m", "128Mi", "8Gi", 2),
		Entry("storage", &choristerv1alpha1.ChoStorage{Spec: choristerv1alpha1.ChoStorageSpec{Variant: "file", Size: size("30Gi")}}, "0", "0", "30Gi", 1),
		Entry("bucket that isn't made", &choristerv1alpha1.ChoStorage{Spec: choristerv1alpha1.ChoStorageSpec{Variant: "object", Size: size("30Gi")}}, "0", "0", "0", 1),
	)

	It("adds them up and compares them with the budget, and stops a sandbox if it can't", func() {
		const ns = "default"
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cost-of-sandboxes"}, Spec: choristerv1alpha1.ChoClusterSpec{
			FinOps: &choristerv1alpha1.FinOpsSpec{Rates: &choristerv1alpha1.CostRates{CPUPerHour: &one, MemoryPerGBHour: &one, StoragePerGBMonth: &one}}}}
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "costs", Namespace: ns}, Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners: []string{"owner@example.com"},
			Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
				Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
				Sandbox:   &choristerv1alpha1.SandboxPolicy{DefaultBudgetPerDomain: ptr.To(int64(3000))}},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}}}}
		sandbox := func(name string) *choristerv1alpha1.ChoSandbox {
			return &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "costs-" + name, Namespace: ns},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: "costs", Domain: "pay", Name: name, Owner: "dana@example.com"}}
		}
		first, second := sandbox("first"), sandbox("second")
		namespace := SandboxNamespace("costs", "pay", "first")
		for _, obj := range []client.Object{cluster, app, first} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, obj) })
		}
		r := &ChoSandboxReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}
		reconcileIt := func(s *choristerv1alpha1.ChoSandbox) error {
			GinkgoHelper()
			var err error
			for range 3 {
				_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s)})
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			return err
		}
		Expect(reconcileIt(first)).To(Succeed())
		Expect(first.Status.EstimatedMonthlyCost).To(Equal("0.00"))

		By("counting a database by its size: (1 CPU + 2 GB) * 730 hours + 10 GB")
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: namespace},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "costs", Domain: "pay", Engine: "postgres", Size: "small"}}
		// What Kubernetes would refuse doesn't make room for others.
		less := &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "less", Namespace: namespace},
			Spec: choristerv1alpha1.ChoStorageSpec{Application: "costs", Domain: "pay", Variant: "block", Size: size("-9000Gi")}}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		Expect(k8sClient.Create(ctx, less)).To(Succeed())
		Expect(reconcileIt(first)).To(Succeed())
		Expect(first.Status.EstimatedMonthlyCost).To(Equal("2200.00"))
		Expect(first.Status.Phase).To(Equal("Active"))

		By("stopping it over budget")
		storage := &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: namespace},
			Spec: choristerv1alpha1.ChoStorageSpec{Application: "costs", Domain: "pay", Variant: "block", Size: size("900Gi")}}
		Expect(k8sClient.Create(ctx, storage)).To(Succeed())
		Expect(reconcileIt(first)).To(Succeed())
		Expect(first.Status.Phase).To(Equal("BudgetExceeded"))
		Expect(first.Status.EstimatedMonthlyCost).To(Equal("3100.00"))

		By("letting it go on once there is money again")
		Expect(k8sClient.Delete(ctx, storage)).To(Succeed())
		Expect(reconcileIt(first)).To(Succeed())
		Expect(first.Status.Phase).To(Equal("Active"))
		Expect(meta.FindStatusCondition(first.Status.Conditions, "BudgetExceeded")).To(BeNil())

		By("not making another one while nobody knows the cost")
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "events", Namespace: namespace},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: "costs", Domain: "pay", Type: "nats", StorageSize: "ten"}}
		Expect(k8sClient.Create(ctx, queue)).To(Succeed())
		Expect(k8sClient.Create(ctx, second)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, second) })
		Expect(reconcileIt(second)).To(MatchError(ContainSubstring("ChoQueue events")))
		Expect(second.Status.Conditions).To(ConsistOf(
			And(HaveField("Type", "BudgetExceeded"), HaveField("Status", metav1.ConditionUnknown), HaveField("Reason", "BudgetCheckFailed"),
				HaveField("Message", ContainSubstring(`ChoQueue events in `+namespace+`: size of the volume "ten"`))),
			And(HaveField("Type", "Ready"), HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "BudgetCheckFailed"))))
		there := &corev1.Namespace{}
		Expect(errors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: SandboxNamespace("costs", "pay", "second")}, there))).To(BeTrue())
		Expect(reconcileIt(first)).NotTo(Succeed())
		Expect(first.Status.EstimatedMonthlyCost).To(BeEmpty(), "0.00 would be a guess")

		By("making it when the cost is known")
		Expect(k8sClient.Delete(ctx, queue)).To(Succeed())
		Expect(reconcileIt(second)).To(Succeed())
		Expect(second.Status.Phase).To(Equal("Active"))
		Expect(meta.IsStatusConditionTrue(second.Status.Conditions, "Ready")).To(BeTrue())
	})
})
