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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

var _ = Describe("Settings that nothing acts on", func() {
	ctx := context.Background()
	run := func(r reconcile.Reconciler, obj client.Object) error {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		return err
	}

	It("are named in the application, which is Ready all the same, until they are gone", func() {
		app := &choristerv1alpha1.ChoApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "honest-app", Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{
				Owners: []string{"a@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}, RequireTicketRef: true}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}},
			},
		}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		r := &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).NotTo(HaveOccurred())
		})
		Expect(run(r, app)).To(Succeed())
		cond := meta.FindStatusCondition(app.Status.Conditions, conditionSpecEnforced)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(reasonNotEnforced))
		Expect(cond.Message).To(ContainSubstring("spec.policy.promotion.requireTicketRef"))
		Expect(meta.IsStatusConditionTrue(app.Status.Conditions, "Ready")).To(BeTrue())
		Expect(meta.FindStatusCondition(app.Status.Conditions, "DomainHealthy-pay").Status).To(Equal(metav1.ConditionUnknown), "it runs nothing")

		app.Spec.Policy.Promotion.RequireTicketRef = false
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		Expect(run(r, app)).To(Succeed())
		Expect(meta.FindStatusCondition(app.Status.Conditions, conditionSpecEnforced)).To(BeNil())
	})

	It("are named in each component", func() {
		where := metav1.ObjectMeta{Name: "honest", Namespace: "default"}
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: where, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "a", Domain: "d", Engine: "postgres"}}
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: *where.DeepCopy(), Spec: choristerv1alpha1.ChoCacheSpec{Application: "a", Domain: "d", HA: true}}
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: *where.DeepCopy(), Spec: choristerv1alpha1.ChoQueueSpec{Application: "a", Domain: "d", Type: "nats", Size: "huge"}}
		queue.Name = "honest-queue"
		compute := &choristerv1alpha1.ChoCompute{ObjectMeta: *where.DeepCopy(), Spec: choristerv1alpha1.ChoComputeSpec{Application: "a", Domain: "d", Image: "x",
			Autoscaling: &choristerv1alpha1.AutoscalingSpec{MinReplicas: 1, MaxReplicas: 5, TargetCPUPercent: ptr.To(int32(50))}}}
		compute.Name = "honest-compute"
		bucket := &choristerv1alpha1.ChoStorage{ObjectMeta: *where.DeepCopy(), Spec: choristerv1alpha1.ChoStorageSpec{Application: "a", Domain: "d", Variant: "object"}}
		reconcilers := map[string]struct {
			r   reconcile.Reconciler
			obj client.Object
			of  func() []metav1.Condition
		}{
			"status.credentialsSecretRef": {&ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, db, func() []metav1.Condition { return db.Status.Conditions }},
			"spec.ha":                     {&ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, cache, func() []metav1.Condition { return cache.Status.Conditions }},
			"spec.size":                   {&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, queue, func() []metav1.Condition { return queue.Status.Conditions }},
			"spec.autoscaling":            {&ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, compute, func() []metav1.Condition { return compute.Status.Conditions }},
			"spec.variant":                {&ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, bucket, func() []metav1.Condition { return bucket.Status.Conditions }},
		}
		for field, tt := range reconcilers {
			Expect(k8sClient.Create(ctx, tt.obj)).To(Succeed())
			DeferCleanup(func() {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(tt.obj), tt.obj)).To(Succeed())
				tt.obj.SetFinalizers(nil)
				Expect(k8sClient.Update(ctx, tt.obj)).To(Succeed())
				Expect(k8sClient.Delete(ctx, tt.obj)).To(Succeed())
			})
			_ = run(tt.r, tt.obj) // A bucket fails for want of kro, and the status has to say so.
			cond := meta.FindStatusCondition(tt.of(), conditionSpecEnforced)
			Expect(cond).NotTo(BeNil(), field)
			Expect(cond.Message).To(ContainSubstring(field))
		}

		By("not promising a bucket")
		ready := meta.FindStatusCondition(bucket.Status.Conditions, "Ready")
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Reason).To(Equal(reasonNotEnforced))
		Expect(bucket.Status.Ready).To(BeFalse())
		Expect(bucket.Status.BucketName + bucket.Status.CredentialsSecretRef).To(BeEmpty())

		By("being right about autoscaling")
		deploy := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(compute), deploy)).To(Succeed())
		deploy.Spec.Replicas = ptr.To(int32(4)) // as the autoscaler does
		Expect(k8sClient.Update(ctx, deploy)).To(Succeed())
		_ = run(reconcilers["spec.autoscaling"].r, compute)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(compute), deploy)).To(Succeed())
		Expect(*deploy.Spec.Replicas).To(Equal(int32(1)), "if this scales now, take spec.autoscaling out of internal/placeholder")
	})
})
