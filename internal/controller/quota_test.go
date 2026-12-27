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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// The API server itself counts here. What isn't there is imitated: the controller of quotas, which only writes the first
// status, and StackGres, which gives the containers of its pod what the SGInstanceProfile says (with limits only for the one
// with PostgreSQL, unless the SGCluster asks for more).
var _ = Describe("A database in a domain with a quota", func() {
	It("fits into a quota that has room for its size, 1 CPU and 1Gi", func() {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "quota-db", Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					Quotas: &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("4"), Memory: resource.MustParse("8Gi")}}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Finalizers = nil
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, app))).To(Succeed())
		})
		for range 2 {
			_, err := (&ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}).
				Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).NotTo(HaveOccurred())
		}
		const ns = "quota-db-pay"
		quota := &corev1.ResourceQuota{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: domainQuotaName}, quota)).To(Succeed())
		quota.Status.Hard, quota.Status.Used = quota.Spec.Hard, corev1.ResourceList{}
		for name := range quota.Spec.Hard {
			quota.Status.Used[name] = resource.MustParse("0")
		}
		Expect(k8sClient.Status().Update(ctx, quota)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns}})).To(Succeed())

		pod := podFromStackGres(ns)
		Eventually(func() error { return k8sClient.Create(ctx, pod.DeepCopy()) }, 10*time.Second, 200*time.Millisecond).Should(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(quota), quota)).To(Succeed())
		Expect(quota.Status.Used.Name(corev1.ResourceLimitsCPU, resource.DecimalSI).String()).To(Equal("2"))
		Expect(quota.Status.Used.Name(corev1.ResourceLimitsMemory, resource.BinarySI).String()).To(Equal("3Gi"))
	})
})

// podFromStackGres returns the pod of a small database, as StackGres 1.19.8 makes it from what chorister declares.
func podFromStackGres(namespace string) *corev1.Pod {
	GinkgoHelper()
	ns, db := databaseAtWork()
	writes := 0
	c := withStackGres(&writes, ns, db)
	_, err := (&ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
	Expect(err).NotTo(HaveOccurred())
	cluster, profile := &unstructured.Unstructured{}, &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(sgClusterGVK)
	profile.SetGroupVersionKind(sgInstanceProfileGVK)
	for _, o := range []client.Object{cluster, profile} {
		Expect(c.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}, o)).To(Succeed())
	}
	amounts := func(fields ...string) corev1.ResourceList {
		list := corev1.ResourceList{}
		of, _, _ := unstructured.NestedMap(profile.Object, append([]string{"spec"}, fields...)...)
		for _, name := range []string{"cpu", "memory"} {
			if text, _ := of[name].(string); text != "" {
				list[corev1.ResourceName(name)] = resource.MustParse(text)
			}
		}
		return list
	}
	all, _, _ := unstructured.NestedBool(cluster.Object, "spec", "pods", "resources", "enableClusterLimitsRequirements")
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pay-main-0", Namespace: namespace}}
	add := func(list *[]corev1.Container, name string, limits, requests corev1.ResourceList) {
		*list = append(*list, corev1.Container{Name: name, Image: "i:1", Resources: corev1.ResourceRequirements{Limits: limits, Requests: requests}})
	}
	add(&pod.Spec.Containers, "patroni", amounts(), nil)
	for _, name := range []string{"pgbouncer", "prometheus-postgres-exporter", "postgres-util", "cluster-controller"} {
		limits := corev1.ResourceList{}
		if all {
			limits = amounts("containers", name)
		}
		add(&pod.Spec.Containers, name, limits, amounts("requests", "containers", name))
	}
	before := corev1.ResourceList{}
	if all { // It fills those in itself, with the size of the database.
		before = amounts()
	}
	add(&pod.Spec.InitContainers, "setup-filesystem", before, nil)
	user := int64(999)
	restrictPod(&pod.Spec, &user)
	pod.Spec.InitContainers[0].SecurityContext = pod.Spec.Containers[0].SecurityContext
	return pod
}
