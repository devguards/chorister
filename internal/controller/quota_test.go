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
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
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
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Size: "small"}}
		counted, count, err := countedByQuota(db, app.Spec.Policy.Quotas.DefaultPerDomain)
		Expect(err).NotTo(HaveOccurred())
		Expect(count).To(BeEquivalentTo(1))
		Expect([]string{counted.Cpu().String(), counted.Memory().String()}).To(Equal([]string{"2", "3Gi"}), "a promotion counts the same")
	})

	It("is what whoever promotes and whoever approves hears of before it, with the numbers", func() {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "quota-over", Namespace: "default"},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}},
					Quotas: &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("4"), Memory: resource.MustParse("8Gi")}}}}}
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, app)).To(Succeed()) })
		putOnRecord(app)
		const sandbox = "quota-over-pay-sandbox-ann"
		for _, name := range []string{"quota-over-pay", sandbox} {
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: madeByChorister(name)}})).To(Succeed())
		}
		api := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: sandbox}, Spec: choristerv1alpha1.ChoComputeSpec{
			Application: app.Name, Domain: "pay", Image: "example.com/api@sha256:" + strings.Repeat("a", 64), Replicas: ptr.To(int32(3))}}
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox}, Spec: choristerv1alpha1.ChoDatabaseSpec{
			Application: app.Name, Domain: "pay", Engine: "postgres", Size: "small"}}
		Expect(k8sClient.Create(ctx, api)).To(Succeed())
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		asks := func(name string) []string {
			GinkgoHelper()
			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app.Name, Domain: "pay", Sandbox: "ann", RequestedBy: "dev@example.com"}}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, pr)).To(Succeed()) })
			_, err := (&ChoPromotionRequestReconciler{AuditLogger: audit.NewNoopLogger(), Client: k8sClient, Scheme: k8sClient.Scheme()}).
				Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			Expect(pr.Status.Content).NotTo(BeNil(), "%v", pr.Status.Conditions)
			return pr.Status.Content.Warnings
		}
		Expect(asks("quota-over-1")).To(ContainElements(
			HavePrefix("the quota of the domain has 4 of CPU, and all of this together needs at least 5: ChoCompute api 3, ChoDatabase main 2. "),
			HavePrefix("the quota of the domain has 8Gi of memory, and all of this together needs at least 9Gi: ChoCompute api 6Gi, ChoDatabase main 3Gi. ")))

		By("one that fits exactly")
		api.Spec.Replicas = ptr.To(int32(2))
		Expect(k8sClient.Update(ctx, api)).To(Succeed())
		says := asks("quota-over-2")
		Expect(says).NotTo(ContainElement(Or(ContainSubstring("quota"), ContainSubstring("ha: "))))

		By("a database with a second instance")
		db.Spec.HA = true
		Expect(k8sClient.Update(ctx, db)).To(Succeed())
		Expect(asks("quota-over-3")).To(ContainElement("ChoDatabase main has ha: it asks for a second instance on another node, which takes over by itself if it runs. This is best effort: " +
			"what was written in the last moment before a crash can be lost"))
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

func TestWhatDoesNotFitIntoAQuota(t *testing.T) {
	named := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name} }
	amounts := func(cpu, memory string) corev1.ResourceList {
		return corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(memory)}
	}
	database := func(size string, ha bool) promotedResource {
		return promotedResource{kindDatabase, &choristerv1alpha1.ChoDatabase{ObjectMeta: named("main"), Spec: choristerv1alpha1.ChoDatabaseSpec{Size: size, HA: ha}}}
	}
	compute := func(replicas int32, resources *corev1.ResourceRequirements) promotedResource {
		return promotedResource{"ChoCompute", &choristerv1alpha1.ChoCompute{ObjectMeta: named("api"), Spec: choristerv1alpha1.ChoComputeSpec{Replicas: &replicas, Resources: resources}}}
	}
	archived := &choristerv1alpha1.ChoDatabase{ObjectMeta: named("old"), Spec: choristerv1alpha1.ChoDatabaseSpec{Size: "small"}}
	archived.Status.Lifecycle = lifecycleArchived
	for name, test := range map[string]struct {
		quota               *choristerv1alpha1.DomainQuota
		content, production promotionContent
		want                []string
	}{
		"no quota": {content: promotionContent{database("large", true)}},
		"the sizes of a database": {quota: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("4"), Memory: resource.MustParse("9Gi")},
			content: promotionContent{database("large", false)}, want: []string{"has 4 of CPU, and all of this together needs at least 5: ChoDatabase main 5."}},
		"two instances": {quota: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("5"), Memory: resource.MustParse("9Gi")},
			content: promotionContent{database("medium", true)}, want: []string{"at least 6: ChoDatabase main 6.", "at least 10Gi: ChoDatabase main 10Gi."}},
		"the limit counts, not the request": {quota: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("2")},
			content: promotionContent{compute(3, &corev1.ResourceRequirements{Requests: amounts("100m", "1Gi"), Limits: amounts("1", "1Gi")})}, want: []string{"at least 3: ChoCompute api 3."}},
		"none run": {quota: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("1")}, content: promotionContent{compute(0, nil)}},
		"what is archived goes on running": {quota: &choristerv1alpha1.DomainQuota{CPU: resource.MustParse("3"), Memory: resource.MustParse("6Gi"), Storage: resource.MustParse("15Gi")},
			content: promotionContent{database("small", false)}, production: promotionContent{{kindDatabase, archived}},
			want: []string{"at least 4: ChoDatabase main 2, ChoDatabase old 2 (archived).", "has 15Gi of storage, and all of this together needs at least 20Gi: ChoDatabase main 10Gi, ChoDatabase old 10Gi (archived)."}},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			app := &choristerv1alpha1.ChoApplication{}
			if test.quota != nil {
				app.Spec.Policy.Quotas = &choristerv1alpha1.QuotaPolicy{DefaultPerDomain: test.quota}
			}
			got, err := test.content.overQuota(app, test.production)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(got).To(HaveLen(len(test.want)))
			for i, want := range test.want {
				g.Expect(got[i]).To(ContainSubstring(want))
			}
		})
	}
}
