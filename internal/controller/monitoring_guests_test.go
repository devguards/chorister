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
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("What others put into the namespace of the monitoring stack", func() {
	It("is on record and on the ChoCluster until it is gone", func() {
		namespace := fmt.Sprintf("guests%d", time.Now().UnixNano())
		log := &switchLogger{}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { deleteCluster(cluster) })
		r := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		look := func() *metav1.Condition {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			condition := meta.FindStatusCondition(cluster.Status.Conditions, conditionMonitoringClosed)
			Expect(condition).NotTo(BeNil())
			return condition
		}
		said := func() []string {
			out := []string{}
			for _, e := range log.GetEvents() {
				if rest, ok := strings.CutPrefix(e.Action, "MonitoringGuest"); ok {
					Expect(e.Actor).To(Equal(auditActorUnknown))
					out = append(out, strings.TrimSpace(rest+" "+strings.ReplaceAll(e.Details["guest"], namespace+"/", "")+" "+e.Details["changed"]))
				}
			}
			log.Events = nil
			return out
		}

		look()
		Expect(look().Status).To(Equal(metav1.ConditionTrue), "chorister's own policies are there now")
		Expect(said()).To(BeEmpty())

		grafana := metav1.LabelSelector{MatchLabels: map[string]string{"app": "grafana"}}
		policy := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "to-loki", Labels: map[string]string{clusterLabelManagedBy: "chocluster"}},
			Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "loki"}},
				Ingress: []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &grafana}}}}},
		}
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())
		binding := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "eve"},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admin"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}}}
		Expect(k8sClient.Create(ctx, binding)).To(Succeed())
		condition := look()
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(And(ContainSubstring("NetworkPolicy "+namespace+"/to-loki"), ContainSubstring("RoleBinding "+namespace+"/eve")))
		Expect(log.GetEvents()[0].Details["found"]).To(ContainSubstring("grafana"), "what it opens")
		Expect(said()).To(Equal([]string{"Found NetworkPolicy to-loki", "Found RoleBinding eve"}))
		version := cluster.ResourceVersion
		look()
		Expect(cluster.ResourceVersion).To(Equal(version), "each write wakes the controller again")

		policy.Spec.Ingress[0].From = nil
		Expect(k8sClient.Update(ctx, policy)).To(Succeed())
		look()
		Expect(said()).To(Equal([]string{"Found NetworkPolicy to-loki true"}))

		By("not deleting it")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		Expect(k8sClient.Delete(ctx, binding)).To(Succeed())
		Expect(look().Status).To(Equal(metav1.ConditionTrue))
		Expect(said()).To(Equal([]string{"Gone NetworkPolicy to-loki", "Gone RoleBinding eve"}))
		Expect(r.clustersOfGuest(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace}})).To(HaveLen(1))
		Expect(r.clustersOfGuest(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "elsewhere"}})).To(BeEmpty())
	})
})
