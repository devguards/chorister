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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/selfcheck"
)

var _ = Describe("The way from the API server to the webhooks", func() {
	const own, other = "10.9.8.7", "10.9.8.66"
	var (
		log     *audit.MemoryLogger
		cluster *choristerv1alpha1.ChoCluster
		service *corev1.Service
		guard   *ServiceGuard
		r       *ChoClusterReconciler
	)
	create := func(o client.Object) {
		o.SetNamespace(Namespace())
		ExpectWithOffset(1, k8sClient.Create(ctx, o)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, o, client.GracePeriodSeconds(0)))).To(Succeed())
		})
	}
	slice := func(name, by, address string) *discoveryv1.EndpointSlice {
		return &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{
				discoveryv1.LabelServiceName: "chorister-webhook-service", discoveryv1.LabelManagedBy: by}},
			AddressType: discoveryv1.AddressTypeIPv4, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{address}}},
			Ports: []discoveryv1.EndpointPort{{Port: ptr.To[int32](9443)}},
		}
	}
	// look returns the condition and what the audit log says.
	look := func() (*metav1.Condition, []string) {
		ExpectWithOffset(1, guard.putBack(ctx)).To(Succeed())
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		var events []string
		for _, e := range log.GetEvents() {
			if strings.HasPrefix(e.Action, "WebhookService") {
				events = append(events, strings.TrimSpace(e.Action+" "+e.Details["problems"]))
				if e.Action == "WebhookServiceMissing" {
					ExpectWithOffset(1, e.Details["from"]).NotTo(BeEmpty())
					ExpectWithOffset(1, e.Details["client"]).To(ContainSubstring(" at 20"))
				}
			}
		}
		log.Events = nil
		return meta.FindStatusCondition(cluster.Status.Conditions, "WebhookServiceInstalled"), events
	}
	change := func(how func(s *corev1.ServiceSpec)) {
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(service), service)).To(Succeed())
		how(&service.Spec)
		ExpectWithOffset(1, k8sClient.Update(ctx, service)).To(Succeed())
	}

	BeforeEach(func() {
		err := k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: Namespace()}})
		Expect(err == nil || errors.IsAlreadyExists(err)).To(BeTrue())
		service, err = admission.WebhookService(Namespace())
		Expect(err).NotTo(HaveOccurred())
		create(service)
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "chorister-controller-manager-a-b", Labels: service.Spec.Selector,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "chorister-controller-manager-a", UID: "a", Controller: ptr.To(true)}}},
			Spec: corev1.PodSpec{ServiceAccountName: "chorister-controller-manager", Containers: []corev1.Container{{Name: "manager", Image: "manager"}}}}
		create(pod)
		pod.Status.PodIP, pod.Status.PodIPs = own, []corev1.PodIP{{IP: own}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		create(slice("chorister-webhook-service-abc", "endpointslice-controller.k8s.io", own))

		log = &audit.MemoryLogger{}
		guard = NewServiceGuard(k8sClient, nil)
		r = &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log, Service: guard}
		cluster = &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "way-to-webhooks"}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			cluster.Finalizers = nil
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cluster))).To(Succeed())
		})
		condition, events := look()
		Expect(condition.Status).To(Equal(metav1.ConditionTrue), condition.Message)
		Expect(events).To(BeEmpty())
	})

	It("puts the Service back, and says that it led elsewhere", func() {
		change(func(s *corev1.ServiceSpec) {
			s.Selector, s.Type = map[string]string{"app": "mine"}, corev1.ServiceTypeNodePort
			s.Ports[0].TargetPort = intstr.FromInt32(8080)
		})
		wrong := service.DeepCopy()
		led := "WebhookServiceMissing the Service chorister-webhook-service led elsewhere: selector app=mine instead of " +
			"app.kubernetes.io/name=chorister,control-plane=controller-manager, ports 443 to 8080/TCP instead of 443 to 9443/TCP, type NodePort instead of ClusterIP"
		condition, events := look()
		Expect(events).To(Equal([]string{led, "WebhookServiceRestored"}))
		Expect(condition.Status).To(Equal(metav1.ConditionTrue))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(service), service)).To(Succeed())
		want, err := admission.WebhookService(Namespace())
		Expect(err).NotTo(HaveOccurred())
		Expect(selfcheck.LeadsElsewhere(want, service)).To(BeEmpty())

		// The watch tells of the same version again.
		guard.note(wrong)
		_, events = look()
		Expect(events).To(BeEmpty())

		// Somebody puts it back before chorister looks.
		change(func(s *corev1.ServiceSpec) { s.Selector = map[string]string{"app": "yours"} })
		guard.note(service.DeepCopy())
		change(func(s *corev1.ServiceSpec) { s.Selector = want.Spec.Selector })
		_, events = look()
		Expect(events).To(Equal([]string{"WebhookServiceMissing the Service chorister-webhook-service led elsewhere: selector app=yours instead of " +
			"app.kubernetes.io/name=chorister,control-plane=controller-manager", "WebhookServiceRestored"}))

		Expect(k8sClient.Delete(ctx, service)).To(Succeed())
		Expect(guard.putBack(ctx)).To(Succeed())
		Expect(guard.watch.met).To(Equal([]string{"the Service chorister-webhook-service is missing"}))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(service), service)).To(Succeed())
	})

	It("names an EndpointSlice of somebody else and leaves it, also one that says it is from Kubernetes", func() {
		for _, by := range []string{"me", "endpointslice-controller.k8s.io"} {
			foreign := slice("sneaky", by, other)
			create(foreign)
			Expect(guard.putBack(ctx)).To(Succeed())
			guard.watch.from = guard.watch.from.Add(-time.Hour) // No update of chorister takes that long.
			condition, events := look()
			Expect(events).To(Equal([]string{"WebhookServiceMissing the EndpointSlice sneaky led to 10.9.8.66:9443, which isn't chorister"}))
			Expect(condition.Status).To(Equal(metav1.ConditionFalse))
			Expect(condition.Message).To(ContainSubstring("delete that: the EndpointSlice sneaky led to 10.9.8.66:9443"))
			Expect(k8sClient.Delete(ctx, foreign)).To(Succeed()) // It is still there.
			_, events = look()
			Expect(events).To(Equal([]string{"WebhookServiceRestored"}))
		}
	})
})
