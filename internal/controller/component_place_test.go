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
	"reflect"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// componentIn returns a component of a kind that names an application and a domain, whatever namespace it is in.
func componentIn(kind, namespace, application, domain string) client.Object {
	GinkgoHelper()
	at := metav1.ObjectMeta{Name: "mine", Namespace: namespace}
	switch kind {
	case "ChoCompute":
		return &choristerv1alpha1.ChoCompute{ObjectMeta: at, Spec: choristerv1alpha1.ChoComputeSpec{Application: application, Domain: domain, Image: "good:1"}}
	case kindDatabase:
		return &choristerv1alpha1.ChoDatabase{ObjectMeta: at, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: application, Domain: domain, Engine: "postgres", Size: "small",
			RestoreFrom: "s3://safe/sgbackups.stackgres.io/" + application + "-" + domain + "/" + domain + "-mine/2026-11-25-04-24-21/16"}}
	case "ChoQueue":
		return &choristerv1alpha1.ChoQueue{ObjectMeta: at, Spec: choristerv1alpha1.ChoQueueSpec{Application: application, Domain: domain, Type: "nats", Size: "small"}}
	case "ChoCache":
		return &choristerv1alpha1.ChoCache{ObjectMeta: at, Spec: choristerv1alpha1.ChoCacheSpec{Application: application, Domain: domain, Size: "small"}}
	case "ChoStorage":
		return &choristerv1alpha1.ChoStorage{ObjectMeta: at, Spec: choristerv1alpha1.ChoStorageSpec{Application: application, Domain: domain, Variant: "block", Size: ptr.To(resource.MustParse("1Gi"))}}
	case kindNetwork:
		return &choristerv1alpha1.ChoNetwork{ObjectMeta: at, Spec: choristerv1alpha1.ChoNetworkSpec{Application: application, Domain: domain,
			Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.example.com"}}}}
	}
	Fail("add " + kind + " to this function: the tests of a component in the wrong namespace go through all kinds")
	return nil
}

var _ = Describe("A component that names another application than that of its namespace", func() {
	It("is of a kind that a promotion copies, as only those get compared with their namespace", func() {
		// These are in the namespace of their application and say which one they are about. The others are components.
		about := append(make([]string, 0, 10), "ChoSandbox", "ChoDomainMembership", "ChoPromotionRequest", "ChoVulnerabilityReport")
		var kinds []string
		for kind, t := range scheme.Scheme.KnownTypes(choristerv1alpha1.GroupVersion) {
			spec, ok := t.FieldByName("Spec")
			if !ok || spec.Type.Kind() != reflect.Struct {
				continue
			}
			_, application := spec.Type.FieldByName("Application")
			_, domain := spec.Type.FieldByName("Domain")
			if application && domain {
				kinds = append(kinds, kind)
			}
		}
		for _, k := range promotedKinds {
			about = append(about, k.kind)
		}
		Expect(kinds).To(ConsistOf(about), "a kind is new: add it to promotedKinds and to the webhooks with componentsInPlace, or say here why its names need no check")
	})

	for _, k := range promotedKinds {
		It("isn't compiled if it is a "+k.kind+", and says why", func() {
			ctx := context.Background()
			c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithStatusSubresource(componentIn(k.kind, "", "", "")).Build()
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "default", UID: "shop"}}
			theirs := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "hr", Namespace: "default", UID: "hr"}, Spec: choristerv1alpha1.ChoApplicationSpec{
				Policy: choristerv1alpha1.ApplicationPolicy{Network: &choristerv1alpha1.AppNetworkPolicy{Egress: &choristerv1alpha1.EgressPolicy{
					Allowlist: []choristerv1alpha1.EgressTarget{{Host: "api.example.com", Port: 443}}}}}}}
			sandbox := ownership.ForSandbox(&choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "dana", Namespace: "default"},
				Spec: choristerv1alpha1.ChoSandboxSpec{Application: "shop", Domain: "pay", Name: "dana"}})
			wrong := componentIn(k.kind, sandbox.Namespace, "hr", "payroll")
			right := componentIn(k.kind, sandbox.Namespace, "shop", "pay")
			right.SetName("right")
			for _, obj := range []client.Object{app, theirs, wrong, right,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sandbox.Namespace, Labels: sandbox.Labels, Annotations: map[string]string{ownership.Annotation: sandbox.Owner}}},
				&choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "dana", Namespace: "default"}, Spec: choristerv1alpha1.ChoSandboxSpec{Application: "shop", Domain: "pay", Name: "dana"}}} {
				Expect(c.Create(ctx, obj)).To(Succeed())
			}
			log := &switchLogger{}
			reconcilers := map[string]reconcile.Reconciler{
				"ChoCompute": &ChoComputeReconciler{Client: c, Scheme: c.Scheme()},
				kindDatabase: &ChoDatabaseReconciler{Client: c, Scheme: c.Scheme()},
				"ChoQueue":   &ChoQueueReconciler{Client: c, Scheme: c.Scheme()},
				"ChoCache":   &ChoCacheReconciler{Client: c, Scheme: c.Scheme()},
				"ChoStorage": &ChoStorageReconciler{Client: c, Scheme: c.Scheme()},
				kindNetwork:  &ChoNetworkReconciler{Client: c, Scheme: c.Scheme(), AuditLogger: log},
			}
			Expect(reconcilers).To(HaveKey(k.kind))
			ready := func(obj client.Object) *metav1.Condition {
				_, err := reconcilers[k.kind].Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				Expect(err).NotTo(HaveOccurred())
				Expect(c.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
				conditions := reflect.ValueOf(obj).Elem().FieldByName("Status").FieldByName("Conditions").Interface().([]metav1.Condition)
				return meta.FindStatusCondition(conditions, "Ready")
			}
			said := ready(wrong)
			Expect(said).NotTo(BeNil())
			Expect(said.Status).To(Equal(metav1.ConditionFalse))
			Expect(said.Message).To(ContainSubstring(`it is for domain "pay" of application "shop", not "payroll" of "hr"`))
			for _, list := range []client.ObjectList{&appsv1.DeploymentList{}, &appsv1.StatefulSetList{}, &corev1.SecretList{}, &corev1.PersistentVolumeClaimList{}, &corev1.ServiceList{}} {
				Expect(c.List(ctx, list)).To(Succeed())
				Expect(meta.LenList(list)).To(BeZero(), "%T", list)
			}
			if said := ready(right); said != nil {
				Expect(said.Message).NotTo(ContainSubstring("it is for domain"), "the control: one with the right names is taken")
			}
			for _, event := range log.Events { // Whatever the spec says, it happened in shop.
				Expect(event.Application+"/"+event.Domain).To(Equal("shop/pay"), "%+v", event)
			}
			if k.kind == kindNetwork {
				Expect(log.Events).NotTo(BeEmpty())
				Expect(log.Events[0].Details).To(HaveKeyWithValue("named", ContainSubstring(`"payroll" of application "hr"`)))
			}
		})
	}

	It("wakes a database for its SGCluster, also if somebody gave that one an owner", func() {
		ctx := context.Background()
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "shop", Domain: "pay", Engine: "postgres", Size: "small"}}
		c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(db).Build()
		woken := func(name string, owner *metav1.OwnerReference) []reconcile.Request {
			cluster := &unstructured.Unstructured{}
			cluster.SetGroupVersionKind(sgClusterGVK)
			cluster.SetNamespace(db.Namespace)
			cluster.SetName(name)
			if owner != nil {
				cluster.SetOwnerReferences([]metav1.OwnerReference{*owner})
			}
			return (&ChoDatabaseReconciler{Client: c}).databaseOf(ctx, cluster)
		}
		its := ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(woken(sgClusterName(db), nil)).To(its)
		Expect(woken(sgClusterName(db)+"-0", &metav1.OwnerReference{Kind: "StatefulSet", Name: sgClusterName(db), Controller: ptr.To(true)})).To(its)
		Expect(woken(sgClusterName(db), &metav1.OwnerReference{Kind: "StatefulSet", Name: "another", Controller: ptr.To(true)})).To(its)
		Expect(woken("another", nil)).To(BeEmpty())
	})

	It("doesn't take the SGCluster of another database, whose name it would make too", func() {
		ctx := context.Background()
		c := fake.NewClientBuilder().WithScheme(scheme.Scheme).WithStatusSubresource(&choristerv1alpha1.ChoDatabase{}).Build()
		ours := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "eu-main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "shop", Domain: "pay", Engine: "postgres", Size: "small"}}
		other := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "main"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "shop", Domain: "pay-eu", Engine: "postgres", Size: "small"}}
		Expect(sgClusterName(other)).To(Equal(sgClusterName(ours)))
		Expect(c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/shop"}}})).To(Succeed())
		Expect(c.Create(ctx, ours)).To(Succeed())
		Expect(c.Create(ctx, other)).To(Succeed())
		_, err := (&ChoDatabaseReconciler{Client: c, Scheme: c.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(other)})
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(other), other)).To(Succeed())
		Expect(meta.FindStatusCondition(other.Status.Conditions, "Ready").Reason).To(Equal(ownership.ReasonWrongNamespace))
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(sgClusterGVK)
		Expect(client.IgnoreNotFound(c.Get(ctx, client.ObjectKey{Namespace: "shop-pay", Name: sgClusterName(ours)}, cluster))).To(Succeed())
		Expect(cluster.GetName()).To(BeEmpty())
	})

	It("gets no gateway for the host names of the other application", func() {
		ctx := context.Background()
		ingress := &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/", Auth: "none"}}}
		c := fake.NewClientBuilder().WithScheme(scheme.Scheme).Build()
		for _, network := range []*choristerv1alpha1.ChoNetwork{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "a"}, Spec: choristerv1alpha1.ChoNetworkSpec{Application: "hr", Domain: "payroll", Ingress: ingress}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay", Name: "b"}, Spec: choristerv1alpha1.ChoNetworkSpec{Application: "shop", Domain: "pay", Ingress: ingress}},
		} {
			Expect(c.Create(ctx, network)).To(Succeed())
		}
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay", UID: types.UID("ns"), Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/shop"}}}
		gateway, err := (&GatewayReconciler{Client: c}).wanted(ctx, ns, true)
		Expect(err).NotTo(HaveOccurred())
		Expect(gateway).NotTo(BeNil())
		Expect(gateway.GetLabels()).To(HaveKeyWithValue(labelApplication, "shop"))
	})
})
