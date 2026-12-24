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

package v1alpha1

import (
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/chorister-dev/chorister/config/admission"
)

var _ = Describe("Admission policies", Ordered, func() {
	const production, sandbox, outside = "guard-pay", "guard-pay-sandbox-dana", "guard-outside"
	// Everybody here has all rights, so whatever is refused is refused by the policies.
	as := func(user string, groups ...string) client.Client {
		who := rest.CopyConfig(cfg)
		who.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:masters")}
		c, err := client.New(who, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		return c
	}
	var person, controller, cleanup, replicaSets client.Client

	policy := func(namespace, name string) *networkingv1.NetworkPolicy {
		return &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	}
	ciliumPolicy := func(namespace, name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
			"metadata": map[string]any{"namespace": namespace, "name": name},
			"spec":     map[string]any{"endpointSelector": map[string]any{}},
		}}
	}
	ingress := func(namespace, name string) *networkingv1.Ingress {
		return &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Spec: networkingv1.IngressSpec{
			DefaultBackend: &networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "api", Port: networkingv1.ServiceBackendPort{Number: 8080}}}}}
	}
	route := func(namespace, name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
			"metadata": map[string]any{"namespace": namespace, "name": name},
			"spec":     map[string]any{},
		}}
	}
	template := func(app string) corev1.PodTemplateSpec {
		return corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": app, "own": "x"}},
			Spec:       corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever, Containers: []corev1.Container{{Name: "c", Image: "busybox"}}},
		}
	}
	pod := func(namespace, name, app string) *corev1.Pod {
		t := template(app)
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: t.Labels}, Spec: t.Spec}
	}
	beRefused := func(why string) OmegaMatcher { return MatchError(ContainSubstring(why)) }
	refusedPolicy, refusedPeople, refusedPod := beRefused("only chorister changes network policies"),
		beRefused("may name only service accounts"), beRefused("only chorister runs pods with the label")

	BeforeAll(func() {
		crds := filepath.Join("..", "..", "controller", "testdata", "crds")
		_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{
			Paths: []string{filepath.Join(crds, "cilium.io_ciliumnetworkpolicies.yaml"), filepath.Join(crds, "gateway.networking.k8s.io_httproutes.yaml")}})
		Expect(err).NotTo(HaveOccurred())
		for name, labels := range map[string]map[string]string{
			production: {"chorister.dev/application": "guard"},
			sandbox:    {"chorister.dev/application": "guard", "chorister.dev/sandbox": "dana"},
			outside:    nil,
		} {
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}})).To(Succeed())
			Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: name, Name: "default"}})).To(Succeed())
		}
		early := map[string]client.Object{
			"only chorister changes network policies": policy(production, "early"),
			"may name only service accounts": &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "early"},
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}, Subjects: []rbacv1.Subject{{Kind: "User", Name: "a"}}},
			"only chorister runs pods with the label": pod(production, "early", "api"),
		}
		DeferCleanup(func() { // Deleted ones still count for a moment, and would refuse what other tests do.
			for _, object := range early {
				Eventually(func() error { return person.Create(ctx, object, client.DryRunAll) }, "20s").Should(Succeed())
			}
			time.Sleep(time.Second)
		})
		guards, err := admission.Objects("controller-home")
		Expect(err).NotTo(HaveOccurred())
		for _, guard := range guards {
			Expect(k8sClient.Create(ctx, guard)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, guard)).To(Succeed()) })
		}
		person = as("dana@example.com", "system:serviceaccounts:"+sandbox)
		controller = as("system:serviceaccount:controller-home:any", "system:serviceaccounts:controller-home")
		cleanup = as("system:serviceaccount:kube-system:generic-garbage-collector")
		replicaSets = as("system:serviceaccount:kube-system:replicaset-controller", "system:serviceaccounts:kube-system")

		By("waiting until the API server has seen them")
		for refused, object := range early {
			Eventually(func() error { return person.Create(ctx, object, client.DryRunAll) }, "20s").Should(beRefused(refused))
		}
	})

	It("are recognised as those chorister ships, also after the API server stored them", func() {
		Expect(admission.Problems(ctx, k8sClient, "controller-home")).To(BeEmpty())
		Expect(admission.Problems(ctx, k8sClient, "elsewhere")).To(HaveLen(3), "the policies name the namespace, their bindings don't")
	})

	It("let only the controller change network policies, ingresses and routes", func() {
		for _, namespace := range []string{production, sandbox} {
			for _, build := range []func() client.Object{
				func() client.Object { return policy(namespace, "allow") },
				func() client.Object { return ciliumPolicy(namespace, "allow") },
				func() client.Object { return ingress(namespace, "allow") },
				func() client.Object { return route(namespace, "allow") },
			} {
				Expect(person.Create(ctx, build())).To(refusedPolicy)
				Expect(controller.Create(ctx, build())).To(Succeed())
				change := client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"a":"b"}}}`))
				Expect(person.Patch(ctx, build(), change)).To(refusedPolicy)
				Expect(controller.Patch(ctx, build(), change)).To(Succeed())
				Expect(person.Delete(ctx, build())).To(refusedPolicy)
				Expect(person.DeleteAllOf(ctx, build(), client.InNamespace(namespace))).To(refusedPolicy)
				Expect(cleanup.Delete(ctx, build())).To(Succeed())
			}
		}
		Expect(person.Create(ctx, policy(outside, "allow"))).To(Succeed())
		Expect(person.Create(ctx, ingress(outside, "allow"))).To(Succeed())
	})

	It("let people in only through a membership", func() {
		bind := func(c client.Client, namespace, name string, subjects ...rbacv1.Subject) error {
			return c.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}, Subjects: subjects})
		}
		user := rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}
		group := rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:authenticated"}
		own := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: sandbox, Name: "default"}
		foreign := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: outside, Name: "default"}

		Expect(bind(person, sandbox, "app", own)).To(Succeed())
		for _, subject := range []rbacv1.Subject{user, group, foreign} {
			Expect(bind(person, sandbox, "more", own, subject)).To(refusedPeople)
		}
		added := client.RawPatch("application/json-patch+json",
			[]byte(`[{"op":"add","path":"/subjects/-","value":{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"eve"}}]`))
		Expect(person.Patch(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: sandbox, Name: "app"}}, added)).To(refusedPeople)
		Expect(bind(controller, sandbox, "membership", user)).To(Succeed())
		Expect(bind(person, outside, "more", user)).To(Succeed())
	})

	It("let nobody pose as a component in production", func() {
		selector := &metav1.LabelSelector{MatchLabels: map[string]string{"own": "x"}}
		meta := metav1.ObjectMeta{Namespace: production, Name: "api"}
		always := func(t corev1.PodTemplateSpec) corev1.PodTemplateSpec {
			t.Spec.RestartPolicy = corev1.RestartPolicyAlways
			return t
		}
		forController := always(template("api"))
		for _, object := range []client.Object{
			pod(production, "api", "api"),
			&corev1.ReplicationController{ObjectMeta: meta, Spec: corev1.ReplicationControllerSpec{Selector: map[string]string{"own": "x"}, Template: &forController}},
			&appsv1.Deployment{ObjectMeta: meta, Spec: appsv1.DeploymentSpec{Selector: selector, Template: always(template("api"))}},
			&appsv1.ReplicaSet{ObjectMeta: meta, Spec: appsv1.ReplicaSetSpec{Selector: selector, Template: always(template("api"))}},
			&appsv1.StatefulSet{ObjectMeta: meta, Spec: appsv1.StatefulSetSpec{Selector: selector, Template: always(template("api"))}},
			&appsv1.DaemonSet{ObjectMeta: meta, Spec: appsv1.DaemonSetSpec{Selector: selector, Template: always(template("api"))}},
			&batchv1.Job{ObjectMeta: meta, Spec: batchv1.JobSpec{Template: template("api")}},
			&batchv1.CronJob{ObjectMeta: meta, Spec: batchv1.CronJobSpec{Schedule: "0 0 * * *", JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: template("api")}}}},
		} {
			Expect(person.Create(ctx, object.DeepCopyObject().(client.Object))).To(refusedPod, "%T", object)
			Expect(controller.Create(ctx, object)).To(Succeed(), "%T", object)
		}
		Expect(replicaSets.Create(ctx, pod(production, "of-replicaset", "api"))).To(Succeed())
		Expect(person.Create(ctx, pod(production, "database", "StackGresCluster"))).To(Succeed())
		unlabelled := pod(production, "own", "")
		unlabelled.Labels = nil
		Expect(person.Create(ctx, unlabelled)).To(Succeed())
		Expect(person.Patch(ctx, unlabelled, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"app":"api"}}}`)))).To(refusedPod)
		Expect(person.Create(ctx, pod(sandbox, "own", "api"))).To(Succeed())
	})
})
