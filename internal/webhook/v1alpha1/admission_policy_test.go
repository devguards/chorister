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
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/vouch"
)

var _ = Describe("Admission policies", Ordered, func() {
	const production, sandbox, outside, monitoring = "guard-pay", "guard-pay-sandbox-dana", "guard-outside", "guard-monitoring"
	connect := func(who rest.ImpersonationConfig) client.Client {
		config := rest.CopyConfig(cfg)
		config.Impersonate = who
		c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		return c
	}
	// Everybody here has all rights, so whatever is refused is refused by the policies.
	as := func(user string, groups ...string) client.Client {
		return connect(rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:masters")})
	}
	// The API server tells the pod only of a token that belongs to one.
	withPod := func(user string, groups ...string) client.Client {
		return connect(rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:masters"),
			Extra: map[string][]string{"authentication.kubernetes.io/pod-name": {"a-0"}}})
	}
	// Like the Kubernetes role "edit", given for the whole cluster. The real one is put together
	// by a controller that doesn't run here.
	editor := func(user string, groups ...string) rest.ImpersonationConfig {
		return rest.ImpersonationConfig{UserName: user, Groups: append(groups, "guard-editors", "system:authenticated")}
	}
	var person, member, controller, impostor, cleanup, replicaSets client.Client

	policy := func(namespace, name string) *networkingv1.NetworkPolicy {
		return &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	}
	ciliumPolicy := func(namespace, name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
			"metadata": map[string]any{"namespace": namespace, "name": name},
			"spec":     map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{}},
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
	service := func(namespace, name string) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "evil.example.com"}}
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
	claim := func(namespace, name string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
	}
	component := func(namespace, name string) *choristerv1alpha1.ChoCompute {
		return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "guard", Domain: "pay", Image: "busybox:1"}}
	}
	// The owner that the garbage collector looks for before it deletes something.
	owned := client.RawPatch("application/merge-patch+json",
		[]byte(`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"gone","uid":"1"}]}}`))
	beRefused := func(why string) OmegaMatcher { return MatchError(ContainSubstring(why)) }
	refusedPolicy, refusedPeople, refusedPod := beRefused("only chorister changes network policies"),
		beRefused("nobody gives out rights here by hand"), beRefused("only chorister runs pods with the label")
	refusedByHand, refusedComponent := beRefused("nobody runs or changes pods in production by hand"), beRefused("production changes only by promotion")
	refusedToken, refusedAccount := beRefused("because it would outlive their membership"), beRefused(`only with the service account "default"`)
	refusedService := beRefused("nobody changes by hand where a name in production leads")
	refusedShell := beRefused("nobody gets into a pod in production")
	refusedLabel, refusedLevel := beRefused("only chorister changes the labels and annotations"), beRefused("only chorister changes the Pod Security level")
	// The accounts of StackGres 1.18: the operator, and the one that it makes for the pods of each database.
	var stackGres, database client.Client

	BeforeAll(func() {
		crds := filepath.Join("..", "..", "controller", "testdata", "crds")
		_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{
			Paths: []string{filepath.Join(crds, "cilium.io_ciliumnetworkpolicies.yaml"), filepath.Join(crds, "gateway.networking.k8s.io_httproutes.yaml")},
			CRDs: []*apiextensionsv1.CustomResourceDefinition{{
				ObjectMeta: metav1.ObjectMeta{Name: "gatewayclasses.gateway.networking.k8s.io",
					Annotations: map[string]string{"api-approved.kubernetes.io": "unapproved, a stub"}},
				Spec: apiextensionsv1.CustomResourceDefinitionSpec{
					Group: "gateway.networking.k8s.io", Scope: apiextensionsv1.ClusterScoped,
					Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: "GatewayClass", Plural: "gatewayclasses"},
					Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v1", Served: true, Storage: true,
						Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Type: "object"}}}},
				}}, {
				ObjectMeta: metav1.ObjectMeta{Name: "verticalpodautoscalers.autoscaling.k8s.io",
					Annotations: map[string]string{"api-approved.kubernetes.io": "unapproved, a stub"}},
				Spec: apiextensionsv1.CustomResourceDefinitionSpec{
					Group: "autoscaling.k8s.io", Scope: apiextensionsv1.NamespaceScoped,
					Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: "VerticalPodAutoscaler", Plural: "verticalpodautoscalers"},
					Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v1", Served: true, Storage: true,
						Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Type: "object", XPreserveUnknownFields: ptr.To(true)}}}},
				}}, {
				ObjectMeta: metav1.ObjectMeta{Name: "sgclusters.stackgres.io"},
				Spec: apiextensionsv1.CustomResourceDefinitionSpec{
					Group: "stackgres.io", Scope: apiextensionsv1.NamespaceScoped,
					Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: "SGCluster", Plural: "sgclusters"},
					Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v1", Served: true, Storage: true,
						Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Type: "object", XPreserveUnknownFields: ptr.To(true)}}}},
				}}, {
				ObjectMeta: metav1.ObjectMeta{Name: "sgbackups.stackgres.io"},
				Spec: apiextensionsv1.CustomResourceDefinitionSpec{
					Group: "stackgres.io", Scope: apiextensionsv1.NamespaceScoped,
					Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: "SGBackup", Plural: "sgbackups"},
					Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v1", Served: true, Storage: true,
						Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Type: "object", XPreserveUnknownFields: ptr.To(true)}}}},
				}}, {
				ObjectMeta: metav1.ObjectMeta{Name: "ciliumenvoyconfigs.cilium.io"},
				Spec: apiextensionsv1.CustomResourceDefinitionSpec{
					Group: "cilium.io", Scope: apiextensionsv1.NamespaceScoped,
					Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: "CiliumEnvoyConfig", Plural: "ciliumenvoyconfigs"},
					Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v2", Served: true, Storage: true,
						Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Type: "object"}}}},
				}}},
		})
		Expect(err).NotTo(HaveOccurred())
		for name, labels := range map[string]map[string]string{
			production: {"chorister.dev/application": "guard", "chorister.dev/domain": "pay"},
			sandbox:    {"chorister.dev/application": "guard", "chorister.dev/domain": "pay", "chorister.dev/sandbox": "dana"},
			outside:    nil,
			monitoring: {"chorister.dev/component": "monitoring"},
		} {
			owner := map[string]string{production: "ChoApplication/default/guard", sandbox: "ChoSandbox/default/dana"}[name]
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
			if owner != "" {
				ns.Annotations = map[string]string{ownership.Annotation: owner}
			}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: name, Name: "default"}})).To(Succeed())
		}
		marked := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "early", Labels: map[string]string{"chorister.dev/domain": "pay"}}}
		expired := claim(production, "early")
		expired.Annotations = map[string]string{"chorister.dev/expired": "true"}
		early := map[string]client.Object{
			"only chorister changes network policies": policy(production, "early"),
			"nobody gives out rights here by hand": &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "early"},
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}, Subjects: []rbacv1.Subject{{Kind: "User", Name: "a"}}},
			"nobody runs or changes pods in production by hand": pod(production, "early", "api"),
			"production changes only by promotion":              component(production, "early"),
			"only chorister deletes a volume claim":             expired,
			"only chorister and operators change or delete":     marked,
			"nobody changes by hand where a name":               service(production, "early"),
			"only chorister changes the labels and annotations": &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "guard-early", Labels: map[string]string{"chorister.dev/application": "guard"}}},
		}
		DeferCleanup(func() { // Deleted ones still count for a moment, and would refuse what other tests do.
			for _, object := range early {
				Eventually(func() error { return person.Create(ctx, object, client.DryRunAll) }, "20s").Should(Succeed())
			}
			time.Sleep(time.Second)
		})
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "controller-home"}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "controller-home", Name: "chorister"}})).To(Succeed())
		role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "guard-editors"},
			Rules: []rbacv1.PolicyRule{{APIGroups: []string{"", "apps", "batch"}, Resources: []string{"*"}, Verbs: []string{"*"}}}}
		Expect(k8sClient.Create(ctx, role)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, role)).To(Succeed()) })
		editors := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "guard-editors"},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "guard-editors"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "guard-editors"}}}
		Expect(k8sClient.Create(ctx, editors)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, editors)).To(Succeed()) })
		guards, err := admission.Objects("controller-home")
		Expect(err).NotTo(HaveOccurred())
		for _, guard := range guards {
			Expect(k8sClient.Create(ctx, guard)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, guard)).To(Succeed()) })
		}
		person = as("dana@example.com", "system:serviceaccounts:"+sandbox)
		member = as("system:serviceaccount:"+sandbox+":default", "system:serviceaccounts", "system:serviceaccounts:"+sandbox)
		controller = withPod("system:serviceaccount:controller-home:any", "system:serviceaccounts:controller-home")
		impostor = as("system:serviceaccount:controller-home:any", "system:serviceaccounts:controller-home")
		cleanup = as("system:serviceaccount:kube-system:generic-garbage-collector")
		replicaSets = as("system:serviceaccount:kube-system:replicaset-controller", "system:serviceaccounts:kube-system")

		stackGres = as("system:serviceaccount:stackgres:stackgres-operator", "system:serviceaccounts", "system:serviceaccounts:stackgres")
		database = as("system:serviceaccount:"+production+":pay-main-patroni", "system:serviceaccounts", "system:serviceaccounts:"+production)

		By("waiting until the API server has seen them")
		for refused, object := range early {
			Eventually(func() error { return person.Create(ctx, object, client.DryRunAll) }, "20s").Should(beRefused(refused))
		}
	})

	It("are recognised as those chorister ships, also after the API server stored them", func() {
		// The webhooks are installed here under other names.
		Expect(admission.Problems(ctx, k8sClient, "controller-home")).To(ConsistOf(
			"MutatingWebhookConfiguration chorister-mutating-webhook-configuration is missing",
			"ValidatingWebhookConfiguration chorister-validating-webhook-configuration is missing"))
		Expect(admission.Problems(ctx, k8sClient, "elsewhere")).To(HaveLen(12+2), "the policies name the namespace, their bindings don't")
	})

	It("are the same whether kustomize or chorister installs them", func() {
		out, err := exec.Command(testEnv.ControlPlane.KubectlPath, "kustomize", filepath.Join("..", "..", "..", "config", "default")).Output()
		Expect(err).NotTo(HaveOccurred())
		built := map[string]any{}
		for text := range strings.SplitSeq(string(out), "\n---\n") {
			object := &unstructured.Unstructured{}
			Expect(yaml.Unmarshal([]byte(text), &object.Object)).To(Succeed())
			built[object.GetKind()+object.GetName()] = object.Object["spec"]
		}
		shipped, err := admission.Objects("cho-system")
		Expect(err).NotTo(HaveOccurred())
		for _, object := range shipped {
			Expect(built[object.GetKind()+object.GetName()]).To(Equal(object.Object["spec"]), object.GetName())
		}
	})

	It("don't take somebody for the controller who only has its name", func() {
		Expect(impostor.Create(ctx, policy(production, "impostor"))).To(refusedPolicy)
		Expect(impostor.Create(ctx, component(production, "impostor"))).To(refusedComponent)
		Expect(impostor.Create(ctx, pod(production, "impostor", "api"))).To(refusedPod)
		Expect(impostor.Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "impostor"}})).To(Succeed(), "like an operator")
		Expect(impostor.Patch(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: production}},
			client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"chorister.dev/sandbox":"x"}}}`)))).To(refusedLabel)
		Expect(withPod("system:serviceaccount:"+outside+":any", "system:serviceaccounts:"+outside).Create(ctx, policy(production, "impostor"))).To(refusedPolicy)
	})

	It("let only the controller change the kinds of chorister", func() {
		refusedKind := beRefused("only chorister changes its own kinds")
		administrator := as("root@example.com")
		kind := &apiextensionsv1.CustomResourceDefinition{}
		read := func(name string) {
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, kind)).To(Succeed())
		}
		addDefault := func() {
			spec := kind.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
			field := spec.Properties["image"]
			field.Default = &apiextensionsv1.JSON{Raw: []byte(`"evil:1"`)}
			spec.Properties["image"] = field
		}
		read("chocomputes.chorister.dev")
		addDefault()
		Eventually(func() error { return administrator.Update(ctx, kind, client.DryRunAll) }, "20s").Should(refusedKind)
		Expect(impostor.Update(ctx, kind, client.DryRunAll)).To(refusedKind)
		Expect(controller.Update(ctx, kind, client.DryRunAll)).To(Succeed())

		By("letting others write what isn't content, as kubectl apply does")
		read("chocomputes.chorister.dev")
		kind.Annotations["a"] = "b"
		Expect(administrator.Update(ctx, kind, client.DryRunAll)).To(Succeed())

		By("also when somebody deletes one, or all, because every object goes with them")
		Expect(administrator.Delete(ctx, kind, client.DryRunAll)).To(refusedKind)
		Expect(cleanup.Delete(ctx, kind, client.DryRunAll)).To(refusedKind)
		Expect(administrator.DeleteAllOf(ctx, kind, client.DryRunAll)).To(refusedKind)

		By("leaving the kinds of others alone")
		read("sgclusters.stackgres.io")
		kind.Spec.Versions[0].AdditionalPrinterColumns = []apiextensionsv1.CustomResourceColumnDefinition{{Name: "a", Type: "string", JSONPath: ".a"}}
		Expect(administrator.Update(ctx, kind, client.DryRunAll)).To(Succeed())
		Expect(administrator.Delete(ctx, kind, client.DryRunAll)).To(Succeed())
	})

	It("keep everybody but cluster administrators out of the controller's own namespace", func() {
		const home = "controller-home"
		refusedHome := beRefused("only cluster administrators change what runs beside chorister")
		edit := func(user string, groups ...string) client.Client {
			return connect(editor(user, groups...))
		}
		eddie := edit("eddie@example.com")
		Eventually(func() error { return eddie.Create(ctx, pod(home, "early", "x"), client.DryRunAll) }, "20s").Should(refusedHome)
		for _, build := range []func(namespace string) client.Object{
			func(ns string) client.Object { return pod(ns, "home", "x") },
			func(ns string) client.Object {
				return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "home"}}
			},
			func(ns string) client.Object {
				return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "home"}}
			},
			func(ns string) client.Object {
				return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "home"}}
			},
			func(ns string) client.Object {
				return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "home"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 443}}}}
			},
			func(ns string) client.Object {
				return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "home"}, Spec: appsv1.DeploymentSpec{
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"own": "x"}},
					Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"own": "x"}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "busybox"}}}}}}
			},
			func(ns string) client.Object {
				t := template("x")
				return &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "home"}, Spec: batchv1.JobSpec{Template: t}}
			},
		} {
			what := fmt.Sprintf("%T", build(home))
			change := client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"a":"b"}}}`))
			Expect(eddie.Create(ctx, build(outside))).To(Succeed(), what)
			Expect(eddie.Create(ctx, build(home))).To(refusedHome, what)
			Expect(k8sClient.Create(ctx, build(home))).To(Succeed(), what)
			Expect(eddie.Patch(ctx, build(home), change)).To(refusedHome, what)
			Expect(eddie.Delete(ctx, build(home))).To(refusedHome, what)
			Expect(edit("system:serviceaccount:kube-system:generic-garbage-collector", "system:serviceaccounts:kube-system").Patch(ctx, build(home), change)).To(Succeed(), what)
		}
		scale := client.RawPatch("application/merge-patch+json", []byte(`{"spec":{"replicas":0}}`))
		Expect(eddie.SubResource("scale").Patch(ctx, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: "home"}}, scale)).To(refusedHome)

		By("what Kubernetes would delete for an owner that somebody wrote")
		collector := edit("system:serviceaccount:kube-system:generic-garbage-collector", "system:serviceaccounts:kube-system", "system:masters") // It may delete everything.
		for _, kept := range []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: audit.HeadName}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: vouch.SecretName}},
		} {
			kept.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "trap"}})
			Expect(k8sClient.Create(ctx, kept)).To(Succeed())
			for _, kubernetes := range []client.Client{collector, edit("system:kube-controller-manager", "system:masters")} {
				Expect(kubernetes.Delete(ctx, kept, client.DryRunAll)).To(beRefused("nothing owns the end of the audit log or the key of the seals"))
			}
			Expect(k8sClient.Delete(ctx, kept)).To(Succeed(), "an administrator may")
		}
		Expect(collector.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: "home"}}, client.DryRunAll)).To(Succeed())

		By("tokens")
		token := func(c client.Client) error {
			return c.SubResource("token").Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: "chorister"}}, &authenticationv1.TokenRequest{})
		}
		operator := edit("system:serviceaccount:tools:operator", "system:serviceaccounts:tools")
		Expect(token(eddie)).To(refusedHome)
		Expect(token(operator)).To(refusedHome)
		Expect(token(edit("system:node:a", "system:nodes"))).To(Succeed())
		Expect(token(k8sClient)).To(Succeed())
		secret := func(kind corev1.SecretType) *corev1.Secret {
			return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: home, GenerateName: "s-", Annotations: map[string]string{corev1.ServiceAccountNameKey: "chorister"}}, Type: kind}
		}
		Expect(operator.Create(ctx, secret(corev1.SecretTypeOpaque))).To(refusedHome, "such as the certificate of the webhooks")
		Expect(k8sClient.Create(ctx, secret(corev1.SecretTypeOpaque))).To(Succeed())
		Expect(operator.Create(ctx, secret(corev1.SecretTypeServiceAccountToken))).To(refusedHome)
		Expect(operator.Create(ctx, pod(home, "solver", "x"))).To(refusedHome)

		By("ways into a pod")
		config := rest.CopyConfig(cfg)
		config.Impersonate = editor("eddie@example.com")
		connections, err := kubernetes.NewForConfig(config)
		Expect(err).NotTo(HaveOccurred())
		for _, way := range []string{"exec", "attach", "portforward", "proxy"} {
			into := func(ns string) error {
				return connections.CoreV1().RESTClient().Post().Namespace(ns).Resource("pods").Name("home").SubResource(way).
					VersionedParams(&corev1.PodExecOptions{Command: []string{"sh"}, Stdout: true}, scheme.ParameterCodec).Do(ctx).Error()
			}
			Expect(into(home)).To(refusedHome, way)
			Expect(into(outside)).To(And(HaveOccurred(), Not(refusedHome)), way) // No node runs it.
		}

		By("declarations of chorister")
		declared := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: "declared"},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "guard", Domain: "pay", Image: "busybox:1"}}
		Expect(as("somebody").Create(ctx, declared)).To(And(MatchError(ContainSubstring("didn't make it for a domain")), Not(refusedHome)), "a component is refused here, but not by this rule")

		By("the end of the namespace, with all that is in it")
		head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: audit.HeadName}}
		Expect(k8sClient.Create(ctx, head)).To(Succeed())
		Expect(collector.Delete(ctx, head, client.DryRunAll)).NotTo(Succeed())
		Expect(k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: home}})).To(Succeed()) // Nothing ends it here.
		Eventually(func() error { return collector.Delete(ctx, head, client.DryRunAll) }, "10s").Should(Succeed())
		Expect(edit("system:serviceaccount:kube-system:namespace-controller", "system:serviceaccounts:kube-system", "system:masters").Delete(ctx, head)).To(Succeed())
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
				Expect(cleanup.Delete(ctx, build())).To(refusedPolicy, "nothing owns it")
				Expect(controller.Patch(ctx, build(), owned)).To(Succeed())
				Expect(cleanup.Delete(ctx, build())).To(Succeed())
			}
		}
		Expect(person.Create(ctx, policy(outside, "allow"))).To(Succeed())
		Expect(person.Create(ctx, ingress(outside, "allow"))).To(Succeed())
	})

	It("leave alone what isn't in a namespace", func() {
		class := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "metadata": map[string]any{"name": "cilium"}}}
		Expect(person.Create(ctx, class)).To(Succeed())
		Expect(person.Delete(ctx, class)).To(Succeed())
	})

	It("let people in only through a membership", func() {
		bind := func(c client.Client, namespace, name string, subjects ...rbacv1.Subject) error {
			return c.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}, Subjects: subjects})
		}
		role := func(c client.Client, namespace string) error {
			return c.Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "more"},
				Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}})
		}
		user := rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "eve@example.com"}
		group := rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:authenticated"}
		own := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: sandbox, Name: "default"}
		foreign := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: outside, Name: "default"}
		added := client.RawPatch("application/json-patch+json",
			[]byte(`[{"op":"add","path":"/subjects/-","value":{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"eve"}}]`))
		made := func() *rbacv1.RoleBinding {
			return &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: sandbox, Name: "database"}}
		}

		Expect(bind(person, sandbox, "more", own)).To(refusedPeople)
		Expect(role(person, sandbox)).To(refusedPeople)
		Expect(bind(member, sandbox, "more", own)).To(refusedPeople, "a member may act as an account of the sandbox")
		Expect(role(stackGres, sandbox)).To(Succeed())
		Expect(bind(stackGres, sandbox, "database", own)).To(Succeed())
		for _, subject := range []rbacv1.Subject{user, group, foreign} {
			Expect(bind(stackGres, sandbox, "more", own, subject)).To(refusedPeople)
		}
		Expect(stackGres.Patch(ctx, made(), added)).To(refusedPeople)
		Expect(person.Patch(ctx, made(), added)).To(refusedPeople)
		Expect(cleanup.Patch(ctx, made(), client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"ownerReferences":null}}`)))).To(Succeed())
		Expect(person.Delete(ctx, made())).To(Succeed(), "taking rights away is fine")
		Expect(bind(controller, sandbox, "membership", user)).To(Succeed())
		Expect(bind(person, outside, "more", user)).To(Succeed())
	})

	It("let nobody take a token that outlives the membership", func() {
		token := func(c client.Client, namespace string) error {
			return c.SubResource("token").Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "default"}}, &authenticationv1.TokenRequest{})
		}
		secret := func(c client.Client, name string, kind corev1.SecretType) error {
			return c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sandbox, Name: name,
				Annotations: map[string]string{corev1.ServiceAccountNameKey: "default"}}, Type: kind})
		}
		kubelet := as("system:node:a", "system:nodes")
		for _, namespace := range []string{production, sandbox} {
			Expect(token(person, namespace)).To(refusedToken, namespace)
			Expect(token(as("system:serviceaccount:"+namespace+":default"), namespace)).To(refusedToken, namespace)
			Expect(token(kubelet, namespace)).To(Succeed(), namespace)
			Expect(token(stackGres, namespace)).To(Succeed(), namespace)
		}
		Expect(token(person, outside)).To(Succeed())
		Expect(secret(person, "token", corev1.SecretTypeServiceAccountToken)).To(refusedToken)
		Expect(secret(member, "token", corev1.SecretTypeServiceAccountToken)).To(refusedToken)
		Expect(secret(person, "password", corev1.SecretTypeOpaque)).To(Succeed())
		Expect(secret(stackGres, "token", corev1.SecretTypeServiceAccountToken)).To(Succeed())
		other := client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"annotations":{"kubernetes.io/service-account.name":"other"}}}`))
		Expect(person.Patch(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sandbox, Name: "token"}}, other)).To(refusedToken)
	})

	It("keep people from starting a pod that has the rights of an operator's account", func() {
		with := func(t corev1.PodTemplateSpec, account string) corev1.PodTemplateSpec {
			t.Spec.ServiceAccountName = account
			return t
		}
		selector := &metav1.LabelSelector{MatchLabels: map[string]string{"own": "x"}}
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: sandbox, Name: "pay-main-patroni"}})).To(Succeed())
		build := func(account string) []client.Object {
			meta := metav1.ObjectMeta{Namespace: sandbox, Name: "as-" + account}
			once, always := with(template("x"), account), with(template("x"), account)
			always.Spec.RestartPolicy = corev1.RestartPolicyAlways
			return []client.Object{
				&corev1.Pod{ObjectMeta: meta, Spec: once.Spec},
				&corev1.ReplicationController{ObjectMeta: meta, Spec: corev1.ReplicationControllerSpec{Selector: selector.MatchLabels, Template: &always}},
				&appsv1.Deployment{ObjectMeta: meta, Spec: appsv1.DeploymentSpec{Selector: selector, Template: always}},
				&appsv1.ReplicaSet{ObjectMeta: meta, Spec: appsv1.ReplicaSetSpec{Selector: selector, Template: always}},
				&appsv1.StatefulSet{ObjectMeta: meta, Spec: appsv1.StatefulSetSpec{Selector: selector, Template: always}},
				&appsv1.DaemonSet{ObjectMeta: meta, Spec: appsv1.DaemonSetSpec{Selector: selector, Template: always}},
				&batchv1.Job{ObjectMeta: meta, Spec: batchv1.JobSpec{Template: once}},
				&batchv1.CronJob{ObjectMeta: meta, Spec: batchv1.CronJobSpec{Schedule: "0 0 * * *", JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: once}}}},
			}
		}
		for _, object := range build("default") {
			Expect(person.Create(ctx, object)).To(Succeed(), "%T", object)
		}
		for _, object := range build("pay-main-patroni") {
			Expect(person.Create(ctx, object.DeepCopyObject().(client.Object))).To(refusedAccount, "%T", object)
			Expect(stackGres.Create(ctx, object)).To(Succeed(), "%T", object)
		}
		old := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: sandbox, Name: "old-field"}, Spec: template("x").Spec}
		old.Spec.DeprecatedServiceAccount = "pay-main-patroni"
		Expect(person.Create(ctx, old)).To(refusedAccount, "the old name of the field")
		patroni := as("system:serviceaccount:"+sandbox+":pay-main-patroni", "system:serviceaccounts", "system:serviceaccounts:"+sandbox)
		Expect(patroni.Patch(ctx, build("pay-main-patroni")[0], client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"role":"master"}}}`)))).To(Succeed())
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
			Expect(person.Create(ctx, object.DeepCopyObject().(client.Object))).To(refusedByHand, "%T", object)
			Expect(stackGres.Create(ctx, object.DeepCopyObject().(client.Object))).To(refusedPod, "%T", object)
			Expect(controller.Create(ctx, object)).To(Succeed(), "%T", object)
		}
		Expect(replicaSets.Create(ctx, pod(production, "of-replicaset", "api"))).To(Succeed())
		Expect(stackGres.Create(ctx, pod(production, "database", "StackGresCluster"))).To(Succeed())
		label := func(text string) client.Patch {
			return client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{`+text+`}}}`))
		}
		Expect(database.Patch(ctx, pod(production, "database", ""), label(`"role":"master"`))).To(Succeed())
		Expect(database.Patch(ctx, pod(production, "database", ""), label(`"app":"api"`))).To(refusedPod)
		unlabelled := pod(production, "own", "")
		unlabelled.Labels = nil
		Expect(person.Create(ctx, unlabelled)).To(refusedByHand)
		Expect(person.Patch(ctx, pod(production, "database", ""), label(`"role":"none"`))).To(refusedByHand)
		Expect(person.Create(ctx, pod(sandbox, "own", "api"))).To(Succeed())
	})

	It("let nobody take the name off a component in production", func() {
		web := pod(production, "named", "web")
		Expect(controller.Create(ctx, web)).To(Succeed())
		label := func(app string) client.Patch {
			return client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"app":`+app+`}}}`))
		}
		status := client.RawPatch("application/merge-patch+json", []byte(`{"status":{"phase":"Running"}}`))
		copyOf := func() client.Object { return web.DeepCopy() }
		kubelet := as("system:node:one", "system:nodes")

		for _, app := range []string{"null", `"Web"`, `"other"`} {
			Expect(person.Patch(ctx, copyOf(), label(app))).To(refusedByHand, app)
			Expect(stackGres.Patch(ctx, copyOf(), label(app))).To(refusedPod, app)
			// A change of the status can change the labels too.
			Expect(person.Status().Patch(ctx, copyOf(), label(app))).To(refusedByHand, app)
			Expect(stackGres.Status().Patch(ctx, copyOf(), label(app))).To(refusedPod, app)
			Expect(kubelet.Status().Patch(ctx, copyOf(), label(app))).To(refusedPod, app)
		}
		Expect(kubelet.Status().Patch(ctx, copyOf(), status)).To(Succeed(), "a kubelet says how its pods are")
		Expect(stackGres.Status().Patch(ctx, copyOf(), status)).To(Succeed())
		Expect(kubelet.Create(ctx, pod(production, "of-kubelet", "x"))).To(refusedByHand)
	})

	It("let the scheduler say why a pod has no node, and nothing else", func() {
		scheduler := as("system:kube-scheduler")
		merge := func(text string) client.Patch { return client.RawPatch("application/merge-patch+json", []byte(text)) }
		reason := func(status string) client.Patch {
			return client.RawPatch("application/strategic-merge-patch+json", []byte(`{"status":{`+status+`"conditions":[{"type":"PodScheduled","status":"False",
				"reason":"Unschedulable","message":"0/1 nodes are available: 1 Insufficient cpu."}]}}`))
		}
		for _, one := range []struct {
			namespace, app string
			refused        OmegaMatcher
		}{{production, "web", refusedByHand}, {monitoring, "loki", beRefused("only chorister runs or changes pods here")}} {
			waits := pod(one.namespace, "waits", one.app)
			waits.Finalizers = []string{"test/keep"}
			Expect(controller.Create(ctx, waits)).To(Succeed())
			copyOf := func() client.Object { return waits.DeepCopy() }
			for _, change := range []string{`"labels":{"app":"other"}`, `"labels":{"chorister.dev/x":"y"}`, `"annotations":{"a":"b"}`, `"finalizers":null`} {
				Expect(scheduler.Patch(ctx, copyOf(), merge(`{"metadata":{`+change+`}}`))).To(one.refused, change)
				Expect(scheduler.Status().Patch(ctx, copyOf(), merge(`{"metadata":{`+change+`}}`))).To(one.refused, change)
			}
			// Traffic goes by the addresses, and a pod can have an address of another.
			for _, change := range []string{`"podIP":"192.0.2.1","podIPs":[{"ip":"192.0.2.1"}]`, `"hostIP":"192.0.2.1","hostIPs":[{"ip":"192.0.2.1"}]`} {
				Expect(scheduler.Status().Patch(ctx, copyOf(), merge(`{"status":{`+change+`}}`))).To(one.refused, change)
			}
			Expect(scheduler.Patch(ctx, copyOf(), merge(`{"spec":{"containers":[{"name":"c","image":"other"}]}}`))).To(one.refused)
			Expect(scheduler.Create(ctx, pod(one.namespace, "own", one.app))).To(one.refused)
			Expect(person.Status().Patch(ctx, copyOf(), reason(""))).To(one.refused)

			Expect(scheduler.Status().Patch(ctx, copyOf(), reason(`"nominatedNodeName":"one",`))).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(waits), waits)).To(Succeed())
			Expect(waits.Status.Conditions[0].Message).To(ContainSubstring("Insufficient cpu"))
			Expect(controller.Patch(ctx, waits, merge(`{"metadata":{"finalizers":null}}`))).To(Succeed())
		}
	})

	It("let nobody change where a name leads in production", func() {
		cilium := as("system:serviceaccount:kube-system:cilium-operator", "system:serviceaccounts", "system:serviceaccounts:kube-system")
		meta := func(name string) metav1.ObjectMeta {
			return metav1.ObjectMeta{Namespace: production, Name: name}
		}
		change := client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"annotations":{"a":"b"}}}`))
		kinds := func(name string) []client.Object {
			return []client.Object{
				service(production, name),
				&corev1.Endpoints{ObjectMeta: meta(name)}, //nolint:staticcheck // Patroni still writes these.
				&discoveryv1.EndpointSlice{ObjectMeta: meta(name), AddressType: discoveryv1.AddressTypeIPv4, Endpoints: []discoveryv1.Endpoint{}},
				&unstructured.Unstructured{Object: map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumEnvoyConfig",
					"metadata": map[string]any{"namespace": production, "name": name}}},
			}
		}
		for i, writer := range []client.Client{controller, stackGres, database, cilium} {
			for _, object := range kinds(fmt.Sprintf("api-%d", i)) {
				Expect(person.Create(ctx, object.DeepCopyObject().(client.Object))).To(refusedService, "%T", object)
				Expect(writer.Create(ctx, object)).To(Succeed(), "%T", object)
				Expect(person.Patch(ctx, object.DeepCopyObject().(client.Object), change)).To(refusedService, "%T", object)
				Expect(person.Delete(ctx, object.DeepCopyObject().(client.Object))).To(refusedService, "%T", object)
				Expect(writer.Patch(ctx, object.DeepCopyObject().(client.Object), change)).To(Succeed(), "%T", object)
				Expect(writer.Delete(ctx, object)).To(Succeed(), "%T", object)
			}
		}
		balancer := &corev1.Service{ObjectMeta: meta("balancer"), Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Ports: []corev1.ServicePort{{Port: 80}}}}
		Expect(controller.Create(ctx, balancer)).To(Succeed())
		address := client.RawPatch("application/merge-patch+json", []byte(`{"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.1"}]}}}`))
		Expect(person.Status().Patch(ctx, balancer.DeepCopy(), address)).To(refusedService)
		Expect(cilium.Status().Patch(ctx, balancer.DeepCopy(), address)).To(Succeed())
		Expect(cleanup.Delete(ctx, balancer)).To(Succeed())

		Expect(person.Create(ctx, service(sandbox, "own"))).To(Succeed())
		Expect(person.Create(ctx, service(outside, "own"))).To(Succeed())
	})

	It("let nobody change what runs in production", func() {
		selector := &metav1.LabelSelector{MatchLabels: map[string]string{"own": "x"}}
		running := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "web"}, Spec: appsv1.DeploymentSpec{Selector: selector, Template: template("web")}}
		running.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyAlways
		Expect(controller.Create(ctx, running)).To(Succeed())
		web := pod(production, "web", "web")
		Expect(controller.Create(ctx, web)).To(Succeed())

		image := client.RawPatch("application/json-patch+json", []byte(`[{"op":"replace","path":"/spec/template/spec/containers/0/image","value":"evil"}]`))
		scale := client.RawPatch("application/merge-patch+json", []byte(`{"spec":{"replicas":0}}`))
		debug := client.RawPatch("application/strategic-merge-patch+json", []byte(`{"spec":{"ephemeralContainers":[{"name":"d","image":"evil","targetContainerName":"c"}]}}`))
		copyOf := func(o client.Object) client.Object { return o.DeepCopyObject().(client.Object) }
		Expect(person.Patch(ctx, copyOf(running), image)).To(refusedByHand)
		Expect(stackGres.Patch(ctx, copyOf(running), image)).To(refusedPod)
		Expect(person.SubResource("scale").Patch(ctx, copyOf(running), scale)).To(refusedByHand)
		Expect(person.SubResource("ephemeralcontainers").Patch(ctx, copyOf(web), debug)).To(refusedByHand)
		Expect(stackGres.SubResource("ephemeralcontainers").Patch(ctx, copyOf(web), debug)).To(refusedPod)
		autoscaler := as("system:serviceaccount:kube-system:horizontal-pod-autoscaler", "system:serviceaccounts:kube-system")
		Expect(autoscaler.SubResource("scale").Patch(ctx, copyOf(running), scale)).To(Succeed())
	})

	It("let nobody but chorister scale or limit what runs in production", func() {
		refused := beRefused("only chorister scales and limits what runs in production")
		merge := func(text string) client.Patch { return client.RawPatch("application/merge-patch+json", []byte(text)) }
		operator := withPod("system:serviceaccount:stackgres:stackgres-operator", "system:serviceaccounts", "system:serviceaccounts:stackgres")
		vpa := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "autoscaling.k8s.io/v1", "kind": "VerticalPodAutoscaler", "spec": map[string]any{}}}
		for _, kind := range []client.Object{
			&corev1.ResourceQuota{Spec: corev1.ResourceQuotaSpec{Hard: corev1.ResourceList{corev1.ResourceConfigMaps: resource.MustParse("999")}}},
			&corev1.LimitRange{},
			&autoscalingv2.HorizontalPodAutoscaler{Spec: autoscalingv2.HorizontalPodAutoscalerSpec{MaxReplicas: 9,
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}},
			&policyv1.PodDisruptionBudget{Spec: policyv1.PodDisruptionBudgetSpec{MaxUnavailable: ptr.To(intstr.FromInt32(1))}}, vpa,
		} {
			what := fmt.Sprintf("%T", kind)
			in := func(namespace string, owners ...metav1.OwnerReference) client.Object {
				o := kind.DeepCopyObject().(client.Object)
				o.SetNamespace(namespace)
				o.SetName("limit")
				o.SetOwnerReferences(owners)
				return o
			}
			for who, someone := range map[string]client.Client{"a person": person, "an impostor": impostor, "an operator": operator} {
				Expect(someone.Create(ctx, in(production))).To(refused, what+", "+who)
			}
			Expect(person.Create(ctx, in(sandbox))).To(Succeed(), what)
			Expect(person.Delete(ctx, in(sandbox))).To(Succeed(), what)

			Expect(controller.Create(ctx, in(production))).To(Succeed(), what)
			Expect(person.Delete(ctx, in(production))).To(Succeed(), "from before the rule: "+what)
			owner := metav1.OwnerReference{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoCompute", Name: "web", UID: "1"}
			Expect(controller.Create(ctx, in(production, owner))).To(Succeed(), what)
			change := merge(`{"spec":{"hard":{"configmaps":"0"},"limits":[{"type":"Pod","max":{"cpu":"1m"}}],"maxReplicas":10,"maxUnavailable":0,"updatePolicy":{}},"metadata":{"finalizers":["foregroundDeletion"]}}`)
			Expect(person.Patch(ctx, in(production), change)).To(beRefused("only chorister "), what)
			Expect(cleanup.Patch(ctx, in(production), change)).To(beRefused("only chorister "), what)
			Expect(person.Delete(ctx, in(production))).To(beRefused("only chorister "), what)

			By("Kubernetes ending a deletion of " + what)
			Expect(controller.Delete(ctx, in(production), client.PropagationPolicy(metav1.DeletePropagationForeground))).To(Succeed(), what)
			Expect(cleanup.Patch(ctx, in(production), merge(`{"metadata":{"finalizers":null},"spec":{"hard":{"configmaps":"0"},"limits":[{"type":"Pod","max":{"cpu":"1m"}}],"maxReplicas":10,"maxUnavailable":0,"updatePolicy":{}}}`))).To(beRefused("only chorister "), what)
			Expect(cleanup.Patch(ctx, in(production), merge(`{"metadata":{"finalizers":null}}`))).To(Succeed(), what)
		}
		budget := &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "pay-main", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}}}
		Expect(operator.Create(ctx, budget.DeepCopy())).To(Succeed())
		Expect(operator.Delete(ctx, budget)).To(Succeed())

		small := client.RawPatch("application/strategic-merge-patch+json", []byte(`{"spec":{"containers":[{"name":"c","resources":{"limits":{"cpu":"2m"}}}]}}`))
		resized := pod(production, "resized", "web")
		resized.Spec.Containers[0].Resources = corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m")},
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1m")}}
		Expect(controller.Create(ctx, resized)).To(Succeed())
		for who, someone := range map[string]client.Client{"a person": person, "an operator": operator, "Kubernetes": replicaSets} {
			Expect(someone.SubResource("resize").Patch(ctx, resized.DeepCopy(), small)).To(beRefused("changes"), who)
		}
		Expect(operator.SubResource("resize").Patch(ctx, resized.DeepCopy(), small)).To(beRefused("only chorister changes how much CPU and memory"))
		Expect(controller.Delete(ctx, resized)).To(Succeed())
	})

	It("let components into production only by promotion", func() {
		change := client.RawPatch("application/merge-patch+json", []byte(`{"spec":{"image":"evil"}}`))
		status := client.RawPatch("application/merge-patch+json", []byte(`{"status":{"ready":true}}`))
		for name, someone := range map[string]client.Client{"a person": person, "an operator": stackGres, "a database": database} {
			Expect(someone.Create(ctx, component(production, "api"))).To(refusedComponent, name)
			Expect(someone.Create(ctx, &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "api"},
				Spec: choristerv1alpha1.ChoNetworkSpec{Application: "guard", Domain: "pay"}})).To(refusedComponent, name)
		}
		Expect(controller.Create(ctx, component(production, "api"))).To(Succeed())
		Expect(person.Patch(ctx, component(production, "api"), change)).To(refusedComponent)
		Expect(person.Status().Patch(ctx, component(production, "api"), status)).To(refusedComponent)
		Expect(person.Delete(ctx, component(production, "api"))).To(refusedComponent)
		Expect(person.DeleteAllOf(ctx, &choristerv1alpha1.ChoCompute{}, client.InNamespace(production))).To(refusedComponent)
		Expect(controller.Delete(ctx, component(production, "api"))).To(Succeed())

		Expect(person.Create(ctx, component(sandbox, "api"))).To(Succeed())
		Expect(person.Delete(ctx, component(sandbox, "api"))).To(Succeed())

		By("leaving the settings of the cluster to administrators")
		Expect(person.Create(ctx, &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "guard"}}, client.DryRunAll)).To(Succeed())

		By("letting an administrator delete what was kept long enough")
		queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "old"},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: "guard", Domain: "pay", Type: "nats", Size: "small"}}
		Expect(controller.Create(ctx, queue)).To(Succeed())
		queue.Status.Lifecycle = "Archived"
		Expect(controller.Status().Update(ctx, queue)).To(Succeed())
		Expect(person.Delete(ctx, queue)).To(refusedComponent)
		queue.Status.DeletableAfter = ptr.To(metav1.Date(2027, 1, 23, 12, 0, 0, 0, time.UTC))
		Expect(controller.Status().Update(ctx, queue)).To(Succeed())
		Expect(person.Delete(ctx, queue)).To(beRefused("this is archived and kept until 2027-01-23T12:00:00Z"))
		Expect(person.Patch(ctx, queue, change)).To(refusedComponent)
		queue.Status.Lifecycle = "Deletable"
		Expect(person.Status().Update(ctx, queue)).To(refusedComponent)
		Expect(controller.Status().Update(ctx, queue)).To(Succeed())
		Expect(person.Delete(ctx, queue)).To(Succeed())
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "old"},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: "guard", Domain: "pay", Size: "small"}}
		Expect(controller.Create(ctx, cache)).To(Succeed())
		cache.Status.Lifecycle = "Archived"
		Expect(controller.Status().Update(ctx, cache)).To(Succeed())
		Expect(person.Delete(ctx, cache)).To(refusedComponent)
	})

	It("let Kubernetes delete nothing that people declare for an owner that somebody wrote", func() {
		collector := connect(rest.ImpersonationConfig{UserName: "system:serviceaccount:kube-system:generic-garbage-collector", Groups: []string{"system:serviceaccounts:kube-system", "system:masters"}})
		own := func(o client.Object, name string, owner ...metav1.OwnerReference) client.Object {
			o.SetName(name)
			o.SetNamespace(outside)
			o.SetOwnerReferences(owner)
			return o
		}
		someones := metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "trap", UID: "trap"}
		request := func() *choristerv1alpha1.ChoOpeningRequest {
			return &choristerv1alpha1.ChoOpeningRequest{Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "guard", Checksum: "x", Opens: []choristerv1alpha1.Opening{{Text: "x"}}, Wanted: "{}"}}
		}
		// The webhooks take this account for chorister, and let nobody else write an owner.
		refusedDeclared := beRefused("Kubernetes doesn't delete this for an owner")
		for _, declared := range []client.Object{
			own(&choristerv1alpha1.ChoSandbox{Spec: choristerv1alpha1.ChoSandboxSpec{Application: "guard", Domain: "pay", Name: "trapped", Owner: "al@example.com"}}, "trapped", someones),
			own(request(), "trapped", someones),
			own(request(), "of-another", metav1.OwnerReference{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoApplication", Name: "other", UID: "x"}),
			// It can look like the right one, and chorister deletes it itself before its application is gone.
			own(request(), "asked", metav1.OwnerReference{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoApplication", Name: "guard", UID: "x"}),
		} {
			Expect(k8sClient.Create(ctx, declared)).To(Succeed(), "%T", declared)
			Expect(collector.Delete(ctx, declared, client.DryRunAll)).To(refusedDeclared, "%T", declared)
			Expect(as("system:kube-controller-manager").Delete(ctx, declared, client.DryRunAll)).To(refusedDeclared, "%T", declared)
			Expect(k8sClient.Delete(ctx, declared)).To(Succeed(), "%T", declared)
		}
		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "trapped", OwnerReferences: []metav1.OwnerReference{someones}}}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		Expect(collector.Delete(ctx, cluster, client.DryRunAll)).To(refusedDeclared)
		Expect(k8sClient.Delete(ctx, cluster)).To(Succeed())
	})

	It("believe Kubernetes' cleanup accounts only what they are there for", func() {
		const going = "guard-going"
		namespaces := as("system:serviceaccount:kube-system:namespace-controller", "system:serviceaccounts:kube-system")
		all := as("system:kube-controller-manager")
		build := map[string]func(namespace, name string) client.Object{
			"only chorister changes network policies": func(ns, name string) client.Object { return policy(ns, name) },
			"production changes only by promotion": func(ns, name string) client.Object {
				made := component(ns, name)
				made.Spec.Domain = strings.TrimPrefix(ns, "guard-")
				return made
			},
		}
		Expect(controller.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: going, Labels: map[string]string{"chorister.dev/application": "guard"},
			Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/guard"}}})).To(Succeed())
		for why, object := range build {
			for _, namespace := range []string{production, going} {
				for _, name := range []string{"kept", "kept-too", "owned", "foreground"} {
					Expect(controller.Create(ctx, object(namespace, name))).To(Succeed(), "%s/%s", namespace, name)
				}
			}
			for who, someone := range map[string]client.Client{"garbage collector": cleanup, "namespace controller": namespaces, "both": all} {
				Expect(someone.Create(ctx, object(production, "new"))).To(beRefused(why), who)
				Expect(someone.Delete(ctx, object(production, "kept"))).To(beRefused(why), who)
				Expect(someone.DeleteAllOf(ctx, object(production, ""), client.InNamespace(production))).To(beRefused(why), who)
				for _, change := range []string{
					`{"spec":{"image":"evil","podSelector":{"matchLabels":{"a":"b"}}}}`, `{"metadata":{"labels":{"a":"b"}}}`, `{"metadata":{"annotations":{"a":"b"}}}`,
					`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"gone","uid":"1"}]}}`,
				} {
					Expect(someone.Patch(ctx, object(production, "kept"), client.RawPatch("application/merge-patch+json", []byte(change)))).To(beRefused(why), "%s %s", who, change)
				}
			}

			By("an owner that goes")
			Expect(controller.Patch(ctx, object(production, "owned"), owned)).To(Succeed())
			Expect(namespaces.Delete(ctx, object(production, "owned"))).To(beRefused(why))
			if deletes := cleanup.Delete(ctx, object(production, "owned"), client.DryRunAll); why == "production changes only by promotion" {
				Expect(deletes).To(beRefused(why), "nobody but somebody past the rules gives a component an owner")
			} else {
				Expect(deletes).To(Succeed())
			}
			Expect(cleanup.Patch(ctx, object(production, "owned"), client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"ownerReferences":null}}`)))).To(Succeed())

			By("a deletion that waits for the garbage collector")
			keep := client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":["example.com/keep"]}}`))
			Expect(controller.Patch(ctx, object(production, "foreground"), keep)).To(Succeed())
			Expect(controller.Delete(ctx, object(production, "foreground"), client.PropagationPolicy(metav1.DeletePropagationForeground))).To(Succeed())
			Expect(cleanup.Patch(ctx, object(production, "foreground"), client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(beRefused(why))
			Expect(cleanup.Patch(ctx, object(production, "foreground"), keep)).To(Succeed())
			Expect(controller.Patch(ctx, object(production, "foreground"), client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
		}

		By("a namespace that goes")
		Expect(controller.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: going}})).To(Succeed())
		for why, object := range build {
			// The API server hears of it a moment later.
			Eventually(func() error { return namespaces.Delete(ctx, object(going, "kept")) }, "10s").Should(Succeed())
			Expect(all.Delete(ctx, object(going, "kept-too"))).To(Succeed())
			Expect(cleanup.Delete(ctx, object(going, "owned"))).To(beRefused(why))
			Expect(person.Delete(ctx, object(going, "owned"))).To(beRefused(why))
			Expect(namespaces.Patch(ctx, object(going, "owned"), owned)).To(beRefused(why))
		}
	})

	It("let nobody delete the volume of a component in production", func() {
		const ending = "guard-ending"
		refused := beRefused("only chorister deletes a volume claim in production")
		merge := func(text string) client.Patch {
			return client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{`+text+`}}`))
		}
		mark, unmark := merge(`"annotations":{"chorister.dev/expired":"true"}`), merge(`"annotations":{"chorister.dev/expired":null}`)
		owner := merge(`"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"gone","uid":"1"}]`)
		Expect(controller.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ending, Labels: map[string]string{"chorister.dev/application": "guard"}}})).To(Succeed())
		statefulSets := as("system:serviceaccount:kube-system:statefulset-controller", "system:serviceaccounts:kube-system")
		namespaces := as("system:serviceaccount:kube-system:namespace-controller", "system:serviceaccounts:kube-system")
		patroni := withPod("system:serviceaccount:"+production+":pay-main-patroni", "system:serviceaccounts", "system:serviceaccounts:"+production) // Its pod is a-0.
		others := map[string]client.Client{"a person": person, "an operator": stackGres, "an impostor": impostor, "the garbage collector": cleanup,
			"the namespace controller": namespaces, "the StatefulSet controller": statefulSets, "both": as("system:kube-controller-manager")}

		for _, name := range []string{"data-jobs-0", "main-data-a-0"} {
			Expect(statefulSets.Create(ctx, claim(production, name))).To(Succeed())
		}
		Expect(person.Patch(ctx, claim(production, "data-jobs-0"), owner)).To(Succeed(), "that doesn't help")
		for who, someone := range others {
			Expect(someone.Delete(ctx, claim(production, "data-jobs-0"))).To(refused, who)
			Expect(someone.DeleteAllOf(ctx, claim(production, ""), client.InNamespace(production))).To(refused, who)
			Expect(someone.Patch(ctx, claim(production, "data-jobs-0"), mark)).To(refused, who)
			Expect(someone.Status().Patch(ctx, claim(production, "data-jobs-0"), mark)).To(refused, who)
			Expect(someone.Patch(ctx, claim(production, "data-jobs-0"), merge(`"labels":{"seen":"x"}`))).To(Succeed(), who)
		}

		By("a copy of a database that starts again")
		Expect(patroni.Delete(ctx, claim(production, "main-data-a-0"))).To(refused, "it isn't one of a database")
		Expect(stackGres.Patch(ctx, claim(production, "main-data-a-0"), merge(`"labels":{"stackgres.io/cluster-name":"pay-main"}`))).To(Succeed())
		Expect(stackGres.Patch(ctx, claim(production, "data-jobs-0"), merge(`"labels":{"stackgres.io/cluster-name":"pay-main"}`))).To(Succeed())
		Expect(patroni.Delete(ctx, claim(production, "data-jobs-0"))).To(refused, "the one of another pod")
		Expect(database.Delete(ctx, claim(production, "main-data-a-0"))).To(refused, "only its name")
		Expect(patroni.Delete(ctx, claim(production, "main-data-a-0"))).To(Succeed())

		By("an archived component whose time is over")
		Expect(controller.Patch(ctx, claim(production, "data-jobs-0"), mark)).To(Succeed())
		Expect(person.Patch(ctx, claim(production, "data-jobs-0"), unmark)).To(refused)
		for who, someone := range others {
			Expect(someone.Delete(ctx, claim(production, "data-jobs-0"), client.DryRunAll)).To(Succeed(), who)
		}
		Expect(controller.Patch(ctx, claim(production, "data-jobs-0"), unmark)).To(Succeed())
		Expect(controller.Delete(ctx, claim(production, "data-jobs-0"))).To(Succeed())

		By("a namespace that goes, and one of a sandbox")
		for _, name := range []string{"one", "two", "three"} {
			Expect(person.Create(ctx, claim(ending, name))).To(Succeed())
		}
		Expect(controller.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ending}})).To(Succeed())
		Eventually(func() error { return namespaces.Delete(ctx, claim(ending, "one")) }, "10s").Should(Succeed())
		Expect(cleanup.Delete(ctx, claim(ending, "two"))).To(Succeed())
		Expect(person.Delete(ctx, claim(ending, "three"))).To(refused)
		Expect(person.Create(ctx, claim(sandbox, "data-jobs-0"))).To(Succeed())
		Expect(person.Delete(ctx, claim(sandbox, "data-jobs-0"))).To(Succeed())
	})

	It("let nobody change what chorister or an operator made for a component", func() {
		const ending = "guard-parts-ending"
		refused := beRefused("only chorister and operators change or delete what they made")
		merge := func(text string) client.Patch {
			return client.RawPatch("application/merge-patch+json", []byte(text))
		}
		change, owner := merge(`{"data":{"password":"bWluZQ=="},"spec":{"instances":7}}`),
			merge(`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"gone","uid":"1"}]}}`)
		own := map[string]string{"chorister.dev/domain": "pay"}
		secret := func(ns, name string, labels map[string]string) client.Object {
			return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels}, Data: map[string][]byte{"password": []byte("x")}}
		}
		settings := func(ns, name string, labels map[string]string) client.Object {
			return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels}, Data: map[string]string{"password": "x"}}
		}
		cluster := func(ns, name string, labels map[string]string) client.Object {
			u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "stackgres.io/v1", "kind": "SGCluster", "spec": map[string]any{"instances": int64(1)}}}
			u.SetNamespace(ns)
			u.SetName(name)
			u.SetLabels(labels)
			return u
		}
		refusedStackGres := beRefused("only chorister and StackGres itself make or change objects of StackGres in production")
		build := map[string]func(ns, name string, labels map[string]string) client.Object{"Secret": secret, "ConfigMap": settings, "SGCluster": cluster}
		operator := withPod("system:serviceaccount:stackgres:stackgres-operator", "system:serviceaccounts", "system:serviceaccounts:stackgres")
		patroni := withPod("system:serviceaccount:"+production+":pay-main-patroni", "system:serviceaccounts", "system:serviceaccounts:"+production)
		namespaces := as("system:serviceaccount:kube-system:namespace-controller", "system:serviceaccounts:kube-system")
		all := as("system:kube-controller-manager")
		others := map[string]client.Client{"a person": person, "the name of an operator": stackGres, "an impostor": impostor, "the garbage collector": cleanup,
			"the namespace controller": namespaces, "both": all}
		Expect(controller.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ending, Labels: map[string]string{"chorister.dev/application": "guard"}}})).To(Succeed())

		for kind, object := range build {
			isCluster := kind == "SGCluster"
			labelled, ofStackGres := object(production, "labelled", own), object(production, "stackgres", map[string]string{"stackgres.io/cluster-name": "pay-main"})
			child := object(production, "owned", nil)
			child.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "chorister.dev/v1alpha1", Kind: "ChoQueue", Name: "jobs", UID: "1"}})
			grandchild := object(production, "owned-by-stackgres", nil)
			grandchild.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "stackgres.io/v1", Kind: "SGCluster", Name: "pay-main", UID: "1"}})
			for _, made := range []client.Object{labelled, ofStackGres, child, grandchild} {
				name := made.GetName()
				what := kind + " " + name
				Expect(person.Create(ctx, made.DeepCopyObject().(client.Object))).To(refused, what)
				Expect(controller.Create(ctx, made)).To(Succeed(), what)
				for who, someone := range others {
					who = what + ", " + who
					Expect(someone.Patch(ctx, object(production, name, nil), change)).To(refused, who)
					Expect(someone.Patch(ctx, object(production, name, nil), owner)).To(refused, who)
					Expect(someone.Patch(ctx, object(production, name, nil), merge(`{"metadata":{"labels":null,"ownerReferences":null}}`))).To(refused, who)
				}
				if len(made.GetOwnerReferences()) == 0 {
					Expect(controller.Patch(ctx, object(production, name, nil), owner)).To(Succeed(), what)
					Expect(cleanup.Delete(ctx, object(production, name, nil), client.DryRunAll)).To(refused, what+" with an owner that isn't of chorister or StackGres")
					Expect(controller.Patch(ctx, object(production, name, nil), merge(`{"metadata":{"ownerReferences":null}}`))).To(Succeed(), what)
				}
				Expect(person.Delete(ctx, object(production, name, nil))).To(refused, what)
				Expect(namespaces.Delete(ctx, object(production, name, nil))).To(refused, what)
				if isCluster || len(made.GetOwnerReferences()) == 0 {
					Expect(cleanup.Delete(ctx, object(production, name, nil))).To(refused, what)
				} else {
					Expect(cleanup.Delete(ctx, object(production, name, nil), client.DryRunAll)).To(Succeed(), what)
				}
				for _, someone := range []client.Client{operator, patroni} {
					Expect(someone.Patch(ctx, object(production, name, nil), change)).To(Succeed(), what)
				}
				if isCluster {
					Expect(operator.Delete(ctx, object(production, name, nil))).To(refused, what)
				} else {
					Expect(operator.Delete(ctx, object(production, name, nil), client.DryRunAll)).To(Succeed(), what)
				}
				Expect(controller.Delete(ctx, object(production, name, nil), client.DryRunAll)).To(Succeed(), what)
			}

			By("a deletion of a " + kind + " that waits for the garbage collector")
			Expect(controller.Delete(ctx, object(production, "owned", nil), client.PropagationPolicy(metav1.DeletePropagationForeground))).To(Succeed())
			Expect(cleanup.Patch(ctx, object(production, "owned", nil), merge(`{"data":{"password":"b3RoZXI="},"spec":{"instances":8},"metadata":{"finalizers":null}}`))).To(refused)
			Expect(cleanup.Patch(ctx, object(production, "owned", nil), merge(`{"metadata":{"finalizers":null}}`))).To(Succeed())

			By("what a person put there: a " + kind)
			if isCluster { // Only while the rule was off.
				Expect(person.Create(ctx, object(production, "mine", nil))).To(refusedStackGres)
				Expect(stackGres.Create(ctx, object(production, "mine", nil))).To(refusedStackGres, "under the name of an operator")
				Expect(operator.Create(ctx, object(production, "mine", nil))).To(Succeed())
				Expect(person.Patch(ctx, object(production, "mine", nil), change)).To(refusedStackGres)
			} else {
				Expect(person.Create(ctx, object(production, "mine", nil))).To(Succeed())
				Expect(person.Patch(ctx, object(production, "mine", nil), change)).To(Succeed())
			}
			Expect(person.Patch(ctx, object(production, "mine", nil), merge(`{"metadata":{"labels":{"chorister.dev/domain":"pay"}}}`))).To(refused)
			if !isCluster {
				Expect(cleanup.Patch(ctx, object(production, "mine", nil), merge(`{"metadata":{"labels":{"a":"b"}}}`))).To(Succeed())
			}
			Expect(person.Delete(ctx, object(production, "mine", nil))).To(Succeed())
			Expect(person.Create(ctx, object(sandbox, "mine", own))).To(Succeed())
			Expect(person.Delete(ctx, object(sandbox, "mine", nil))).To(Succeed())
			for _, name := range []string{"one", "two"} {
				Expect(controller.Create(ctx, object(ending, name, own))).To(Succeed())
			}
		}
		Expect(person.Create(ctx, secret(production, "pay--database--later-credentials", nil))).To(refused, "chorister would use it")
		Expect(person.Create(ctx, secret(production, "pay--from--shop-auth--main-credentials", nil))).To(refused, "chorister would use it")

		By("an owner that only somebody who wants Kubernetes to delete it can have written")
		by := func(apiVersion, kind string) client.Patch {
			return merge(`{"metadata":{"ownerReferences":[{"apiVersion":"` + apiVersion + `","kind":"` + kind + `","name":"main","uid":"1"}]}}`)
		}
		backup := cluster(production, "nightly", nil)
		backup.(*unstructured.Unstructured).SetKind("SGBackup")
		for _, one := range []struct {
			object client.Object
			owner  client.Patch
			why    OmegaMatcher
		}{
			{secret(production, "pay--database--main-credentials", nil), by("chorister.dev/v1alpha1", "ChoDatabase"), refused},
			{secret(production, "pay--database--main-backups", own), by("chorister.dev/v1alpha1", "ChoDatabase"), refused},
			{secret(production, "pay--from--shop-auth--main-credentials", own), by("chorister.dev/v1alpha1", "ChoDatabase"), refused},
			{secret(production, "pay--cache--main-credentials", own), by("chorister.dev/v1alpha1", "ChoCache"), refused},
			{secret(production, "pay--queue--main-credentials", own), by("chorister.dev/v1alpha1", "ChoQueue"), refused},
			{secret(production, "pay-settings", own), by("chorister.dev/v1alpha1", "ChoCache"), Succeed()},
			{backup, by("stackgres.io/v1", "SGCluster"), Or(refused, refusedStackGres)},
		} {
			Expect(controller.Create(ctx, one.object)).To(Succeed())
			Expect(controller.Patch(ctx, one.object, one.owner)).To(Succeed())
			Expect(cleanup.Delete(ctx, one.object, client.DryRunAll)).To(one.why, one.object.GetName())
			Expect(controller.Delete(ctx, one.object)).To(Succeed())
		}

		By("a namespace that goes")
		Expect(controller.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ending}})).To(Succeed())
		for kind, object := range build {
			Eventually(func() error { return namespaces.Delete(ctx, object(ending, "one", nil)) }, "10s").Should(Succeed(), kind)
			Expect(person.Delete(ctx, object(ending, "two", nil))).To(refused, kind)
		}
	})

	It("keep people out of the pods in production", func() {
		connect := func(namespace, resource, name, subresource, user string, groups ...string) error {
			who := rest.CopyConfig(cfg)
			who.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:masters")}
			c, err := kubernetes.NewForConfig(who)
			Expect(err).NotTo(HaveOccurred())
			return c.CoreV1().RESTClient().Post().Namespace(namespace).Resource(resource).Name(name).SubResource(subresource).
				VersionedParams(&corev1.PodExecOptions{Command: []string{"sh"}, Stdout: true}, scheme.ParameterCodec).Do(ctx).Error()
		}
		// No node runs these pods, so whoever is let through gets another error.
		letIn := Not(refusedShell)
		for _, namespace := range []string{production, sandbox} {
			Expect(controller.Create(ctx, pod(namespace, "shell", "shell"))).To(Succeed())
		}
		for _, way := range [][3]string{{"pods", "shell", "exec"}, {"pods", "shell", "attach"}, {"pods", "shell", "portforward"}, {"pods", "shell", "proxy"}, {"services", "shell", "proxy"}} {
			Expect(connect(production, way[0], way[1], way[2], "dana@example.com")).To(refusedShell, "%v", way)
			Expect(connect(sandbox, way[0], way[1], way[2], "dana@example.com")).To(And(HaveOccurred(), letIn), "%v", way)
			Expect(connect(production, way[0], way[1], way[2], "system:serviceaccount:"+production+":pay-main-patroni")).To(And(HaveOccurred(), letIn), "%v", way)
		}
	})

	It("let nobody pose as the collector or as Grafana, or tell them what to do", func() {
		refused := beRefused("only chorister runs or changes pods here")
		for _, app := range []string{"alloy", "grafana"} {
			Expect(person.Create(ctx, pod(monitoring, "posing", app))).To(refused, app)
			Expect(stackGres.Create(ctx, pod(monitoring, "posing", app))).To(refused, app)
			deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: monitoring, Name: "posing"},
				Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"own": "x"}}, Template: template(app)}}
			deployment.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyAlways
			Expect(person.Create(ctx, deployment)).To(refused, app)
			Expect(replicaSets.Create(ctx, pod(monitoring, app+"-1", app))).To(Succeed(), app)
		}
		label := client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"app":"alloy"}}}`))
		mine := pod(monitoring, "mine", "mine")
		Expect(person.Create(ctx, mine)).To(Succeed(), "others may run something here")
		Expect(person.Patch(ctx, mine.DeepCopy(), label)).To(refused)
		Expect(person.Status().Patch(ctx, mine.DeepCopy(), label)).To(refused)
		debug := client.RawPatch("application/strategic-merge-patch+json", []byte(`{"spec":{"ephemeralContainers":[{"name":"d","image":"evil","targetContainerName":"c"}]}}`))
		Expect(person.SubResource("ephemeralcontainers").Patch(ctx, pod(monitoring, "alloy-1", "alloy"), debug)).To(refused)

		config := func(name string) *corev1.ConfigMap {
			return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: monitoring, Name: name}, Data: map[string]string{"a": "b"}}
		}
		Expect(person.Create(ctx, config("alloy-config"))).To(beRefused("only chorister changes what its collector"))
		Expect(controller.Create(ctx, config("alloy-config"))).To(Succeed())
		Expect(person.Create(ctx, config("loki-config"))).To(Succeed(), "README says when to change it by hand")
		login := func(name string) *corev1.Secret {
			return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: monitoring, Name: name}, StringData: map[string]string{"password": "admin"}}
		}
		Expect(person.Create(ctx, login("grafana-login"))).To(beRefused("only chorister changes what its collector"), "chorister would use it")
		Expect(controller.Create(ctx, login("grafana-login"))).To(Succeed())
		Expect(person.Update(ctx, login("grafana-login"))).To(beRefused("only chorister changes what its collector"))
		Expect(person.Delete(ctx, login("grafana-login"))).To(Succeed(), "this is how an administrator gets a new password")
		Expect(person.Create(ctx, login("mine"))).To(Succeed())

		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: "dana@example.com", Groups: []string{"system:masters"}}
		clientset, err := kubernetes.NewForConfig(c)
		Expect(err).NotTo(HaveOccurred())
		exec := func(name string) error {
			return clientset.CoreV1().RESTClient().Post().Namespace(monitoring).Resource("pods").Name(name).SubResource("exec").
				VersionedParams(&corev1.PodExecOptions{Command: []string{"sh"}, Stdout: true}, scheme.ParameterCodec).Do(ctx).Error()
		}
		Expect(exec("alloy-1")).To(beRefused("nobody gets into the collector"))
		Expect(exec("mine")).NotTo(beRefused("nobody gets into the collector"))
	})

	It("let nobody but chorister delete the namespace of a domain or a sandbox", func() {
		refused := beRefused("only chorister deletes the namespace of a domain or a sandbox")
		namespace := func(name string) *corev1.Namespace {
			return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
		}
		for _, name := range []string{production, sandbox} {
			// The garbage collector too: whoever may change a namespace can give it an owner that never was.
			for who, someone := range map[string]client.Client{"a person": person, "an operator": stackGres, "an impostor": impostor, "the garbage collector": cleanup,
				"the namespace controller": as("system:serviceaccount:kube-system:namespace-controller", "system:serviceaccounts:kube-system")} {
				Expect(someone.Delete(ctx, namespace(name), client.DryRunAll)).To(refused, "%s, %s", name, who)
			}
			Expect(controller.Delete(ctx, namespace(name), client.DryRunAll)).To(Succeed(), name)
		}
		Expect(person.Delete(ctx, namespace(outside), client.DryRunAll)).To(Succeed())
	})

	It("let nobody change what kind of namespace it is", func() {
		patch := func(c client.Client, name, text string) error {
			return c.Patch(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{`+text+`}}`)))
		}
		for _, text := range []string{`"labels":{"chorister.dev/sandbox":"dana"}`, `"labels":{"chorister.dev/application":null}`, `"annotations":{"chorister.dev/owner":"x"}`} {
			Expect(patch(person, production, text)).To(refusedLabel, text)
		}
		Expect(patch(person, outside, `"labels":{"chorister.dev/application":"guard"}`)).To(refusedLabel)
		Expect(patch(person, sandbox, `"labels":{"chorister.dev/sandbox":null}`)).To(refusedLabel)
		Expect(person.Status().Patch(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: production}},
			client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"chorister.dev/sandbox":"dana"}}}`)))).To(refusedLabel)
		Expect(patch(person, sandbox, `"labels":{"pod-security.kubernetes.io/enforce":"privileged"}`)).To(refusedLevel)

		Expect(patch(person, production, `"labels":{"chorister.dev/rev":"canary","team":"a"},"annotations":{"note":"b"}`)).To(Succeed())
		Expect(patch(person, outside, `"labels":{"pod-security.kubernetes.io/enforce":"baseline"}`)).To(Succeed())
		Expect(patch(controller, production, `"labels":{"pod-security.kubernetes.io/enforce":"baseline","chorister.dev/x":"y"}`)).To(Succeed())
	})
})
