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
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("What chorister makes for components", func() {
	It("isn't taken for altered because of what the API server fills in", func() {
		ctx := context.Background()
		const namespace = "as-written"
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		compute := func(name string, spec choristerv1alpha1.ChoComputeSpec) client.Object {
			spec.Application, spec.Domain, spec.Image = "shop", "web", "busybox:1.36"
			spec.Env = []corev1.EnvVar{{Name: "A", Value: "1"}, {Name: "HOST", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}}}
			spec.Resources = &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1000m")}}
			return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Spec: spec}
		}
		base := map[string]reconcile.Reconciler{
			"ChoCompute": &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()},
			"ChoCache":   &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()},
			"ChoQueue":   &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()},
			"ChoStorage": &ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()},
		}
		named := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: namespace} }
		components := []client.Object{
			compute("web", choristerv1alpha1.ChoComputeSpec{Port: ptr.To(int32(8080)), Autoscaling: &choristerv1alpha1.AutoscalingSpec{MinReplicas: 2, MaxReplicas: 4, TargetCPUPercent: ptr.To(int32(70))}}),
			compute("once", choristerv1alpha1.ChoComputeSpec{Variant: "job"}),
			compute("nightly", choristerv1alpha1.ChoComputeSpec{Variant: "cronjob", Schedule: "0 1 * * *"}),
			&choristerv1alpha1.ChoCache{ObjectMeta: named("plain"), Spec: choristerv1alpha1.ChoCacheSpec{Application: "shop", Domain: "web", Size: "small"}},
			&choristerv1alpha1.ChoCache{ObjectMeta: named("kept"), Spec: choristerv1alpha1.ChoCacheSpec{Application: "shop", Domain: "web", Size: "small",
				Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}}},
			&choristerv1alpha1.ChoQueue{ObjectMeta: named("jobs"), Spec: choristerv1alpha1.ChoQueueSpec{Application: "shop", Domain: "web", Type: "nats", Size: "small",
				JetStream: &choristerv1alpha1.JetStreamConfig{MaxBytes: "1Gi"}}},
			&choristerv1alpha1.ChoStorage{ObjectMeta: named("files"), Spec: choristerv1alpha1.ChoStorageSpec{Application: "shop", Domain: "web", Variant: "block", Size: ptr.To(resource.MustParse("1Gi"))}},
		}
		versions := func() map[string]string {
			all := map[string]string{}
			for _, list := range []client.ObjectList{&appsv1.DeploymentList{}, &appsv1.StatefulSetList{}, &batchv1.JobList{}, &batchv1.CronJobList{}, &corev1.ServiceList{},
				&corev1.ConfigMapList{}, &corev1.PersistentVolumeClaimList{}, &autoscalingv2.HorizontalPodAutoscalerList{}, &policyv1.PodDisruptionBudgetList{}} {
				Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
				Expect(meta.EachListItem(list, func(o runtime.Object) error {
					all[reflect.TypeOf(o).Elem().Name()+" "+o.(client.Object).GetName()] = o.(client.Object).GetResourceVersion()
					return nil
				})).To(Succeed())
			}
			return all
		}
		look := func(component client.Object) {
			GinkgoHelper()
			_, err := base[reflect.TypeOf(component).Elem().Name()].Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(component)})
			Expect(err).NotTo(HaveOccurred())
		}
		for _, component := range components {
			Expect(k8sClient.Create(ctx, component)).To(Succeed())
			look(component)
		}
		before := versions()
		Expect(len(before)).To(BeNumerically(">=", 13))
		for _, component := range components {
			look(component)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(component), component)).To(Succeed())
			Expect(*alteredIn(component)).To(BeEmpty(), component.GetName())
		}
		Expect(versions()).To(Equal(before), "Nothing may be written when nothing changed")
	})
})

func TestAlteredFields(t *testing.T) {
	declared := func() *appsv1.Deployment {
		return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}}, Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2)),
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}}, Spec: corev1.PodSpec{
				SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(true)},
				Containers: []corev1.Container{{Name: "web", Image: "web:1", Command: []string{"run"}, Env: []corev1.EnvVar{{Name: "A", Value: "1"}, {Name: "B", Value: "$(A)"}},
					Ports:     []corev1.ContainerPort{{ContainerPort: 80}},
					Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1000m")}}}}}}}}
	}
	const pod, web = "spec.template.spec.", "spec.template.spec.containers[web]."
	for want, change := range map[string]func(d *appsv1.Deployment, p *corev1.PodSpec, c *corev1.Container){
		web + "image":   func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) { c.Image = "evil:1" },
		web + "command": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) { c.Command = []string{"steal"} },
		web + "args":    func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) { c.Args = []string{"x"} },
		web + "env[AGENT]": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) {
			c.Env = append(c.Env, corev1.EnvVar{Name: "AGENT", Value: "on"})
		},
		web + "env[A].value": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) { c.Env[0].Value = "2" },
		web + "env": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) {
			c.Env[0], c.Env[1] = c.Env[1], c.Env[0]
		},
		web + "envFrom": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) {
			c.EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{}}}
		},
		web + "ports": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) { c.Ports = nil },
		web + "volumeMounts[x]": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) {
			c.VolumeMounts = []corev1.VolumeMount{{Name: "x"}}
		},
		web + "securityContext": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) {
			c.SecurityContext = &corev1.SecurityContext{RunAsUser: ptr.To(int64(0))}
		},
		web + "resources.limits.cpu": func(_ *appsv1.Deployment, _ *corev1.PodSpec, c *corev1.Container) {
			c.Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2")}
		},
		pod + "securityContext.runAsUser": func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) {
			p.SecurityContext.RunAsUser = ptr.To(int64(0))
		},
		pod + "securityContext.runAsNonRoot": func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) {
			p.SecurityContext.RunAsNonRoot = ptr.To(false)
		},
		pod + "serviceAccountName": func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) { p.ServiceAccountName = "admin" },
		pod + "hostNetwork":        func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) { p.HostNetwork = true },
		pod + "hostPID":            func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) { p.HostPID = true },
		pod + "nodeName":           func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) { p.NodeName = "n" },
		pod + "runtimeClassName":   func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) { p.RuntimeClassName = ptr.To("x") },
		pod + "volumes[x]": func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) {
			p.Volumes = []corev1.Volume{{Name: "x"}}
		},
		pod + "initContainers[x]": func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) {
			p.InitContainers = []corev1.Container{{Name: "x"}}
		},
		pod + "containers[x]": func(_ *appsv1.Deployment, p *corev1.PodSpec, _ *corev1.Container) {
			p.Containers = append(p.Containers, corev1.Container{Name: "x"})
		},
		"spec.replicas":        func(d *appsv1.Deployment, _ *corev1.PodSpec, _ *corev1.Container) { d.Spec.Replicas = ptr.To(int32(0)) },
		"spec.paused":          func(d *appsv1.Deployment, _ *corev1.PodSpec, _ *corev1.Container) { d.Spec.Paused = true },
		"metadata.labels[app]": func(d *appsv1.Deployment, _ *corev1.PodSpec, _ *corev1.Container) { d.Labels = nil },
		"spec.template.metadata.labels[tier]": func(d *appsv1.Deployment, _ *corev1.PodSpec, _ *corev1.Container) {
			d.Spec.Template.Labels["tier"] = "db"
		},
		"spec.template.metadata.annotations": func(d *appsv1.Deployment, _ *corev1.PodSpec, _ *corev1.Container) {
			d.Spec.Template.Annotations = map[string]string{"k8s.v1.cni.cncf.io/networks": "other"}
		},
		"": func(d *appsv1.Deployment, p *corev1.PodSpec, c *corev1.Container) {
			d.Labels["team"] = "a"
			d.Spec.Template.Annotations = map[string]string{restartedAnnotation: "now"}
			p.DNSPolicy, p.RestartPolicy, c.ImagePullPolicy = corev1.DNSClusterFirst, corev1.RestartPolicyAlways, corev1.PullIfNotPresent
			c.Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}
		},
	} {
		there := declared()
		change(there, &there.Spec.Template.Spec, &there.Spec.Template.Spec.Containers[0])
		got, err := alteredFields(declared(), there)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" && len(got) > 0 || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestAlteredFieldsOfEmptySelectors(t *testing.T) {
	policy := func(kind schema.GroupVersionKind, rule map[string]any) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"ingress": []any{rule}}}}
		o.SetGroupVersionKind(kind)
		return o
	}
	pod := map[string]any{"matchLabels": map[string]any{"app": "web"}}
	kubernetes, cilium := schema.GroupVersionKind{Group: "networking.k8s.io", Version: "v1", Kind: "NetworkPolicy"}, clusterPolicyKind
	for name, c := range map[string]struct {
		kind           schema.GroupVersionKind
		declared, kept map[string]any
		altered        bool
	}{
		"the same": {kubernetes, map[string]any{"from": []any{map[string]any{"podSelector": pod}}}, map[string]any{"from": []any{map[string]any{"podSelector": pod}}}, false},
		"from every namespace": {kubernetes, map[string]any{"from": []any{map[string]any{"podSelector": pod}}},
			map[string]any{"from": []any{map[string]any{"podSelector": pod, "namespaceSelector": map[string]any{}}}}, true},
		"no longer from every namespace": {kubernetes, map[string]any{"from": []any{map[string]any{"podSelector": pod, "namespaceSelector": map[string]any{}}}},
			map[string]any{"from": []any{map[string]any{"podSelector": pod}}}, true},
		"nobody became everybody":  {cilium, map[string]any{"fromEndpoints": []any{}}, map[string]any{}, true},
		"nobody is still nobody":   {cilium, map[string]any{"fromEndpoints": []any{}}, map[string]any{"fromEndpoints": []any{}}, false},
		"one became all endpoints": {cilium, map[string]any{"fromEndpoints": []any{pod}}, map[string]any{"fromEndpoints": []any{map[string]any{}}}, true},
	} {
		fields, err := alteredFields(policy(c.kind, c.declared), policy(c.kind, c.kept))
		if err != nil || len(fields) > 0 != c.altered {
			t.Errorf("%s: altered %v, %v", name, fields, err)
		}
	}
}
