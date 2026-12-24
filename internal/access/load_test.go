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
package access

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Policies that nobody enforces close nothing, so "closed" needs proof that somebody does.
func TestLoadChecksThatPoliciesCount(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}}}}
	good := map[string]string{"enable-policy": "default", "enable-k8s-networkpolicy": "true", "kube-proxy-replacement": "true"}
	with := func(key, value string) map[string]string {
		settings := map[string]string{key: value}
		for k, v := range good {
			if k != key {
				settings[k] = v
			}
		}
		return settings
	}
	for _, c := range []struct {
		name                   string
		settings               map[string]string // of Cilium, nil without the ConfigMap
		noAgent, unknownPod    bool
		unchecked, notEnforced string
	}{
		{name: "all is well", settings: good},
		{name: "turned off", settings: with("enable-policy", "never"), notEnforced: "enable-policy: never"},
		{name: "only logs", settings: with("policy-audit-mode", "true"), notEnforced: "policy-audit-mode: true"},
		{name: "ignores one kind", settings: with("enable-k8s-networkpolicy", "false"), notEnforced: "enable-k8s-networkpolicy: false"},
		{name: "settings are gone", unchecked: "cilium-config can't be read"},
		{name: "a node without an agent", settings: good, noAgent: true, unchecked: "no agent of Cilium is ready there: n1"},
		{name: "a pod from before Cilium", settings: good, unknownPod: true, unchecked: "pod shop-web/api, because Cilium doesn't know it"},
		{name: "ports on the nodes with kube-proxy", settings: with("kube-proxy-replacement", "false"), unchecked: "service shop-web/api"},
	} {
		t.Run(c.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, choristerv1alpha1.AddToScheme} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			for _, kind := range []string{kindCiliumPolicy, kindCiliumClusterPolicy, "CiliumEndpoint"} {
				scheme.AddKnownTypeWithName(ciliumKind(kind), &unstructured.Unstructured{})
				scheme.AddKnownTypeWithName(ciliumKind(kind+"List"), &unstructured.UnstructuredList{})
			}
			objects := []client.Object{app,
				&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-web", Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}}},
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop-web"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop-web"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort}},
			}
			agent := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "cilium-x", Namespace: "kube-system", Labels: map[string]string{"k8s-app": "cilium"}},
				Spec:   corev1.PodSpec{HostNetwork: true, NodeName: "n1"},
				Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}
			if c.noAgent {
				agent.Spec.NodeName = "n2"
			}
			objects = append(objects, agent)
			if c.settings != nil {
				objects = append(objects, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cilium-config", Namespace: "kube-system"}, Data: c.settings})
			}
			if !c.unknownPod {
				endpoint := &unstructured.Unstructured{}
				endpoint.SetGroupVersionKind(ciliumKind("CiliumEndpoint"))
				endpoint.SetNamespace("shop-web")
				endpoint.SetName("api")
				objects = append(objects, endpoint)
			}
			in, err := Load(context.Background(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(), app)
			if err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct{ got, want string }{{strings.Join(in.Unchecked, "\n"), c.unchecked}, {in.NotEnforced, c.notEnforced}} {
				if (check.got == "") != (check.want == "") || !strings.Contains(check.got, check.want) {
					t.Errorf("got %q, want %q", check.got, check.want)
				}
			}
		})
	}
}
