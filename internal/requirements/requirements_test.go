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

package requirements

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
)

const (
	works, missing = choristerv1alpha1.RequirementWorks, choristerv1alpha1.RequirementMissing
	broken         = choristerv1alpha1.RequirementNotWorking
	unknown        = choristerv1alpha1.RequirementUnknown
)

func node(name string) client.Object { return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}} }

func podOnA(label, value string, ready corev1.ConditionStatus) client.Object {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: value, Labels: map[string]string{label: value}},
		Spec:       corev1.PodSpec{NodeName: "a", HostNetwork: true},
		Status:     corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}},
	}
}

func controllerOn(node, name string) client.Object {
	pod := podOnA("control-plane", "controller-manager", corev1.ConditionTrue).(*corev1.Pod)
	pod.Namespace, pod.Name, pod.Spec.NodeName = "cho-system", name, node
	return pod
}

func settings(data map[string]string) client.Object {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-config"}, Data: data}
}

// agentLogs says what the agents started with: the settings among the objects.
func agentLogs(objects []client.Object) *access.AgentLogs {
	return &access.AgentLogs{Read: func(context.Context, string, string, string) (string, error) {
		for _, o := range objects {
			if config, ok := o.(*corev1.ConfigMap); ok {
				var log strings.Builder
				log.WriteString("msg=\"Something\"\nmsg=\"  --enable-policy='default'\"\n")
				for key, value := range config.Data {
					_, _ = fmt.Fprintf(&log, "msg=\"  --%s='%s'\"\n", key, value)
				}
				return log.String() + "msg=\"Something\"\n", nil
			}
		}
		return "", fmt.Errorf("no log")
	}}
}

func class(name, controller, accepted string) client.Object {
	object := &unstructured.Unstructured{Object: map[string]any{
		"spec":   map[string]any{"controllerName": controller},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Accepted", "status": accepted}}},
	}}
	object.SetGroupVersionKind(schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "GatewayClass"})
	object.SetName(name)
	return object
}

func TestCheck(t *testing.T) {
	const cilium, stackgres, tetragon = "CiliumNetworkPolicy.v2.cilium.io", "SGCluster.v1.stackgres.io", "TracingPolicyNamespaced.v1alpha1.cilium.io"
	gateways := []string{"GatewayClass.v1.gateway.networking.k8s.io", "Gateway.v1.gateway.networking.k8s.io", "HTTPRoute.v1.gateway.networking.k8s.io"}
	agent := podOnA("k8s-app", "cilium", corev1.ConditionTrue)
	const ciliumNodes = "CiliumNode.v2.cilium.io"
	agentOn := func(name string) client.Object {
		pod := podOnA("k8s-app", "cilium", corev1.ConditionTrue).(*corev1.Pod)
		pod.Name, pod.Spec.NodeName, pod.Spec.HostNetwork = "cilium-"+name, name, true
		return pod
	}
	agentOnA := agentOn("a")
	ciliumNode := func(name string, key int64) client.Object {
		n := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"encryption": map[string]any{"key": key}}}}
		n.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNode"})
		n.SetName(name)
		return n
	}
	standard := settings(map[string]string{"enable-policy": "default", "enable-l7-proxy": "true"})
	storage := func(standard string) client.Object {
		return &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "disk", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": standard}}}
	}

	for name, tt := range map[string]struct {
		about   string
		kinds   []string
		objects []client.Object
		state   string
		says    string
	}{
		"no Cilium":                    {Cilium, nil, nil, missing, "isn't installed"},
		"Cilium":                       {Cilium, []string{cilium, "CiliumEndpoint.v2.cilium.io"}, []client.Object{agent, standard}, works, ""},
		"left over from Cilium":        {Cilium, []string{cilium}, []client.Object{standard}, broken, "isn't ready on any node"},
		"Cilium is starting":           {Cilium, []string{cilium}, []client.Object{podOnA("k8s-app", "cilium", corev1.ConditionFalse), standard}, broken, "isn't ready on any node"},
		"policies off":                 {Cilium, []string{cilium}, []client.Object{agent, settings(map[string]string{"enable-policy": "never"})}, broken, "enable-policy: never"},
		"policies only logged":         {Cilium, []string{cilium}, []client.Object{agent, settings(map[string]string{"policy-audit-mode": "true"})}, broken, "policy-audit-mode"},
		"no proxy for DNS":             {Cilium, []string{cilium}, []client.Object{agent, settings(map[string]string{"enable-l7-proxy": "false"})}, broken, "enable-l7-proxy"},
		"Cilium on one node of two":    {Cilium, []string{cilium}, []client.Object{agent, standard, node("b")}, unknown, "ready there: b"},
		"settings out of reach":        {Cilium, []string{cilium}, []client.Object{agent}, unknown, "log of its agent can't be read"},
		"nodes that encrypt":           {Encryption, []string{ciliumNodes}, []client.Object{agentOnA, ciliumNode("a", 255), node("b"), agentOn("b"), ciliumNode("b", 255)}, works, ""},
		"a node that doesn't encrypt":  {Encryption, []string{ciliumNodes}, []client.Object{agentOnA, ciliumNode("a", 255), node("b"), agentOn("b"), ciliumNode("b", 0)}, broken, "don't encrypt: b. Without it no promotion"},
		"a node that can't be asked":   {Encryption, []string{ciliumNodes}, []client.Object{agentOnA, ciliumNode("a", 255), node("b")}, unknown, "no CiliumNode"},
		"no StorageClass":              {StorageClass, nil, nil, missing, "Loki gets no disk"},
		"none is the default":          {StorageClass, nil, []client.Object{storage("false")}, missing, "Loki gets no disk"},
		"a default StorageClass":       {StorageClass, nil, []client.Object{storage("true")}, works, ""},
		"no Gateway API":               {Gateway, nil, nil, missing, "GatewayClass"},
		"Cilium without gateways":      {Gateway, gateways, nil, missing, `no GatewayClass "cilium"`},
		"somebody else's class":        {Gateway, gateways, []client.Object{class("cilium", "istio.io/x", "True")}, broken, "istio.io/x"},
		"Cilium's class, not accepted": {Gateway, gateways, []client.Object{class("cilium", ciliumGatewayController, "Unknown")}, broken, "hasn't accepted"},
		"Cilium's class":               {Gateway, gateways, []client.Object{class("cilium", ciliumGatewayController, "True")}, works, ""},
		"no StackGres":                 {StackGres, nil, nil, missing, "a ChoDatabase gets no database"},
		"StackGres is starting":        {StackGres, []string{stackgres}, []client.Object{podOnA("app", "stackgres-operator", corev1.ConditionFalse)}, broken, "no pod that is ready"},
		"StackGres, on one node":       {StackGres, []string{stackgres}, []client.Object{node("b"), podOnA("app", "stackgres-operator", corev1.ConditionTrue)}, works, ""},
		"Tetragon on one node of two":  {Tetragon, []string{tetragon}, []client.Object{node("b"), podOnA("app.kubernetes.io/name", "tetragon", corev1.ConditionTrue)}, broken, "1 of 2 nodes"},
		"both controllers on one of two machines": {Controllers, nil, []client.Object{node("b"), controllerOn("a", "x"), controllerOn("a", "y")}, broken,
			"only on the machine a, and there is another one for its second controller. If both pods are there, delete one: kubectl -n cho-system delete pod x. Without it a lost machine"},
		"a controller on each machine":          {Controllers, nil, []client.Object{node("b"), controllerOn("a", "x"), controllerOn("b", "y")}, works, ""},
		"two controllers, and only one machine": {Controllers, nil, []client.Object{controllerOn("a", "x"), controllerOn("a", "y")}, works, ""},
		"the other machine isn't for them": {Controllers, nil, []client.Object{&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "b"},
			Spec: corev1.NodeSpec{Taints: []corev1.Taint{{Key: "node-role.kubernetes.io/control-plane", Effect: corev1.TaintEffectNoSchedule}}}},
			controllerOn("a", "x"), controllerOn("a", "y")}, works, ""},
	} {
		t.Run(name, func(t *testing.T) {
			known := runtime.NewScheme() // The fake cluster adds kinds to it.
			if err := clientgoscheme.AddToScheme(known); err != nil {
				t.Fatal(err)
			}
			if err := choristerv1alpha1.AddToScheme(known); err != nil {
				t.Fatal(err)
			}
			mapper := meta.NewDefaultRESTMapper(nil)
			for kind := range known.AllKnownTypes() {
				mapper.Add(kind, meta.RESTScopeNamespace)
			}
			for _, kind := range tt.kinds {
				gvk, _ := schema.ParseKindArg(kind)
				mapper.Add(*gvk, meta.RESTScopeNamespace)
			}
			c := fake.NewClientBuilder().WithScheme(known).WithRESTMapper(mapper).WithObjects(append(tt.objects, node("a"))...).Build()
			found, err := Check(context.Background(), c, agentLogs(tt.objects), "")
			if err != nil {
				t.Fatal(err)
			}
			got := Find(found, tt.about)
			if got.State != tt.state || !strings.Contains(got.Message, tt.says) {
				t.Errorf("got %s %q, want %s with %q", got.State, got.Message, tt.state, tt.says)
			}
			if hasCommands := len(got.Commands) > 0; hasCommands != (tt.state == missing || tt.state == broken) {
				t.Errorf("%s has the commands %q", got.State, got.Commands)
			}
			if got.Required != (tt.about == Cilium) {
				t.Errorf("required: %v", got.Required)
			}
		})
	}
}
