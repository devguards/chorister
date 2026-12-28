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

package encryption

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// ciliumNode is what an agent writes, as seen with Cilium 1.18 and 1.15 on Kind.
func ciliumNode(name, publicKey string, key int64) client.Object {
	n := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"encryption": map[string]any{}}}}
	n.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNode"})
	n.SetName(name)
	if publicKey != "" {
		n.SetAnnotations(map[string]string{wireguardKey: publicKey})
	}
	if key != 0 {
		n.Object["spec"] = map[string]any{"encryption": map[string]any{"key": key}}
	}
	return n
}

func agent(node string, hostNetwork bool, ready corev1.ConditionStatus) client.Object {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium-" + node, Namespace: "kube-system", Labels: map[string]string{"k8s-app": "cilium"}},
		Spec:       corev1.PodSpec{NodeName: node, HostNetwork: hostNetwork},
		Status:     corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}},
	}
}

func node(name string) client.Object {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func config(wireguard string) client.Object {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cilium-config", Namespace: "kube-system"},
		Data: map[string]string{"enable-wireguard": wireguard}}
}

func TestInTransit(t *testing.T) {
	const wireguard = int64(255)
	a := []client.Object{node("a"), agent("a", true, corev1.ConditionTrue), ciliumNode("a", "keyA", wireguard)}
	for name, tt := range map[string]struct {
		b      []client.Object
		status metav1.ConditionStatus
		detail string
	}{
		"WireGuard on every node":      {[]client.Object{node("b"), agent("b", true, "True"), ciliumNode("b", "keyB", wireguard)}, metav1.ConditionTrue, "a (WireGuard), b (WireGuard)"},
		"one of them with IPsec":       {[]client.Object{node("b"), agent("b", true, "True"), ciliumNode("b", "", 3)}, metav1.ConditionUnknown, "may not encrypt to each other: a (WireGuard), b (IPsec)"},
		"off on one node":              {[]client.Object{node("b"), agent("b", true, "True"), ciliumNode("b", "", 0)}, metav1.ConditionFalse, "don't encrypt: b"},
		"switched on, but not running": {[]client.Object{node("b"), agent("b", true, "False"), ciliumNode("b", "keyB", wireguard), config("true")}, metav1.ConditionUnknown, "b (its Cilium agent isn't ready)"},
		"no agent":                     {[]client.Object{node("b"), ciliumNode("b", "keyB", wireguard)}, metav1.ConditionUnknown, "b (its Cilium agent isn't ready)"},
		"somebody's own pod":           {[]client.Object{node("b"), agent("b", false, "True"), ciliumNode("b", "keyB", wireguard)}, metav1.ConditionUnknown, "b (its Cilium agent isn't ready)"},
		"a node without Cilium":        {[]client.Object{node("b")}, metav1.ConditionUnknown, "b (no CiliumNode)"},
		"out of node encryption":       {[]client.Object{node("b"), agent("b", true, "True"), ciliumNode("b", "keyB", 0), config("true")}, metav1.ConditionTrue, "b (WireGuard)"},
		"a key left over":              {[]client.Object{node("b"), agent("b", true, "True"), ciliumNode("b", "keyB", 0), config("false")}, metav1.ConditionFalse, "don't encrypt: b"},
		"a key and no setting":         {[]client.Object{node("b"), agent("b", true, "True"), ciliumNode("b", "keyB", 0)}, metav1.ConditionUnknown, "not found"},
	} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme()).WithObjects(append(tt.b, a...)...).Build()
			if got := InTransit(context.Background(), c); got.Status != tt.status || !strings.Contains(got.Detail, tt.detail) {
				t.Errorf("got %s %q, want %s with %q", got.Status, got.Detail, tt.status, tt.detail)
			}
		})
	}
}

// TestInTransitOneNode verifies that a cluster with one node isn't called encrypted, and stops nothing: nothing
// goes from node to node there. With a second node that is over.
func TestInTransitOneNode(t *testing.T) {
	off := []client.Object{node("a"), agent("a", true, "True"), ciliumNode("a", "", 0)}
	for name, tt := range map[string]struct {
		objects []client.Object
		status  metav1.ConditionStatus
		one     bool
		detail  string
	}{
		"off":            {off, metav1.ConditionTrue, true, "one node"},
		"its agent away": {off[:1], metav1.ConditionTrue, true, "one node"},
		"on":             {[]client.Object{node("a"), agent("a", true, "True"), ciliumNode("a", "keyA", 255)}, metav1.ConditionTrue, false, "a (WireGuard)"},
		"IPsec on both":  {[]client.Object{node("a"), agent("a", true, "True"), ciliumNode("a", "", 3), node("b"), agent("b", true, "True"), ciliumNode("b", "", 3)}, metav1.ConditionTrue, false, "a (IPsec), b (IPsec)"},
		"a second node":  {append([]client.Object{node("b")}, off...), metav1.ConditionFalse, false, "don't encrypt: a"},
	} {
		c := fake.NewClientBuilder().WithScheme(scheme()).WithObjects(tt.objects...).Build()
		if got := InTransit(context.Background(), c); got.Status != tt.status || got.OneNode != tt.one || !strings.Contains(got.Detail, tt.detail) {
			t.Errorf("%s: got %+v, want %s, one node %t, %q", name, got, tt.status, tt.one, tt.detail)
		}
	}
}

// TestInTransitCannotRead verifies that an error is never taken for an answer.
func TestInTransitCannotRead(t *testing.T) {
	for kind, err := range map[string]error{
		"CiliumNodeList": fmt.Errorf("access denied"),
		"NodeList":       fmt.Errorf("access denied"),
		"PodList":        fmt.Errorf("access denied"),
		"no Cilium":      &meta.NoKindMatchError{},
	} {
		c := fake.NewClientBuilder().WithScheme(scheme()).
			WithObjects(node("a"), agent("a", true, "True"), ciliumNode("a", "keyA", 255)).
			WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				gvk, _ := c.GroupVersionKindFor(list)
				if gvk.Kind == kind || kind == "no Cilium" && gvk.Group == "cilium.io" {
					return err
				}
				return c.List(ctx, list, opts...)
			}}).Build()
		if got := InTransit(context.Background(), c); got.Status != metav1.ConditionUnknown {
			t.Errorf("%s: got %s %q, want Unknown", kind, got.Status, got.Detail)
		}
	}
}

func scheme() *runtime.Scheme {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	return s
}
