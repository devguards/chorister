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
	"fmt"
	"maps"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ensureObject creates the object or overwrites the one in the cluster. It goes
// through an unstructured object because controller-runtime reads those straight
// from the API server: a cached copy could make a changed policy look right.
func ensureObject(ctx context.Context, c client.Client, desired client.Object) error {
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(desired)
	if err != nil {
		return err
	}
	return ensureUnstructured(ctx, c, &unstructured.Unstructured{Object: content})
}

// ensureIsolatedNamespace creates the namespace, or puts back labels that are
// missing or changed. The Pod Security labels matter for the network as well: a
// pod on the network of its node is outside the reach of every network policy.
//
// identity holds the chorister.dev labels. "shop-pay-sandbox-x" can be the
// sandbox x of domain pay or a domain called "pay-sandbox-x", so a namespace
// that already belongs to something else is refused, not taken over.
func ensureIsolatedNamespace(ctx context.Context, c client.Client, name string, identity map[string]string, psaLevel string) error {
	desired := map[string]string{
		"pod-security.kubernetes.io/enforce": psaLevel,
		"pod-security.kubernetes.io/audit":   psaLevel,
		"pod-security.kubernetes.io/warn":    psaLevel,
	}
	maps.Copy(desired, identity)

	ns := &corev1.Namespace{}
	err := c.Get(ctx, types.NamespacedName{Name: name}, ns)
	if errors.IsNotFound(err) {
		return c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: desired}})
	}
	if err != nil {
		return err
	}

	for _, k := range []string{labelApplication, labelDomain, labelSandbox} {
		current, labelled := ns.Labels[k]
		wanted, expected := identity[k]
		// A label that was removed is put back; one that names another owner is not ours to change.
		if labelled && (!expected || current != wanted) {
			return fmt.Errorf("namespace %s already belongs to something else: label %s is %q", name, k, current)
		}
	}
	changed := false
	if ns.Labels == nil {
		ns.Labels = map[string]string{}
	}
	for k, v := range desired {
		if ns.Labels[k] != v {
			ns.Labels[k] = v
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return c.Update(ctx, ns)
}

// hostNetworkPods lists the pods in a namespace that no network policy can hold.
func hostNetworkPods(ctx context.Context, c client.Client, namespace string) ([]string, error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	var names []string
	for i := range pods.Items {
		if pods.Items[i].Spec.HostNetwork {
			names = append(names, pods.Items[i].Name)
		}
	}
	return names, nil
}
