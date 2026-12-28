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
	"crypto/x509"
	goerrors "errors"
	"fmt"
	"net"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/internal/placeholder"
)

const (
	conditionSpecEnforced = "SpecEnforced"
	reasonNotEnforced     = "NotEnforced"
)

// reportNotEnforced names the fields of obj that are set and that nothing acts on. The
// condition is gone when there are none: it never says that everything works. Ready
// doesn't depend on it.
func reportNotEnforced(obj client.Object, conditions *[]metav1.Condition) {
	fields := placeholder.NotEnforced(obj)
	if len(fields) == 0 {
		meta.RemoveStatusCondition(conditions, conditionSpecEnforced)
		return
	}
	setCondition(conditions, metav1.Condition{
		Type:               conditionSpecEnforced,
		Status:             metav1.ConditionFalse,
		Reason:             reasonNotEnforced,
		Message:            "chorister accepts these, but doesn't act on them yet: " + joinMessages(fields),
		ObservedGeneration: obj.GetGeneration(),
	})
}

const (
	// conditionClusterConnected is there, and False, while a promotion waits for the cluster of production.
	conditionClusterConnected = "ClusterConnected"
	clusterRetryInterval      = 30 * time.Second
)

// clusterNotConnected says that nothing happens to obj, because it belongs into a cluster that
// chorister can't get to.
func clusterNotConnected(condition string, obj client.Object, err error) metav1.Condition {
	return metav1.Condition{
		Type:               condition,
		Status:             metav1.ConditionFalse,
		Reason:             "ClusterNotConnected",
		Message:            fmt.Sprintf("Nothing is done until chorister gets to the right cluster: %s", stableText(err)),
		ObservedGeneration: obj.GetGeneration(),
	}
}

// answering returns c, the client for a cluster, if that cluster tells whether it has a
// namespace. A kubeconfig that can be read doesn't say so. An empty name is the home cluster.
func answering(ctx context.Context, home, c client.Client, cluster, namespace string, err error) (client.Client, string, error) {
	if err != nil {
		return nil, cluster, err
	}
	if cluster == "" {
		return home, "", nil
	}
	err = c.Get(ctx, client.ObjectKey{Name: namespace}, &corev1.Namespace{})
	if client.IgnoreNotFound(err) == nil {
		return c, cluster, nil
	}
	// These name a port or the time, so the status would change on every try, and never rest.
	var network *net.OpError
	var expired x509.CertificateInvalidError
	if goerrors.As(err, &network) {
		err = network.Err
	} else if goerrors.As(err, &expired) {
		err = goerrors.New("its certificate isn't valid at this time")
	}
	return nil, cluster, fmt.Errorf("%s doesn't answer: %w", clusterText(cluster), err)
}

// clusterText names a cluster in a sentence.
func clusterText(name string) string {
	if name == "" {
		return "the home cluster"
	}
	return "the cluster " + name
}

func ensureUnstructured(ctx context.Context, c client.Client, desired *unstructured.Unstructured) error {
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(desired.GroupVersionKind())
	err := c.Get(ctx, types.NamespacedName{Name: desired.GetName(), Namespace: desired.GetNamespace()}, existing)
	if errors.IsNotFound(err) {
		return c.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	desired.SetResourceVersion(existing.GetResourceVersion())
	return c.Update(ctx, desired)
}
