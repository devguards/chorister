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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/requirements"
)

var gatewayKind = schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "Gateway"}

const managedByGateway = "gateway-controller"

// GatewayReconciler keeps the gateway of each production namespace that publishes something:
// one for all its ChoNetworks, because they share a host name. A request names the
// namespace. What the gateway does to the paths in is the business of the ChoNetworks. It
// opens nothing by itself, so writing it doesn't wait for the audit log.
type GatewayReconciler struct {
	client.Client
	ControllerRevision string
}

// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways,verbs=get;list;watch;create;update;patch;delete

// Reconcile makes the gateway of a namespace the wanted one, or removes it with the last public path.
func (r *GatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	namespace := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: req.Name}, namespace); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !namespace.DeletionTimestamp.IsZero() || namespace.Labels[labelApplication] == "" {
		return ctrl.Result{}, nil
	}
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, namespace.Name); err != nil || skip {
			return ctrl.Result{}, err
		}
	}
	found, err := gatewayOf(ctx, r.Client, namespace.Name)
	if meta.IsNoMatchError(err) {
		return ctrl.Result{}, nil // SetupWithManager waits for the kind.
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	wanted, err := r.wanted(ctx, namespace, found != nil)
	if err != nil {
		return ctrl.Result{}, err
	}
	log := logf.FromContext(ctx)
	switch {
	case wanted == nil && found == nil:
		return ctrl.Result{}, nil
	case wanted == nil:
		log.Info("Deleting Gateway, no public path is declared any more", "namespace", namespace.Name)
		return ctrl.Result{}, client.IgnoreNotFound(r.Delete(ctx, found))
	case found == nil:
		log.Info("Creating Gateway", "namespace", namespace.Name)
		return ctrl.Result{}, r.Create(ctx, wanted)
	case equality.Semantic.DeepEqual(found.Object["spec"], wanted.Object["spec"]):
		return ctrl.Result{}, nil
	}
	log.Info("Changing Gateway back to what is declared", "namespace", namespace.Name)
	found.Object["spec"] = wanted.Object["spec"]
	return ctrl.Result{}, r.Update(ctx, found)
}

// wanted returns the gateway for the routes that are in the namespace, or nil without any.
// One that is there stays while a public path is declared, also without a route, as when the
// domain is isolated: a new one would have another address. A sandbox gets none, because
// nobody approves what runs there.
func (r *GatewayReconciler) wanted(ctx context.Context, namespace *corev1.Namespace, there bool) (*unstructured.Unstructured, error) {
	if _, sandbox := namespace.Labels[labelSandbox]; sandbox {
		return nil, nil
	}
	networks := &choristerv1alpha1.ChoNetworkList{}
	if err := r.List(ctx, networks, client.InNamespace(namespace.Name)); err != nil {
		return nil, err
	}
	places := ownership.PlacesOf([]corev1.Namespace{*namespace})
	for i := range networks.Items {
		network := &networks.Items[i]
		if !places.Have(network) { // The gateway would answer for the host names of another application.
			continue
		}
		if !network.DeletionTimestamp.IsZero() || network.Spec.Ingress == nil || len(compiler.PublicPaths(network.Spec.Ingress)) == 0 {
			continue
		}
		published := there
		if !published {
			route := &unstructured.Unstructured{}
			route.SetGroupVersionKind(httpRouteKind)
			err := r.Get(ctx, types.NamespacedName{Namespace: namespace.Name, Name: network.Name + "-ingress"}, route)
			if client.IgnoreNotFound(err) != nil && !meta.IsNoMatchError(err) {
				return nil, err
			}
			published = err == nil && isNetworkRule(route)
		}
		if published {
			class, err := r.class(ctx)
			if err != nil {
				return nil, err
			}
			gateway := compiler.CompileGateway(network.Spec.Application, network.Spec.Domain, class)
			gateway.SetNamespace(namespace.Name)
			gateway.SetLabels(map[string]string{labelApplication: network.Spec.Application, labelDomain: network.Spec.Domain, labelManagedBy: managedByGateway})
			return gateway, nil
		}
	}
	return nil, nil
}

func (r *GatewayReconciler) class(ctx context.Context) (string, error) {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := r.List(ctx, clusters); err != nil {
		return "", err
	}
	for i := range clusters.Items {
		if class := clusters.Items[i].Spec.GatewayClassName; class != "" {
			return class, nil
		}
	}
	return requirements.DefaultGatewayClass, nil
}

// gatewayOf returns the gateway in a namespace, or nil.
func gatewayOf(ctx context.Context, c client.Client, namespace string) (*unstructured.Unstructured, error) {
	gateway := &unstructured.Unstructured{}
	gateway.SetGroupVersionKind(gatewayKind)
	err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: compiler.GatewayName}, gateway)
	if errors.IsNotFound(err) {
		return nil, nil
	}
	return gateway, err
}

// gatewayCondition says for the condition Ready of a ChoNetwork with a route whether anybody
// can get to it from the internet: that takes a gateway that its operator says is set up.
func gatewayCondition(ctx context.Context, c client.Client, namespace string) (metav1.ConditionStatus, string, string, error) {
	home := &corev1.Namespace{}
	if err := c.Get(ctx, types.NamespacedName{Name: namespace}, home); err != nil {
		return "", "", "", err
	}
	if _, sandbox := home.Labels[labelSandbox]; sandbox {
		return metav1.ConditionTrue, "NotPublishedFromSandbox", "Reconciled. Nothing in a sandbox can be reached from the internet, only in production after a promotion", nil
	}
	gateway, err := gatewayOf(ctx, c, namespace)
	if err != nil && !meta.IsNoMatchError(err) {
		return "", "", "", err
	}
	if err != nil || gateway == nil {
		return metav1.ConditionFalse, "WaitingForGateway", "Not reachable from the internet yet: there is no Gateway " + compiler.GatewayName, nil
	}
	for _, kind := range []string{"Accepted", "Programmed"} {
		status, message := gatewayStatus(gateway, kind)
		if status != string(metav1.ConditionTrue) {
			return metav1.ConditionFalse, "WaitingForGateway", fmt.Sprintf("Not reachable from the internet yet: the Gateway %s isn't %s. %s", compiler.GatewayName, kind, message), nil
		}
	}
	return metav1.ConditionTrue, "Reconciled", "Published through the Gateway " + compiler.GatewayName + ", not encrypted (HTTP)", nil
}

func gatewayStatus(gateway *unstructured.Unstructured, kind string) (status, message string) {
	conditions, _, _ := unstructured.NestedSlice(gateway.Object, "status", "conditions")
	for _, item := range conditions {
		condition, _ := item.(map[string]any)
		// Until its operator has seen the latest change, a condition is about an older gateway.
		if seen, _ := condition["observedGeneration"].(int64); condition["type"] == kind && seen >= gateway.GetGeneration() {
			status, _ = condition["status"].(string)
			message, _ = condition["message"].(string)
			return status, message
		}
	}
	return "", "Nobody has said anything about it. Does the GatewayClass exist, and is Cilium's Gateway API on?"
}

// SetupWithManager sets up the controller with the Manager.
func (r *GatewayReconciler) SetupWithManager(mgr ctrl.Manager) error {
	namespaceOf := func(_ context.Context, object client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: object.GetNamespace()}}}
	}
	c, err := ctrl.NewControllerManagedBy(mgr).
		Watches(&choristerv1alpha1.ChoNetwork{}, handler.EnqueueRequestsFromMapFunc(namespaceOf)).
		Watches(&choristerv1alpha1.ChoCluster{}, handler.EnqueueRequestsFromMapFunc(r.publishing)).
		Named("gateway").
		Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, namespaceOf, gatewayKind, httpRouteKind)
}

// publishing returns the namespaces that have a ChoNetwork, for a new class.
func (r *GatewayReconciler) publishing(ctx context.Context, _ client.Object) []reconcile.Request {
	networks := &choristerv1alpha1.ChoNetworkList{}
	if err := r.List(ctx, networks); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list ChoNetworks for a ChoCluster")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(networks.Items)) // The queue drops what is in it twice.
	for i := range networks.Items {
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: networks.Items[i].Namespace}})
	}
	return requests
}
