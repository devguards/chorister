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
	"slices"
	"strings"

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
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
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

// reasonPathsStayClosed is why a ChoNetwork isn't Ready if all is as it should be, except for paths that chorister
// publishes for nobody. A promotion doesn't wait for those.
const reasonPathsStayClosed = "PathsStayClosed"

// reasonPathTaken is why a ChoNetwork isn't Ready if another one in its domain has the same path.
const reasonPathTaken = "PathTaken"

// reasonWrongPort is why a ChoNetwork isn't Ready if it publishes a port that its program doesn't have.
const reasonWrongPort = "WrongPort"

// wrongPort says so, see compiler.WrongPort, or returns nothing.
func wrongPort(ctx context.Context, c client.Client, network *choristerv1alpha1.ChoNetwork) (string, error) {
	compute := &choristerv1alpha1.ChoCompute{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(network), compute); err != nil {
		return "", client.IgnoreNotFound(err) // The gateway says that there is no such Service.
	}
	return compiler.WrongPort(network, compute), nil
}

// samePaths names the ChoNetworks that have these paths, see compiler.OwnPaths, or returns nothing.
func samePaths(others map[string]string) string {
	of := map[string][]string{}
	for path, name := range others {
		of[name] = append(of[name], path)
	}
	says := make([]string, 0, len(of))
	for _, name := range slices.Sorted(maps.Keys(of)) {
		slices.Sort(of[name])
		says = append(says, redact.Sprintf("ChoNetwork %s declares these too, and only one can answer there, so that one decides whether they are open and to whom: ", name)+opening.Some(of[name], ", "))
	}
	return redact.Join(says, ". ")
}

// staysClosed says which declared paths of a ChoNetwork stay closed whoever approves them, or nothing. elsewhere are
// those that another one has too: whether these are open isn't for this one to say. beside are all in the domain.
func staysClosed(network *choristerv1alpha1.ChoNetwork, beside []choristerv1alpha1.ChoNetwork, elsewhere ...string) string {
	ingress := network.Spec.Ingress
	if ingress == nil {
		return ""
	}
	if len(ingress.Routes) == 0 {
		return "Nothing is open to the internet, because no path is declared"
	}
	var why []string
	asking, inexact := compiler.ClosedPaths(ingress)
	asking, inexact = without(asking, elsewhere), without(inexact, elsewhere)
	if len(asking) > 0 {
		why = append(why, "Closed, because chorister can't check a login, claims or a signature yet: "+opening.Some(asking, ", "))
	}
	if len(inexact) > 0 {
		why = append(why, "Closed, because chorister publishes only exact paths: "+opening.Some(inexact, ", "))
	}
	// A wildcard names more than itself, and some of that can be declared open.
	var open []string
	for _, pattern := range slices.Concat(asking, inexact) {
		below, _, wild := strings.Cut(pattern, "*")
		for i := range beside {
			if other := beside[i].Spec.Ingress; wild && other != nil {
				open = append(open, slices.DeleteFunc(compiler.PublicPaths(other), func(path string) bool { return !strings.HasPrefix(path, below) })...)
			}
		}
	}
	if len(open) > 0 {
		slices.Sort(open)
		why = append(why, "This isn't about paths below them that are declared open by themselves: "+opening.Some(slices.Compact(open), ", "))
	}
	return redact.Join(why, ". ")
}

// gatewayCondition says for the condition Ready of a ChoNetwork with a route whether anybody
// can get to it from the internet: that takes a gateway that its operator says is set up.
func gatewayCondition(ctx context.Context, c client.Client, namespace, routeName string) (metav1.ConditionStatus, string, string, error) {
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
	route := &unstructured.Unstructured{}
	route.SetGroupVersionKind(httpRouteKind)
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: routeName}, route); client.IgnoreNotFound(err) != nil {
		return "", "", "", err
	}
	if problem := routeProblem(route, routeName); problem != "" {
		return metav1.ConditionFalse, "WaitingForGateway", "Not reachable from the internet yet: " + problem, nil
	}
	return metav1.ConditionTrue, "Reconciled", "Published through the Gateway " + compiler.GatewayName + ", not encrypted (HTTP)", nil
}

// routeProblem says why the gateway doesn't lead anybody along a route, or nothing.
func routeProblem(route *unstructured.Unstructured, name string) string {
	parents, _, _ := unstructured.NestedSlice(route.Object, "status", "parents")
	for _, item := range parents {
		parent, _ := item.(map[string]any)
		if to, _, _ := unstructured.NestedString(parent, "parentRef", "name"); to != compiler.GatewayName {
			continue
		}
		conditions, _, _ := unstructured.NestedSlice(parent, "conditions")
		accepted, why := conditionOf(conditions, "Accepted", route.GetGeneration())
		if accepted != string(metav1.ConditionTrue) {
			return redact.Sprintf("the Gateway hasn't accepted the route %s. %s", name, why)
		}
		if resolved, why := conditionOf(conditions, "ResolvedRefs", route.GetGeneration()); resolved == string(metav1.ConditionFalse) {
			return redact.Sprintf("the route %s leads to nothing. %s", name, why)
		}
		return ""
	}
	return redact.Sprintf("the Gateway hasn't accepted the route %s. Nobody has said anything about it", name)
}

func gatewayStatus(gateway *unstructured.Unstructured, kind string) (status, message string) {
	conditions, _, _ := unstructured.NestedSlice(gateway.Object, "status", "conditions")
	if status, message = conditionOf(conditions, kind, gateway.GetGeneration()); status == "" {
		message = "Nobody has said anything about it. Does the GatewayClass exist, and is Cilium's Gateway API on?"
	}
	return status, message
}

// conditionOf returns what a condition says about this generation, or nothing.
func conditionOf(conditions []any, kind string, generation int64) (status, message string) {
	for _, item := range conditions {
		condition, _ := item.(map[string]any)
		// Until its operator has seen the latest change, a condition is about an older one.
		if seen, _ := condition["observedGeneration"].(int64); condition["type"] == kind && seen >= generation {
			status, _ = condition["status"].(string)
			message, _ = condition["message"].(string)
			return status, message
		}
	}
	return "", ""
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
