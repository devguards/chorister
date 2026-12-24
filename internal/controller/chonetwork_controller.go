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
	goerrors "errors"
	"fmt"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"

	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

// ChoNetworkReconciler reconciles a ChoNetwork object
type ChoNetworkReconciler struct {
	client.Client
	Scheme             *runtime.Scheme
	ControllerRevision string
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chonetworks,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chonetworks/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chonetworks/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=httproutes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile moves the cluster state to match the desired ChoNetwork spec.
func (r *ChoNetworkReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	network := &choristerv1alpha1.ChoNetwork{}
	if err := r.Get(ctx, req.NamespacedName, network); err != nil {
		if errors.IsNotFound(err) {
			// Kubernetes deletes what a ChoNetwork owns, but not if somebody asks it to leave
			// that behind (--cascade=orphan).
			return ctrl.Result{}, r.closePaths(ctx, req.NamespacedName, nil)
		}
		return ctrl.Result{}, err
	}

	// Controller revision labeling — skip if namespace revision doesn't match
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, network.Namespace); err != nil {
			return ctrl.Result{}, err
		} else if skip {
			log.Info("Skipping reconciliation: revision mismatch", "namespace", network.Namespace, "controllerRevision", r.ControllerRevision)
			return ctrl.Result{}, nil
		}
	}

	app, err := r.lookupApplication(ctx, network)
	refused := ownership.IsRefused(err)
	if err != nil && !refused {
		return ctrl.Result{}, err
	}

	// What isn't valid isn't declared, so it is closed: an administrator who takes a
	// host off the allowlist means the open path too, not only the next edit.
	var validationErrors []string
	var wanted []*unstructured.Unstructured
	if refused {
		validationErrors = []string{err.Error()}
	} else {
		ingressErrors, egressErrors := validation.ValidateNetwork(network, app)
		validationErrors = append(ingressErrors, egressErrors...)
		if network.Spec.Ingress != nil && len(ingressErrors) == 0 {
			wanted = append(wanted, ingressPolicy(network), compiler.CompileIngressHTTPRoute(network))
		}
		if network.Spec.Egress != nil && len(egressErrors) == 0 {
			wanted = append(wanted, compiler.CompileEgressCiliumPolicy(network))
		}
	}
	if err := r.closePaths(ctx, req.NamespacedName, wanted); err != nil {
		return ctrl.Result{}, err
	}
	for _, object := range wanted {
		object.SetLabels(map[string]string{
			labelApplication: network.Spec.Application,
			labelDomain:      network.Spec.Domain,
			labelManagedBy:   managedByNetwork,
		})
		if err := controllerutil.SetControllerReference(network, object, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		if err := ensureUnstructured(ctx, r.Client, object); err != nil {
			return ctrl.Result{}, err
		}
	}

	if len(validationErrors) > 0 {
		// Re-fetch before status update
		if err := r.Get(ctx, req.NamespacedName, network); err != nil {
			return ctrl.Result{}, err
		}
		network.Status.Ready = false
		setCondition(&network.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			Reason:             "ValidationFailed",
			Message:            strings.Join(validationErrors, "; "),
			ObservedGeneration: network.Generation,
		})
		if err := r.Status().Update(ctx, network); err != nil {
			return ctrl.Result{}, err
		}
		log.Info("ChoNetwork validation failed", "name", network.Name, "errors", validationErrors)
		return ctrl.Result{}, nil
	}

	// Update status
	if err := r.Get(ctx, req.NamespacedName, network); err != nil {
		return ctrl.Result{}, err
	}
	network.Status.Ready = true

	setCondition(&network.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            fmt.Sprintf("ChoNetwork %s reconciled", network.Name),
		ObservedGeneration: network.Generation,
	})

	if err := r.Status().Update(ctx, network); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoNetwork", "name", network.Name)
	return ctrl.Result{}, nil
}

const managedByNetwork = "chonetwork-controller"

// closePaths deletes what the ChoNetwork with this name made and doesn't want any more.
// It leaves alone what somebody else made under the same name.
func (r *ChoNetworkReconciler) closePaths(ctx context.Context, name types.NamespacedName, wanted []*unstructured.Unstructured) error {
	made := map[string]schema.GroupVersionKind{
		"NetworkPolicy/" + name.Name + "-ingress":      networkingv1.SchemeGroupVersion.WithKind("NetworkPolicy"),
		"HTTPRoute/" + name.Name + "-ingress":          {Group: "gateway.networking.k8s.io", Version: "v1", Kind: "HTTPRoute"},
		"CiliumNetworkPolicy/" + name.Name + "-egress": {Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"},
	}
	for _, object := range wanted {
		delete(made, object.GetKind()+"/"+object.GetName())
	}
	var errs []error
	for key, gvk := range made {
		object := &unstructured.Unstructured{}
		object.SetGroupVersionKind(gvk)
		err := r.Get(ctx, types.NamespacedName{Namespace: name.Namespace, Name: strings.TrimPrefix(key, gvk.Kind+"/")}, object)
		if errors.IsNotFound(err) || meta.IsNoMatchError(err) {
			continue
		}
		if err == nil && object.GetLabels()[labelManagedBy] == managedByNetwork {
			err = client.IgnoreNotFound(r.Delete(ctx, object))
		}
		errs = append(errs, err)
	}
	return goerrors.Join(errs...)
}

// ingressPolicy opens the port of the ingress.
func ingressPolicy(network *choristerv1alpha1.ChoNetwork) *unstructured.Unstructured {
	tcp, port := corev1.ProtocolTCP, intstr.FromInt(network.Spec.Ingress.Port)
	return toUnstructured(&networkingv1.NetworkPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: network.Name + "-ingress", Namespace: network.Namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port}}}},
		},
	})
}

// lookupApplication finds the application whose policy limits a ChoNetwork. That is
// the one the namespace belongs to. The spec names an application too, but anybody
// can write a name there, for instance one with a wider allowlist or none at all.
// Without an application it returns nil: chorister didn't make the namespace.
func (r *ChoNetworkReconciler) lookupApplication(ctx context.Context, network *choristerv1alpha1.ChoNetwork) (*choristerv1alpha1.ChoApplication, error) {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: network.Namespace}, ns); err != nil {
		return nil, err
	}
	owner, owned := ns.Annotations[ownership.Annotation]
	if !owned && ns.Labels[labelApplication] != "" {
		return nil, &ownership.RefusedError{Namespace: ns.Name, Reason: "it has the labels of an application, but no owner: chorister didn't make it"}
	}
	places := []string{network.Namespace, "default"}
	if owned {
		if ns.Labels[labelApplication] != network.Spec.Application || ns.Labels[labelDomain] != network.Spec.Domain {
			return nil, &ownership.RefusedError{Namespace: ns.Name, Reason: fmt.Sprintf("it is for domain %q of application %q, not %q of %q",
				ns.Labels[labelDomain], ns.Labels[labelApplication], network.Spec.Domain, network.Spec.Application)}
		}
		places = []string{ownership.HomeOf(owner)}
	}
	if network.Spec.Application == "" {
		return nil, nil
	}
	for _, namespace := range places {
		app := &choristerv1alpha1.ChoApplication{}
		err := r.Get(ctx, types.NamespacedName{Name: network.Spec.Application, Namespace: namespace}, app)
		if err == nil {
			return app, nil
		}
		if !errors.IsNotFound(err) {
			return nil, err
		}
	}
	if owned {
		return nil, &ownership.RefusedError{Namespace: ns.Name, Reason: fmt.Sprintf("there is no application %q in namespace %s, so nobody can tell what it allows", network.Spec.Application, places[0])}
	}
	return nil, nil
}

func getUnstructuredSpec(obj *unstructured.Unstructured) map[string]any {
	if spec, ok := obj.Object["spec"].(map[string]any); ok {
		return spec
	}
	return nil
}

// networksOfApplication maps an application to every ChoNetwork that names it: its
// policy and the sensitivity of its domains decide what a ChoNetwork may open.
func (r *ChoNetworkReconciler) networksOfApplication(ctx context.Context, app client.Object) []reconcile.Request {
	list := &choristerv1alpha1.ChoNetworkList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list ChoNetworks for an application")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if list.Items[i].Spec.Application == app.GetName() {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoNetworkReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoNetwork{}).
		Owns(&networkingv1.NetworkPolicy{}).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.networksOfApplication),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("chonetwork").
		Complete(r)
}
