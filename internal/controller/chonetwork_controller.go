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
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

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
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

// ChoNetworkReconciler reconciles a ChoNetwork object
type ChoNetworkReconciler struct {
	client.Client
	Scheme             *runtime.Scheme
	ControllerRevision string
	AuditLogger        audit.Logger
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chonetworks,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chonetworks/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chonetworks/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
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
			_, err := r.closePaths(ctx, req.NamespacedName, nil, true)
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, err
	}
	if !network.DeletionTimestamp.IsZero() {
		// It is still here because Kubernetes deletes or releases its rules first.
		_, err := r.closePaths(ctx, req.NamespacedName, nil, true)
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
		wanted, validationErrors = validation.CompileNetwork(network, app)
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
	}
	if err := r.reconcileRules(ctx, network, wanted); err != nil {
		return ctrl.Result{}, err
	}

	ready := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            fmt.Sprintf("ChoNetwork %s reconciled", network.Name),
		ObservedGeneration: network.Generation,
	}
	jwt := jwtCondition(network, wanted)
	if jwt != nil {
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, "JWTNotEnforced", jwt.Message
	}
	if len(validationErrors) > 0 {
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, "ValidationFailed", strings.Join(validationErrors, "; ")
	}
	if app != nil && app.IsIsolated(network.Spec.Domain) {
		ready.Reason = "DomainIsolated"
	}

	network.Status.Ready = ready.Status == metav1.ConditionTrue
	setCondition(&network.Status.Conditions, ready)
	if jwt != nil {
		setCondition(&network.Status.Conditions, *jwt)
	} else {
		meta.RemoveStatusCondition(&network.Status.Conditions, "JWTEnforced")
	}
	if err := r.Status().Update(ctx, network); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoNetwork", "name", network.Name, "ready", network.Status.Ready, "reason", ready.Reason)
	return ctrl.Result{}, nil
}

// jwtCondition says that nobody checks the login an ingress asks for, and what is open in
// spite of that. It returns nil if the ingress asks for none.
func jwtCondition(network *choristerv1alpha1.ChoNetwork, opened []*unstructured.Unstructured) *metav1.Condition {
	ingress := network.Spec.Ingress
	if ingress == nil || ingress.Auth == nil || ingress.Auth.JWT == nil {
		return nil
	}
	message := "chorister can't check JWTs yet, so it publishes nothing that asks for one. "
	if slices.ContainsFunc(opened, func(o *unstructured.Unstructured) bool { return o.GetKind() == "HTTPRoute" }) {
		message += "Open to the internet without a login, as declared: " + strings.Join(compiler.PublicPaths(ingress), ", ")
	} else {
		message += "Nothing of this ingress is open to the internet"
	}
	return &metav1.Condition{
		Type:               "JWTEnforced",
		Status:             metav1.ConditionFalse,
		Reason:             "NotEnforced",
		Message:            message,
		ObservedGeneration: network.Generation,
	}
}

const managedByNetwork = "chonetwork-controller"

// reconcileRules makes the rules of the ChoNetwork in the cluster the wanted ones. What
// others did to them is put back and closed before the audit log is asked, and nothing is
// opened before it has taken that.
func (r *ChoNetworkReconciler) reconcileRules(ctx context.Context, network *choristerv1alpha1.ChoNetwork, wanted []*unstructured.Unstructured) error {
	name := client.ObjectKeyFromObject(network)
	keeper := &ruleKeeper{home: r.Client, target: r.Client, obj: network, managedBy: managedByNetwork}
	leftover, err := r.closePaths(ctx, name, wanted, false)
	if err != nil {
		return err
	}
	var posing []ruleChange
	for _, object := range leftover {
		if _, written := keeper.rules().Written[ruleKey(object)]; !written {
			posing = append(posing, ruleChange{key: ruleKey(object), what: "was added under the label of chorister", then: "chorister removes it", found: object})
		}
	}
	if err := keeper.inspect(ctx, wanted, nil, posing...); err != nil {
		return err
	}
	if _, err := r.closePaths(ctx, name, wanted, true); err != nil {
		return err
	}
	if err := deliverAudit(ctx, r.Client, r.AuditLogger, network); err != nil {
		return err
	}
	return keeper.write(ctx, wanted)
}

// closePaths returns, and with remove deletes, what is there under the names of the rules
// of this ChoNetwork, and that it doesn't want any more. It leaves alone what somebody
// else made under the same name.
func (r *ChoNetworkReconciler) closePaths(ctx context.Context, name types.NamespacedName, wanted []*unstructured.Unstructured, remove bool) ([]*unstructured.Unstructured, error) {
	policy := schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"}
	made := map[string]schema.GroupVersionKind{
		"HTTPRoute/" + name.Name + "-ingress":           httpRouteKind,
		"CiliumNetworkPolicy/" + name.Name + "-ingress": policy,
		"CiliumNetworkPolicy/" + name.Name + "-egress":  policy,
	}
	for _, object := range wanted {
		delete(made, object.GetKind()+"/"+object.GetName())
	}
	var leftover []*unstructured.Unstructured
	var errs []error
	for key, gvk := range made {
		object := &unstructured.Unstructured{}
		object.SetGroupVersionKind(gvk)
		err := r.Get(ctx, types.NamespacedName{Namespace: name.Namespace, Name: strings.TrimPrefix(key, gvk.Kind+"/")}, object)
		if errors.IsNotFound(err) || meta.IsNoMatchError(err) {
			continue
		}
		if err == nil && isNetworkRule(object) {
			leftover = append(leftover, object)
			if remove {
				err = client.IgnoreNotFound(r.Delete(ctx, object))
			}
		}
		errs = append(errs, err)
	}
	return leftover, goerrors.Join(errs...)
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
	c, err := ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoNetwork{}).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.networksOfApplication),
			// Isolating a domain is an annotation.
			builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}))).
		Named("chonetwork").
		Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, networkOf, httpRouteKind, pathKinds[1])
}

// networkOf maps a rule to the ChoNetwork that its name says it is for. That one may not
// exist: then nothing declares the rule, and it goes.
func networkOf(_ context.Context, object client.Object) []reconcile.Request {
	if name := networkOfRule(object.GetName()); name != "" {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: object.GetNamespace(), Name: name}}}
	}
	return nil
}
