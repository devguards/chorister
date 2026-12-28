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
	"maps"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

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
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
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
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications;chosandboxes,verbs=get;list;watch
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
			_, err := r.closePaths(ctx, req.NamespacedName, "", nil, true)
			return ctrl.Result{}, err // Also if one is still there: the application says so.
		}
		return ctrl.Result{}, err
	}
	if !network.DeletionTimestamp.IsZero() {
		// What somebody did to its rules goes with them. Closing doesn't wait for the audit log, the end of the object does.
		keeper := &ruleKeeper{home: r.Client, target: placedFor(r.Client, network), obj: network, managedBy: managedByNetwork}
		inspectErr := keeper.inspect(ctx, nil, nil)
		if errors.IsConflict(inspectErr) {
			return ctrl.Result{}, inspectErr
		}
		if _, err := r.closePaths(ctx, req.NamespacedName, network.UID, nil, true); err != nil {
			return r.stillOpen(ctx, network, err)
		}
		if inspectErr != nil && !leavesNoRoom(network, inspectErr) { // auditNetworkEnd writes what the object has no room for.
			return ctrl.Result{}, inspectErr
		}
		if err := sayEmptied(ctx, r.Client, r.AuditLogger, network); err != nil {
			return ctrl.Result{}, err
		}
		if !controllerutil.ContainsFinalizer(network, choristerv1alpha1.NetworkFinalizer) {
			return ctrl.Result{}, nil
		}
		if err := auditNetworkEnd(ctx, r, network); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, patchFinalizer(ctx, r.Client, network, choristerv1alpha1.NetworkFinalizer, controllerutil.RemoveFinalizer)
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

	// The webhook adds it at the creation, unless it was off then. It has to be there before any path opens, or
	// a deletion could leave no trace.
	if err := patchFinalizer(ctx, r.Client, network, choristerv1alpha1.NetworkFinalizer, controllerutil.AddFinalizer); err != nil {
		return ctrl.Result{}, err
	}
	if err := freeDeclared(ctx, r.Client, network); err != nil {
		return ctrl.Result{}, err
	}

	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return ctrl.Result{}, err
	}
	app, err := ownership.ApplicationOf(ctx, r.Client, network)
	allowed := app
	if app != nil && compiler.SandboxOf(network) == "" {
		allowed = opening.InForce(app) // What is in a sandbox isn't production, and needs nobody's approval.
	}
	refused := ownership.IsRefused(err)
	if err != nil && !refused {
		return ctrl.Result{}, err
	}

	// What isn't valid isn't declared, so it is closed: an administrator who takes a
	// host off the allowlist means the open path too, not only the next edit.
	var validationErrors []string
	var wanted, left []*unstructured.Unstructured
	var waiting, unapproved []string
	beside := &choristerv1alpha1.ChoNetworkList{}
	if err := r.List(ctx, beside, client.InNamespace(network.Namespace)); err != nil {
		return ctrl.Result{}, err
	}
	own, others := compiler.OwnPaths(network, beside.Items)
	open := own // as far as its paths may be open
	if refused {
		validationErrors = []string{err.Error()}
	} else {
		wanted, validationErrors = validation.CompileNetwork(network, allowed, dns, beside.Items...)
		// The same by what the application declares, for the message only: what that allows and is closed waits for an approval.
		rules, forbidden := validation.CompileNetwork(network, app, dns, beside.Items...)
		if unapproved = without(openedBy(own, app, rules), openedBy(own, allowed, wanted)); len(unapproved) > 0 {
			validationErrors = forbidden
		}
		// What is still declared of the paths that the audit log has.
		known, knownApp := onlyPaths(own, allowed, pathsOnRecord(network))
		left, _ = validation.CompileNetwork(known, knownApp, dns)
		if app != nil && !onRecord(app) {
			// The latest change of the application may be what allows the others.
			declared := openedBy(own, allowed, wanted)
			open, allowed = known, knownApp
			wanted, _ = validation.CompileNetwork(open, allowed, dns)
			waiting = without(declared, openedBy(open, allowed, wanted))
		}
	}
	for _, object := range slices.Concat(wanted, left) {
		object.SetLabels(map[string]string{
			labelApplication: network.Spec.Application,
			labelDomain:      network.Spec.Domain,
			labelManagedBy:   managedByNetwork,
		})
		if err := controllerutil.SetControllerReference(network, object, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
	}
	unpromoted, err := notPromoted(ctx, r.Client, network)
	if err != nil {
		return ctrl.Result{}, err
	}
	changed, reason := "", choristerv1alpha1.ReasonChangedWithoutEdit
	if len(unedited(network)) > 0 {
		changed = uneditedMessage(network)
	} else if unpromoted != "" {
		changed, reason = unpromoted, onlyPromoted.reason
	}
	if changed != "" {
		// What it asks for now was declared by nobody, except for the rules that are the same as before.
		written := networkRulesOf(network).Written
		left = slices.DeleteFunc(left, func(rule *unstructured.Unstructured) bool {
			return !strings.HasPrefix(written[ruleKey(rule)], declaredHash(rule)+"/")
		})
		open, wanted = own, left
	}
	if err := r.reconcileRules(ctx, network, left, wanted, openedBy(open, allowed, wanted)); err != nil {
		return r.stillOpen(ctx, network, err)
	}

	ready := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            fmt.Sprintf("ChoNetwork %s reconciled", network.Name),
		ObservedGeneration: network.Generation,
	}
	if slices.ContainsFunc(wanted, isRoute) {
		if ready.Status, ready.Reason, ready.Message, err = gatewayCondition(ctx, r.Client, network.Namespace, network.Name+"-ingress"); err != nil {
			return ctrl.Result{}, err
		}
		if wrong, err := wrongPort(ctx, r.Client, network); err != nil {
			return ctrl.Result{}, err
		} else if wrong != "" {
			ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, reasonWrongPort, wrong
		}
	}
	jwt := jwtCondition(open, wanted)
	if closed := staysClosed(network, beside.Items, slices.Collect(maps.Keys(others))...); closed != "" {
		if ready.Status == metav1.ConditionTrue { // Otherwise the gateway is what is missing, and that can still come.
			ready.Status, ready.Reason = metav1.ConditionFalse, reasonPathsStayClosed
		}
		ready.Message = closed + ". " + ready.Message
	}
	if same := samePaths(others); same != "" {
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, reasonPathTaken, same+". Take each path out of one of them. "+ready.Message
	}
	if len(unapproved) > 0 {
		ready.Status, ready.Reason = metav1.ConditionFalse, "NotApproved"
		ready.Message = fmt.Sprintf("Application %[1]s declares this, but no approval for it is in force, so it is closed: %[2]s. Who can approve: chorister requests --app %[1]s",
			app.Name, redact.Join(unapproved, ", "))
	}
	if len(waiting) > 0 {
		ready.Status, ready.Reason = metav1.ConditionFalse, reasonWaitingForAuditLog
		ready.Message = fmt.Sprintf("Closed until the audit log has the latest change of application %s: %s", app.Name, redact.Join(waiting, ", "))
		if len(unedited(app)) > 0 {
			ready.Reason = choristerv1alpha1.ReasonChangedWithoutEdit
			ready.Message = fmt.Sprintf("Closed because application %s changed although nobody edited it, see its condition Ready: %s", app.Name, redact.Join(waiting, ", "))
		}
	}
	if changed != "" {
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, reason, changed
	}
	if len(validationErrors) > 0 {
		if len(waiting)+len(unapproved) > 0 {
			validationErrors = append(validationErrors, ready.Message)
		}
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, "ValidationFailed", redact.Join(validationErrors, "; ")
	}
	if app != nil && compiler.SandboxOf(network) == "" && app.IsIsolated(network.Spec.Domain) {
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
	if changed != "" || meta.IsStatusConditionFalse(network.Status.Conditions, conditionNetworkIsolated) { // One of its rules is altered.
		return ctrl.Result{RequeueAfter: uneditedInterval}, nil
	}
	return lookAgain(network, ctrl.Result{}), nil
}

// stillOpen says so if err is that a rule is still there which chorister has deleted: its path isn't closed before it is gone.
func (r *ChoNetworkReconciler) stillOpen(ctx context.Context, network *choristerv1alpha1.ChoNetwork, err error) (ctrl.Result, error) {
	return reportHeld(ctx, r.Client, r.AuditLogger, network, ctrl.Result{}, err, func() error {
		network.Status.Ready = false
		return r.Status().Update(ctx, network)
	})
}

// without returns the paths that aren't in others.
func without(paths, others []string) []string {
	return slices.DeleteFunc(paths, func(path string) bool { return slices.Contains(others, path) })
}

// jwtCondition says that nobody checks the login an ingress asks for, and what is published in
// spite of that. It returns nil if the ingress asks for none.
func jwtCondition(network *choristerv1alpha1.ChoNetwork, opened []*unstructured.Unstructured) *metav1.Condition {
	ingress := network.Spec.Ingress
	if ingress == nil || ingress.Auth == nil || ingress.Auth.JWT == nil {
		return nil
	}
	message := "chorister can't check JWTs yet, so it publishes nothing that asks for one. "
	if slices.ContainsFunc(opened, isRoute) {
		message += "Published without a login, as declared: " + redact.Join(compiler.PublicPaths(ingress), ", ")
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

func isRoute(o *unstructured.Unstructured) bool { return o.GetKind() == httpRouteKind.Kind }

const managedByNetwork = "chonetwork-controller"

// reconcileRules makes the rules of the ChoNetwork in the cluster the wanted ones, which
// open these paths. It first closes everything but what is left of the paths on record,
// also what others did to the rules, without waiting for the audit log or the status. The
// others open when the log has taken them.
func (r *ChoNetworkReconciler) reconcileRules(ctx context.Context, network *choristerv1alpha1.ChoNetwork, left, wanted []*unstructured.Unstructured, paths []string) error {
	var failed error
	if noteClosing(network, paths) {
		if failed = r.Status().Update(ctx, network); errors.IsConflict(failed) {
			return failed
		}
	}
	name := client.ObjectKeyFromObject(network)
	keeper := &ruleKeeper{home: r.Client, target: placedFor(r.Client, network), obj: network, managedBy: managedByNetwork}
	leftover, lookErr := r.closePaths(ctx, name, network.UID, left, false) // What can't be read keeps nothing else open.
	var posing []ruleChange
	for _, object := range leftover {
		if _, written := keeper.rules().Written[ruleKey(object)]; !written && object.GetDeletionTimestamp() == nil {
			posing = append(posing, newRuleChange(ruleKey(object), "was added under the label of chorister", "chorister removes it", object))
		}
	}
	inspectErr := keeper.inspect(ctx, left, nil, posing...)
	if errors.IsConflict(inspectErr) {
		return inspectErr
	}
	_, err := r.closePaths(ctx, name, network.UID, left, true)
	failed = goerrors.Join(failed, lookErr, inspectErr, err, r.writeRules(ctx, keeper, network, left))
	if failed != nil {
		return goerrors.Join(failed, deliverAudit(ctx, r.Client, r.AuditLogger, network))
	}
	if err := auditNetwork(ctx, r, network, paths); err != nil {
		return err
	}
	pathsOnRecord(network) // Now they are, and the caller saves that.
	if err := keeper.prepare(ctx, wanted); err != nil {
		return err
	}
	return keeper.write(ctx, wanted)
}

// writeRules writes rules and remembers them at once: if the audit log is down, nobody
// saves the status afterwards.
func (r *ChoNetworkReconciler) writeRules(ctx context.Context, keeper *ruleKeeper, network *choristerv1alpha1.ChoNetwork, rules []*unstructured.Unstructured) error {
	before := keeper.rules().DeepCopy()
	err := keeper.write(ctx, rules)
	if equality.Semantic.DeepEqual(before, keeper.rules()) {
		return err
	}
	return goerrors.Join(err, r.Status().Update(ctx, network))
}

// closePaths returns, and with remove deletes, what is there under the names of the rules
// of this ChoNetwork, and that it doesn't want any more. It leaves alone what somebody
// else made under the same name. It returns a heldError if one that it deleted still opens something. of is the
// UID of the ChoNetwork, "" if that is gone.
func (r *ChoNetworkReconciler) closePaths(ctx context.Context, name types.NamespacedName, of types.UID, wanted []*unstructured.Unstructured, remove bool) ([]*unstructured.Unstructured, error) {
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
	held := &heldError{}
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
				var left client.Object
				if !isAsSeen(of, ruleKey(object), "", object) {
					errs = append(errs, changedJustNow(ruleKey(object)))
					continue
				}
				err = writeOwn(of, ruleKey(object), func() (err error) {
					left, err = takeAway(ctx, r.Client, of, object)
					return err
				})
				if left != nil {
					held.left = append(held.left, left)
				}
			}
		}
		errs = append(errs, err)
	}
	if err := goerrors.Join(errs...); err != nil || len(held.left) == 0 {
		return leftover, err
	}
	return leftover, held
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
		WithEventFilter(seesDeletions).
		WithOptions(closesOnTime()).
		For(&choristerv1alpha1.ChoNetwork{}).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.networksOfApplication),
			// Isolating a domain is an annotation. What waits for the audit log goes on when
			// the application is on record.
			builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}, getsOnRecord, comesInForce))).
		// Two can declare the same path, and one gets it when the other gives it up.
		Watches(&choristerv1alpha1.ChoNetwork{}, handler.EnqueueRequestsFromMapFunc(r.networksOfGateway),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// The port of a program decides whether anything answers on its paths.
		Watches(&choristerv1alpha1.ChoCompute{}, handler.EnqueueRequestsFromMapFunc(r.networksOfGateway),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// The paths of a sandbox close when it is being deleted, which counts as a new generation.
		Watches(&choristerv1alpha1.ChoSandbox{}, handler.EnqueueRequestsFromMapFunc(r.networksOfSandbox),
															builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&choristerv1alpha1.ChoCluster{}, enqueueAll(r.Client, &choristerv1alpha1.ChoNetworkList{}), // for its DNS setting
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("chonetwork").
		Build(r)
	if err != nil {
		return err
	}
	if err := watchRules(mgr, c, r.networksOfGateway, gatewayKind); err != nil {
		return err
	}
	return watchRules(mgr, c, networkOf, httpRouteKind, pathKinds[1])
}

// networksOfGateway returns the ChoNetworks beside a gateway, or beside another one: whether they are Ready
// depends on it.
func (r *ChoNetworkReconciler) networksOfGateway(ctx context.Context, gateway client.Object) []reconcile.Request {
	return r.networksIn(ctx, gateway.GetNamespace())
}

func (r *ChoNetworkReconciler) networksOfSandbox(ctx context.Context, sandbox client.Object) []reconcile.Request {
	if sandbox, ok := sandbox.(*choristerv1alpha1.ChoSandbox); ok {
		return r.networksIn(ctx, ownership.ForSandbox(sandbox).Namespace)
	}
	return nil
}

func (r *ChoNetworkReconciler) networksIn(ctx context.Context, namespace string) []reconcile.Request {
	list := &choristerv1alpha1.ChoNetworkList{}
	if err := r.List(ctx, list, client.InNamespace(namespace)); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list ChoNetworks", "namespace", namespace)
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return requests
}

// networkOf maps a rule to the ChoNetwork that its name says it is for. That one may not
// exist: then nothing declares the rule, and it goes.
func networkOf(_ context.Context, object client.Object) []reconcile.Request {
	if name := networkOfRule(object.GetName()); name != "" {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: object.GetNamespace(), Name: name}}}
	}
	return nil
}
