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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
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
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	sandboxFinalizerName = choristerv1alpha1.SandboxFinalizer
	labelSandbox         = ownership.LabelSandbox

	// hoursPerMonth is used for FinOps monthly cost estimation (730h/month).
	hoursPerMonth = 730.0
	// sandboxRequeueInterval is how often sandboxes are re-checked for idle detection.
	sandboxRequeueInterval = 1 * time.Hour

	// conditionIdleWarning is True while the owner of a sandbox has to do something to
	// keep it, for at least idleWarningTime.
	conditionIdleWarning = "IdleWarning"
	idleWarningTime      = 24 * time.Hour
)

// ChoSandboxReconciler reconciles a ChoSandbox object
type ChoSandboxReconciler struct {
	client.Client
	Scheme         *runtime.Scheme
	ClusterClients multicluster.ClientFactory
	AuditLogger    audit.Logger
	APIReader      client.Reader // not from a cache
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chosandboxes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chosandboxes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chosandboxes/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chocomputes,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=choqueues,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chocaches,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chostorages,verbs=get;list;watch

// SandboxNamespace returns the namespace name for a sandbox.
func SandboxNamespace(app, domain, name string) string {
	return ownership.SandboxNamespace(app, domain, name)
}

// Reconcile moves the cluster state to match the desired ChoSandbox spec.
func (r *ChoSandboxReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	sandbox := &choristerv1alpha1.ChoSandbox{}
	if err := r.Get(ctx, req.NamespacedName, sandbox); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if r.AuditLogger == nil {
		return ctrl.Result{}, errNoAuditLogger
	}

	nsName := SandboxNamespace(sandbox.Spec.Application, sandbox.Spec.Domain, sandbox.Spec.Name)

	// Handle deletion via finalizer
	if !sandbox.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(sandbox, sandboxFinalizerName) {
			targetClient, _, err := r.resolveTargetClient(ctx, sandbox)
			if err != nil { // Its namespace would stay there, and nobody would know.
				return r.notConnected(ctx, sandbox, err)
			}
			if err := checkSandboxNamespace(ctx, r.Client, targetClient, sandbox, nsName); err != nil {
				return ctrl.Result{}, err
			}
			// Until the log has the deletion, the namespace stays, and what others open in it is undone.
			var closeErr error
			refused, err := r.checkNamespace(ctx, sandbox, targetClient)
			if err != nil {
				return ctrl.Result{}, err
			}
			if sandbox.Status.Namespace == nsName && refused == nil { // Otherwise somebody else's is there now.
				if closeErr = r.keepSandboxClosed(ctx, sandbox, nsName, targetClient); errors.IsConflict(closeErr) {
					return ctrl.Result{}, closeErr
				}
			}
			// What happened to the components since the last look. From when the namespace goes on,
			// they go with it.
			if sandbox.Status.Namespace == nsName && sandbox.Status.NamespaceUID != "" {
				if _, err := r.auditComponents(ctx, sandbox, nsName, targetClient); err != nil {
					return ctrl.Result{}, goerrors.Join(closeErr, err)
				}
			}
			if err := auditSandboxEnd(ctx, r.Client, r.AuditLogger, sandbox); err != nil {
				return ctrl.Result{}, goerrors.Join(closeErr, err)
			}
			recorded := func(*corev1.Namespace) error {
				sandbox.Status.NamespaceUID = "" // From here on, chorister deletes it.
				return r.Status().Update(ctx, sandbox)
			}
			if err := deleteClaimed(ctx, targetClient, ownership.ForSandbox(sandbox), recorded); err != nil {
				return ctrl.Result{}, err
			}
			log.Info("Cleaned up sandbox namespace", "namespace", nsName)

			if err := patchFinalizer(ctx, r.Client, sandbox, sandboxFinalizerName, controllerutil.RemoveFinalizer); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(sandbox, sandboxFinalizerName) {
		if err := patchFinalizer(ctx, r.Client, sandbox, sandboxFinalizerName, controllerutil.AddFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Get(ctx, req.NamespacedName, sandbox); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err := freeDeclared(ctx, r.Client, sandbox); err != nil {
		return ctrl.Result{}, err
	}

	// Look up parent ChoApplication for sandbox policies
	app := r.lookupApplication(ctx, sandbox)

	// Before anything that can fail or wait: whoever has the sandbox loses it on time.
	if ended, err := r.endIdle(ctx, sandbox, app); ended || err != nil {
		return ctrl.Result{}, err
	}

	// Determine the target cluster client for workload resources.
	targetClient, targetClusterName, err := r.resolveTargetClient(ctx, sandbox)
	if err != nil {
		return r.notConnected(ctx, sandbox, err)
	}

	if err := checkSandboxNamespace(ctx, r.Client, targetClient, sandbox, nsName); err != nil {
		return ctrl.Result{}, err
	}

	// Refused before it is recorded as created, because it won't be.
	refused, err := r.checkNamespace(ctx, sandbox, targetClient)
	if err != nil {
		return ctrl.Result{}, err
	}
	if refused != nil {
		if err := auditSandbox(ctx, r.Client, r.AuditLogger, sandbox, refused); err != nil {
			return ctrl.Result{}, err
		}
		r.reportRefusal(ctx, sandbox, refused)
		return ctrl.Result{}, refused
	}

	// A sandbox that is on record is closed again first, if somebody opened it: that
	// doesn't wait for the audit log, and it goes for one over budget too, because that
	// stays running. Creating one waits.
	exists := sandbox.Status.Namespace == nsName
	if exists {
		if err := r.ensureSandboxIsolation(ctx, sandbox, nsName, targetClient); errors.IsConflict(err) {
			return ctrl.Result{}, err
		} else if err != nil {
			return ctrl.Result{}, goerrors.Join(err, deliverAudit(ctx, r.Client, r.AuditLogger, sandbox))
		}
	}

	cost, costErr := r.estimateSandboxCost(ctx, targetClient, nsName)
	if costErr != nil {
		log.Error(costErr, "Could not estimate the cost of the sandbox", "name", sandbox.Name)
	}
	sandbox.Status.EstimatedMonthlyCost = cost

	// Checked before the namespace is created. If the check fails, nobody knows whether
	// there is money left, so the sandbox stops too.
	over, checkErr := r.checkDomainBudget(ctx, targetClient, sandbox, app)
	if over != nil {
		if checkErr == nil {
			sandbox.Status.Phase = "BudgetExceeded"
		}
		setCondition(&sandbox.Status.Conditions, *over)
		if !exists {
			ready := *over
			ready.Type, ready.Status = "Ready", metav1.ConditionFalse
			setCondition(&sandbox.Status.Conditions, ready)
		}
		if err := r.Status().Update(ctx, sandbox); err != nil {
			return ctrl.Result{}, err
		}
		// One that is there already can still change, and its new owner waits for the log.
		again := sandboxRequeueInterval
		if !exists {
			err = deliverAudit(ctx, r.Client, r.AuditLogger, sandbox)
		} else if err = auditSandbox(ctx, r.Client, r.AuditLogger, sandbox, nil); err == nil {
			again, err = r.auditComponents(ctx, sandbox, nsName, targetClient)
		}
		return ctrl.Result{RequeueAfter: again}, goerrors.Join(checkErr, err)
	}
	meta.RemoveStatusCondition(&sandbox.Status.Conditions, conditionBudgetExceeded)

	if !exists {
		// The namespace of one with this name that was just deleted takes a while to go. Begun in it, this one would look as if
		// somebody had taken away the seal that a new sandbox gets, see sealNewSandbox.
		if ns, err := liveNamespace(ctx, targetClient, nsName); err != nil {
			return ctrl.Result{}, err
		} else if !ns.DeletionTimestamp.IsZero() {
			setCondition(&sandbox.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "NamespaceGoes", ObservedGeneration: sandbox.Generation,
				Message: fmt.Sprintf("Namespace %s of an earlier sandbox with this name is being deleted. chorister makes this one as soon as that is gone", nsName)})
			return ctrl.Result{RequeueAfter: goneCheckInterval}, r.Status().Update(ctx, sandbox)
		}
	}

	// Saved with the record of the creation, so that the namespace can be found again if
	// making it fails half way and the registered clusters change.
	sandbox.Status.Cluster = targetClusterName
	if err := sealNewSandbox(ctx, targetClient, sandbox, nsName); err != nil {
		return ctrl.Result{}, err
	}
	if err := auditSandbox(ctx, r.Client, r.AuditLogger, sandbox, nil); err != nil {
		return ctrl.Result{}, err
	}

	// Ensure the sandbox namespace and its policies on the target cluster.
	if !exists {
		if err := r.ensureSandboxIsolation(ctx, sandbox, nsName, targetClient); err != nil {
			return ctrl.Result{}, err
		}
		if err := deliverAudit(ctx, r.Client, r.AuditLogger, sandbox); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Initialize lastApplyTime if not set
	if sandbox.Status.LastApplyTime == nil {
		now := metav1.Now()
		sandbox.Status.LastApplyTime = &now
	}

	// Update status
	sandbox.Status.Namespace = nsName
	sandbox.Status.Phase = "Active"
	if err := noteSandboxNamespace(ctx, targetClient, sandbox, nsName); err != nil {
		return ctrl.Result{}, err
	}
	ready, err := r.readyCondition(ctx, sandbox, nsName, targetClient)
	if err != nil {
		return ctrl.Result{}, err
	}
	setCondition(&sandbox.Status.Conditions, ready)
	if err := r.Status().Update(ctx, sandbox); err != nil {
		return ctrl.Result{}, err
	}

	again, err := r.auditComponents(ctx, sandbox, nsName, targetClient)
	if err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoSandbox", "name", sandbox.Name, "namespace", nsName)
	if ready.Status != metav1.ConditionTrue {
		again = min(again, time.Minute)
	}
	return lookAgain(sandbox, ctrl.Result{RequeueAfter: again}), nil
}

// endIdle deletes a sandbox in which nobody has changed a component for longer than the
// application allows, and says so in the status for a day before. What it can't know
// doesn't count as idle. The rights in it end with that, while its namespace stays until
// the audit log has the reason, see auditSandboxEnd.
func (r *ChoSandboxReconciler) endIdle(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, app *choristerv1alpha1.ChoApplication) (ended bool, err error) {
	if app != nil && !onRecord(app) && len(unedited(app)) == 0 {
		return false, nil // Soon it is. A warning stays, or its day would begin again with each edit.
	}
	if sandbox.Status.LastApplyTime == nil || app == nil || app.Spec.Policy.Sandbox == nil || app.Spec.Policy.Sandbox.MaxIdleDays == nil ||
		*app.Spec.Policy.Sandbox.MaxIdleDays <= 0 {
		meta.RemoveStatusCondition(&sandbox.Status.Conditions, conditionIdleWarning)
		return false, nil
	}
	since, unknown, err := r.seesActivitySince(ctx, sandbox)
	if err != nil {
		return false, err
	}
	if changed := uneditedParts(app); len(changed) > 0 {
		unknown = "its application changed although nobody edited it, so the number of days may be one that nobody wrote: " + redact.Join(changed, ", ")
	}
	if unknown != "" {
		setCondition(&sandbox.Status.Conditions, metav1.Condition{
			Type:               conditionIdleWarning,
			Status:             metav1.ConditionUnknown,
			Reason:             "ActivityNotSeen",
			Message:            "chorister doesn't remove this sandbox now, however long nobody uses it, because it can't know that: " + unknown,
			ObservedGeneration: sandbox.Generation,
		})
		return false, nil
	}
	if sandbox.Status.LastApplyTime.After(since) {
		since = sandbox.Status.LastApplyTime.Time
	}
	maxIdleDays := *app.Spec.Policy.Sandbox.MaxIdleDays
	end := since.Add(time.Duration(maxIdleDays) * 24 * time.Hour)
	if time.Until(end) > idleWarningTime {
		meta.RemoveStatusCondition(&sandbox.Status.Conditions, conditionIdleWarning)
		return false, nil
	}
	// The owner always has a day to see this, also if the application allows fewer days
	// since a moment ago or no controller was there to say it in time.
	warned := time.Now()
	if warning := meta.FindStatusCondition(sandbox.Status.Conditions, conditionIdleWarning); warning != nil && warning.Status == metav1.ConditionTrue {
		warned = warning.LastTransitionTime.Time
	}
	if soonest := warned.Add(idleWarningTime); end.Before(soonest) {
		end = soonest
	}
	if time.Now().Before(end) {
		setCondition(&sandbox.Status.Conditions, metav1.Condition{
			Type:   conditionIdleWarning,
			Status: metav1.ConditionTrue,
			Reason: "ApproachingIdleThreshold",
			Message: fmt.Sprintf("chorister removes this sandbox with everything in it after %s, because nobody has changed a component in it since %s "+
				"and the application allows %d days. Any change of a component in it prevents that", end.UTC().Format(time.RFC3339), since.UTC().Format(time.RFC3339), maxIdleDays),
			ObservedGeneration: sandbox.Generation,
		})
		return false, nil
	}
	idle := time.Since(since)
	logf.FromContext(ctx).Info("Auto-destroying idle sandbox", "name", sandbox.Name, "idle", idle.String())
	sandbox.Status.Phase = "Destroying"
	setCondition(&sandbox.Status.Conditions, metav1.Condition{
		Type:               "IdleAutoDestroy",
		Status:             metav1.ConditionTrue,
		Reason:             "IdleThresholdExceeded",
		Message:            fmt.Sprintf("Sandbox idle for %s, exceeds max idle of %d days", idle.Truncate(time.Hour).String(), maxIdleDays),
		ObservedGeneration: sandbox.Generation,
	})
	if err := r.Status().Update(ctx, sandbox); err != nil {
		return true, err
	}
	return true, client.IgnoreNotFound(r.Delete(ctx, sandbox))
}

// seesActivitySince returns since when nobody can have used the sandbox without chorister
// noting it in lastApplyTime, or why it can't know that.
func (r *ChoSandboxReconciler) seesActivitySince(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox) (since time.Time, unknown string, err error) {
	if sandbox.Status.Cluster != "" {
		return since, "it is on another cluster, which doesn't tell chorister who changes something", nil
	}
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := r.List(ctx, clusters); err != nil {
		return since, "", err
	}
	for i := range clusters.Items {
		if meta.IsStatusConditionTrue(clusters.Items[i].Status.Conditions, conditionWebhooks) && isOurRecord(&clusters.Items[i]) {
			since = webhooksRightSince(&clusters.Items[i])
			break
		}
	}
	if since.IsZero() {
		return since, "no ChoCluster says that the webhooks are installed (condition " + conditionWebhooks + "), and they are what notes who changes something", nil
	}
	return since, "", nil
}

// reportRefusal says in the status that the namespace belongs to somebody else.
func (r *ChoSandboxReconciler) reportRefusal(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, err error) {
	if !ownership.IsRefused(err) {
		return
	}
	sandbox.Status.Phase = ""
	sandbox.Status.Namespace = ""
	setCondition(&sandbox.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reasonNamespaceRefused,
		Message:            err.Error(),
		ObservedGeneration: sandbox.Generation,
	})
	if updateErr := r.Status().Update(ctx, sandbox); updateErr != nil {
		logf.FromContext(ctx).Error(updateErr, "Failed to report the refused namespace in the status")
	}
}

// resolveTargetClient returns the client for the cluster of a sandbox and its name, which is
// empty for the home cluster. A sandbox stays where it was made, also if a cluster for
// sandboxes is registered later or not any more.
func (r *ChoSandboxReconciler) resolveTargetClient(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox) (c client.Client, cluster string, err error) {
	if r.ClusterClients == nil {
		return r.Client, "", nil
	}
	if neverMade(sandbox) && sandbox.DeletionTimestamp.IsZero() {
		c, cluster, err = r.ClusterClients.ClientForRole(ctx, multicluster.ClusterRoleSandbox)
	} else {
		cluster = sandbox.Status.Cluster
		c, err = r.ClusterClients.ClientFor(ctx, cluster)
	}
	return answering(ctx, r.Client, c, cluster, SandboxNamespace(sandbox.Spec.Application, sandbox.Spec.Domain, sandbox.Spec.Name), err)
}

// notConnected says in the status that chorister can't get to the cluster of the sandbox.
func (r *ChoSandboxReconciler) notConnected(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, err error) (ctrl.Result, error) {
	cond := clusterNotConnected("Ready", sandbox, err)
	if !sandbox.DeletionTimestamp.IsZero() {
		cond.Message += fmt.Sprintf(". The namespace %s may still run in %s. The deletion goes on once chorister gets there: "+
			"if it isn't registered any more, register it again under spec.clusters of the ChoCluster. If it is gone for good, an administrator "+
			"takes chorister's webhooks away for a moment, which goes on record, and removes the finalizer of the sandbox. chorister puts the webhooks back",
			SandboxNamespace(sandbox.Spec.Application, sandbox.Spec.Domain, sandbox.Spec.Name), clusterText(sandbox.Status.Cluster))
	}
	setCondition(&sandbox.Status.Conditions, cond)
	return ctrl.Result{RequeueAfter: clusterRetryInterval}, r.Status().Update(ctx, sandbox)
}

// checkNamespace tells why the sandbox can't have its namespace, or returns nil.
func (r *ChoSandboxReconciler) checkNamespace(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, targetClient client.Client) (refused, err error) {
	claim := ownership.ForSandbox(sandbox)
	ns := &corev1.Namespace{}
	if err := targetClient.Get(ctx, types.NamespacedName{Name: claim.Namespace}, ns); errors.IsNotFound(err) {
		ns = nil
	} else if err != nil {
		return nil, err
	}
	return claim.Check(ns), nil
}

// ensureSandboxIsolation creates the sandbox namespace and its policies, or puts
// back what is missing or changed.
func (r *ChoSandboxReconciler) ensureSandboxIsolation(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, nsName string, targetClient client.Client) error {
	err := ensureIsolatedNamespace(ctx, r.Client, targetClient, sandbox, ownership.ForSandbox(sandbox))
	if errors.IsConflict(err) || ownership.IsRefused(err) {
		return err
	}
	// Also if a changed label of the namespace has to wait because the status can't be saved: the policies don't, see unsaved.go.
	return goerrors.Join(err, r.keepSandboxClosed(ctx, sandbox, nsName, targetClient))
}

// keepSandboxClosed creates the policies of a sandbox, or puts back what is missing or
// changed. Events about what others changed are saved for the next deliverAudit.
func (r *ChoSandboxReconciler) keepSandboxClosed(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, nsName string, targetClient client.Client) error {
	dns, err := compiler.ClusterDNS(ctx, r.Client)
	if err != nil {
		return err
	}
	databases, err := compiler.ReadDatabases(ctx, targetClient, client.InNamespace(nsName))
	if err != nil {
		return err
	}
	databases.Bucket = nil // Nobody backs up a sandbox.
	labels := map[string]string{labelApplication: sandbox.Spec.Application, labelSandbox: sandbox.Spec.Name}
	wanted := []*unstructured.Unstructured{
		toUnstructured(compiler.CompileDefaultDeny(nsName, labels)),
		toUnstructured(compiler.CompileAllowSameNamespace(nsName, labels)),
		toUnstructured(compiler.CompileAllowDNS(nsName, labels, dns)),
	}
	for _, policy := range compiler.CompileDatabaseAccess(nsName, labels, databases, dns) {
		wanted = append(wanted, toUnstructured(policy))
	}
	keeper := &ruleKeeper{home: r.Client, target: placedFor(targetClient, sandbox), obj: sandbox}
	oldErr := keeper.endOldOwner(ctx, sandbox, nsName) // Until that works, the new owner isn't put on record.
	keeper.checks = []foreignCheck{{onlyMemberships, func(ctx context.Context) ([]*unstructured.Unstructured, error) {
		return keeper.foreignRights(ctx, []string{nsName}, func(m *choristerv1alpha1.ChoDomainMembership, _ string) string {
			if m.Namespace == sandbox.Namespace && m.Spec.Application == sandbox.Spec.Application &&
				m.Spec.Domain == sandbox.Spec.Domain && m.Spec.Identity == sandbox.Spec.Owner {
				return roleToClusterRole(m.Spec.Role)
			}
			return ""
		})
	}}}
	inspectErr := keeper.inspect(ctx, wanted, []string{nsName})
	if errors.IsConflict(inspectErr) {
		return inspectErr
	}
	if inspectErr == nil {
		inspectErr = keeper.remove(ctx, wanted)
	}
	return goerrors.Join(oldErr, inspectErr, keeper.write(ctx, wanted))
}

// readyCondition reports the sandbox as ready unless something in it gets around
// its network policies.
func (r *ChoSandboxReconciler) readyCondition(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, nsName string, targetClient client.Client) (metav1.Condition, error) {
	condition := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "NamespaceReady",
		Message:            fmt.Sprintf("Sandbox namespace %s is ready", nsName),
		ObservedGeneration: sandbox.Generation,
	}
	pods, err := hostNetworkPods(ctx, targetClient, nsName)
	if err != nil {
		return condition, err
	}
	if len(pods) > 0 {
		condition.Status = metav1.ConditionFalse
		condition.Reason = "HostNetworkPods"
		condition.Message = fmt.Sprintf("Pods %s use the network of the node, where no network policy applies. "+
			"They started before this was forbidden here and keep running until someone deletes them", redact.Join(pods, ", "))
	}
	return condition, nil
}

// lookupApplication finds the parent ChoApplication in the sandbox's namespace.
func (r *ChoSandboxReconciler) lookupApplication(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox) *choristerv1alpha1.ChoApplication {
	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      sandbox.Spec.Application,
		Namespace: sandbox.Namespace,
	}, app); err != nil {
		return nil
	}
	return app
}

// conditionBudgetExceeded is there while a sandbox is stopped because of the budget of its
// domain: True if that is used up, Unknown if the cost can't be calculated.
const conditionBudgetExceeded = "BudgetExceeded"

// checkDomainBudget returns nil if the sandboxes of the domain stay within its budget. If
// not, or if it can't tell because of err, it returns the condition that says so.
func (r *ChoSandboxReconciler) checkDomainBudget(ctx context.Context, target client.Reader, sandbox *choristerv1alpha1.ChoSandbox, app *choristerv1alpha1.ChoApplication) (over *metav1.Condition, err error) {
	if app == nil || app.Spec.Policy.Sandbox == nil || ptr.Deref(app.Spec.Policy.Sandbox.DefaultBudgetPerDomain, 0) <= 0 {
		return nil, nil
	}
	budget := float64(*app.Spec.Policy.Sandbox.DefaultBudgetPerDomain)
	total, err := r.domainCost(ctx, target, sandbox)
	if err != nil {
		return &metav1.Condition{
			Type:               conditionBudgetExceeded,
			Status:             metav1.ConditionUnknown,
			Reason:             "BudgetCheckFailed",
			Message:            fmt.Sprintf("Could not calculate what the sandboxes of domain %s cost: %v", sandbox.Spec.Domain, err),
			ObservedGeneration: sandbox.Generation,
		}, err
	}
	if total <= budget {
		return nil, nil
	}
	return &metav1.Condition{
		Type:               conditionBudgetExceeded,
		Status:             metav1.ConditionTrue,
		Reason:             "DomainBudgetExceeded",
		Message:            fmt.Sprintf("Domain sandbox budget exceeded: total $%.2f exceeds budget $%.2f", total, budget),
		ObservedGeneration: sandbox.Generation,
	}, nil
}

// domainCost is what all sandboxes of the domain of sandbox cost in a month.
func (r *ChoSandboxReconciler) domainCost(ctx context.Context, target client.Reader, sandbox *choristerv1alpha1.ChoSandbox) (float64, error) {
	rates, err := r.costRates(ctx)
	if err != nil {
		return 0, err
	}
	sandboxes := &choristerv1alpha1.ChoSandboxList{}
	if err := r.List(ctx, sandboxes, client.InNamespace(sandbox.Namespace)); err != nil {
		return 0, fmt.Errorf("listing ChoSandboxes: %w", err)
	}
	var total float64
	for _, s := range sandboxes.Items {
		if s.Spec.Application != sandbox.Spec.Application || s.Spec.Domain != sandbox.Spec.Domain {
			continue
		}
		reader := target
		if s.Status.Cluster != sandbox.Status.Cluster { // Then target may not have it, which would look like no cost.
			if reader, _, err = r.resolveTargetClient(ctx, &s); err != nil {
				return 0, fmt.Errorf("sandbox %s: %w", s.Name, err)
			}
		}
		cost, err := monthlyCost(ctx, reader, SandboxNamespace(s.Spec.Application, s.Spec.Domain, s.Spec.Name), rates)
		if err != nil {
			return 0, err
		}
		total += cost
	}
	return total, nil
}

// estimateSandboxCost returns what the status shows, nothing if that can't be calculated.
func (r *ChoSandboxReconciler) estimateSandboxCost(ctx context.Context, target client.Reader, namespace string) (string, error) {
	rates, err := r.costRates(ctx)
	if err != nil {
		return "", err
	}
	cost, err := monthlyCost(ctx, target, namespace, rates)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%.2f", cost), nil
}

// costRates returns the rates in the ChoCluster. What has no rate costs nothing.
func (r *ChoSandboxReconciler) costRates(ctx context.Context) (choristerv1alpha1.CostRates, error) {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := r.List(ctx, clusters); err != nil {
		return choristerv1alpha1.CostRates{}, fmt.Errorf("listing ChoClusters: %w", err)
	}
	if len(clusters.Items) == 0 || clusters.Items[0].Spec.FinOps == nil || clusters.Items[0].Spec.FinOps.Rates == nil {
		return choristerv1alpha1.CostRates{}, nil
	}
	return *clusters.Items[0].Spec.FinOps.Rates, nil
}

// monthlyCost adds up what the components in namespace ask for, at rates.
func monthlyCost(ctx context.Context, c client.Reader, namespace string, rates choristerv1alpha1.CostRates) (float64, error) {
	content, err := readPromotionContent(ctx, c, namespace)
	if err != nil {
		return 0, err
	}
	const gb = 1 << 30
	var cost float64
	for _, r := range content {
		one, count, err := requestedBy(r.object)
		if err != nil {
			return 0, fmt.Errorf("%s %s in %s: %w", r.kind, r.object.GetName(), namespace, err)
		}
		at := func(rate *resource.Quantity, name corev1.ResourceName) float64 {
			quantity := one[name]
			if rate == nil {
				return 0
			}
			return rate.AsApproximateFloat64() * max(0, quantity.AsApproximateFloat64())
		}
		// Kubernetes refuses a size below zero, and here it mustn't make room for others.
		cost += max(0, float64(count)) * (at(rates.CPUPerHour, corev1.ResourceCPU)*hoursPerMonth +
			at(rates.MemoryPerGBHour, corev1.ResourceMemory)/gb*hoursPerMonth +
			at(rates.StoragePerGBMonth, corev1.ResourceStorage)/gb)
	}
	return cost, nil
}

// requestedBy returns what one instance of a component asks of the cluster, with its
// volume as storage, and how many instances there are.
func requestedBy(obj client.Object) (one corev1.ResourceList, count int32, err error) {
	var resources corev1.ResourceRequirements
	var volume resource.Quantity
	count = 1
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoCompute:
		resources = computeResources(o)
		count = ptr.Deref(o.Spec.Replicas, 1)
		if o.Spec.Autoscaling != nil {
			count = max(count, o.Spec.Autoscaling.MinReplicas)
		}
	case *choristerv1alpha1.ChoDatabase:
		cpu, memory := dbProfileResources(o.Spec.Size)
		resources.Requests = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(memory)}
		volume = resource.MustParse(validation.DatabaseVolume(o.Spec.Size)) // from a list of ours
		if o.Spec.HA {
			count = 2
		}
	case *choristerv1alpha1.ChoQueue:
		if o.Spec.Type == "streaming" {
			return nil, 0, nil // chorister can't make one yet
		}
		resources = queueResources(o)
		volume, err = queueVolumeSize(o)
	case *choristerv1alpha1.ChoCache:
		resources, count = cacheResources(o), cacheReplicas(o)
		if cachePersists(o) {
			volume, err = cacheVolumeSize(o)
		}
	case *choristerv1alpha1.ChoStorage:
		if o.Spec.Size != nil && usesDisk(o) { // the same for buckets
			volume = *o.Spec.Size
		}
	}
	if err != nil {
		return nil, 0, fmt.Errorf("size of the volume %w", err)
	}
	one = corev1.ResourceList{corev1.ResourceStorage: volume}
	for _, name := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
		quantity, ok := resources.Requests[name]
		if !ok {
			quantity = resources.Limits[name] // as Kubernetes does
		}
		one[name] = quantity
	}
	return one, count, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoSandboxReconciler) SetupWithManager(mgr ctrl.Manager) error {
	sandboxes := ctrl.NewControllerManagedBy(mgr).
		WithEventFilter(seesDeletions).
		WithOptions(closesOnTime()).
		For(&choristerv1alpha1.ChoSandbox{}).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.sandboxesOf)).
		Watches(&choristerv1alpha1.ChoCluster{}, enqueueAll(r.Client, &choristerv1alpha1.ChoSandboxList{}), // for its DNS setting
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// For its budget and its idle days. Those count once the edit is on record.
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.sandboxesOfApplication),
			builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, getsOnRecord))).
		// One that goes leaves its part of the budget to the others.
		Watches(&choristerv1alpha1.ChoSandbox{}, handler.EnqueueRequestsFromMapFunc(r.sandboxesOfDomain), builder.WithPredicates(goes)).
		Named("chosandbox")
	// The audit log tells of every change of a component. The first database also brings a policy
	// with it, and the last one takes it away. And what a component costs counts for the whole domain.
	for _, object := range []client.Object{&choristerv1alpha1.ChoCompute{}, &choristerv1alpha1.ChoDatabase{},
		&choristerv1alpha1.ChoQueue{}, &choristerv1alpha1.ChoCache{}, &choristerv1alpha1.ChoStorage{}} {
		sandboxes.Watches(object, handler.EnqueueRequestsFromMapFunc(r.sandboxesOfComponent), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	c, err := sandboxes.Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, r.sandboxesOf, append([]schema.GroupVersionKind{clusterPolicyKind, roleBindingKind, roleKind}, pathKinds...)...)
}

// sandboxesOf maps a namespace, or an object in it, to its sandbox, and a cluster-wide
// policy to all sandboxes. It hears nothing from other clusters: a sandbox there is looked
// at every sandboxRequeueInterval.
func (r *ChoSandboxReconciler) sandboxesOf(ctx context.Context, object client.Object) []reconcile.Request {
	namespace := object.GetNamespace()
	if _, ok := object.(*corev1.Namespace); ok {
		namespace = object.GetName()
	}
	return requestsFor(r.sandboxesWhere(ctx, func(s *choristerv1alpha1.ChoSandbox) bool {
		return namespace == "" || ownership.ForSandbox(s).Namespace == namespace
	}))
}

// sandboxesOfComponent maps a component to its sandbox and the others that share its budget.
func (r *ChoSandboxReconciler) sandboxesOfComponent(ctx context.Context, component client.Object) []reconcile.Request {
	for _, s := range r.sandboxesWhere(ctx, func(s *choristerv1alpha1.ChoSandbox) bool {
		return ownership.ForSandbox(s).Namespace == component.GetNamespace()
	}) {
		return r.sandboxesOfDomain(ctx, &s)
	}
	return nil
}

// sandboxesOfDomain maps a sandbox to all of its domain, which share a budget.
func (r *ChoSandboxReconciler) sandboxesOfDomain(ctx context.Context, object client.Object) []reconcile.Request {
	sandbox := object.(*choristerv1alpha1.ChoSandbox)
	return requestsFor(r.sandboxesWhere(ctx, func(s *choristerv1alpha1.ChoSandbox) bool {
		return s.Spec.Application == sandbox.Spec.Application && s.Spec.Domain == sandbox.Spec.Domain
	}, client.InNamespace(sandbox.Namespace)))
}

// sandboxesOfApplication maps an application to its sandboxes.
func (r *ChoSandboxReconciler) sandboxesOfApplication(ctx context.Context, app client.Object) []reconcile.Request {
	return requestsFor(r.sandboxesWhere(ctx, func(s *choristerv1alpha1.ChoSandbox) bool {
		return s.Spec.Application == app.GetName()
	}, client.InNamespace(app.GetNamespace())))
}

func (r *ChoSandboxReconciler) sandboxesWhere(ctx context.Context, fits func(*choristerv1alpha1.ChoSandbox) bool, options ...client.ListOption) []choristerv1alpha1.ChoSandbox {
	list := &choristerv1alpha1.ChoSandboxList{}
	if err := r.List(ctx, list, options...); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list the sandboxes that depend on a changed object")
		return nil
	}
	return slices.DeleteFunc(list.Items, func(s choristerv1alpha1.ChoSandbox) bool { return !fits(&s) })
}

func requestsFor(sandboxes []choristerv1alpha1.ChoSandbox) []reconcile.Request {
	requests := make([]reconcile.Request, 0, len(sandboxes))
	for i := range sandboxes {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&sandboxes[i])})
	}
	return requests
}
