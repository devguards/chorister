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
	"math"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const (
	sandboxFinalizerName = "chorister.dev/sandbox-cleanup"
	labelSandbox         = ownership.LabelSandbox

	// hoursPerMonth is used for FinOps monthly cost estimation (730h/month).
	hoursPerMonth = 730.0
	// sandboxRequeueInterval is how often sandboxes are re-checked for idle detection.
	sandboxRequeueInterval = 1 * time.Hour
)

// ChoSandboxReconciler reconciles a ChoSandbox object
type ChoSandboxReconciler struct {
	client.Client
	Scheme         *runtime.Scheme
	ClusterClients multicluster.ClientFactory
	AuditLogger    audit.Logger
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
			targetClient, _ := r.resolveTargetClient(ctx)
			// Until the log has the deletion, the namespace stays, and what others open in it is undone.
			var closeErr error
			if sandbox.Status.Namespace == nsName {
				if closeErr = r.keepSandboxClosed(ctx, sandbox, nsName, targetClient); errors.IsConflict(closeErr) {
					return ctrl.Result{}, closeErr
				}
			}
			if err := auditSandboxEnd(ctx, r.Client, r.AuditLogger, sandbox); err != nil {
				return ctrl.Result{}, goerrors.Join(closeErr, err)
			}
			recorded := func(*corev1.Namespace) error { return nil }
			if err := deleteClaimed(ctx, targetClient, ownership.ForSandbox(sandbox), recorded); err != nil {
				return ctrl.Result{}, err
			}
			log.Info("Cleaned up sandbox namespace", "namespace", nsName)

			controllerutil.RemoveFinalizer(sandbox, sandboxFinalizerName)
			if err := r.Update(ctx, sandbox); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(sandbox, sandboxFinalizerName) {
		controllerutil.AddFinalizer(sandbox, sandboxFinalizerName)
		if err := r.Update(ctx, sandbox); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Get(ctx, req.NamespacedName, sandbox); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Look up parent ChoApplication for sandbox policies
	app := r.lookupApplication(ctx, sandbox)

	// Before anything that can fail or wait: whoever has the sandbox loses it on time.
	if ended, err := r.endIdle(ctx, sandbox, app); ended || err != nil {
		return ctrl.Result{}, err
	}

	// Determine the target cluster client for workload resources.
	targetClient, targetClusterName := r.resolveTargetClient(ctx)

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
		if err := r.ensureSandboxIsolation(ctx, sandbox, app, nsName, targetClient); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Phase 20.3: Budget enforcement — check before creating namespace
	if app != nil && app.Spec.Policy.Sandbox != nil && app.Spec.Policy.Sandbox.DefaultBudgetPerDomain != nil {
		exceeded, totalCost, budget, err := r.checkDomainBudget(ctx, sandbox, app)
		if err != nil {
			log.Error(err, "Could not check domain budget")
		} else if exceeded {
			sandbox.Status.Phase = "BudgetExceeded"
			setCondition(&sandbox.Status.Conditions, metav1.Condition{
				Type:               "BudgetExceeded",
				Status:             metav1.ConditionTrue,
				Reason:             "DomainBudgetExceeded",
				Message:            fmt.Sprintf("Domain sandbox budget exceeded: total $%.2f exceeds budget $%.2f", totalCost, budget),
				ObservedGeneration: sandbox.Generation,
			})
			if err := r.Status().Update(ctx, sandbox); err != nil {
				return ctrl.Result{}, err
			}
			// One that is there already can still change, and its new owner waits for the log.
			if exists {
				return ctrl.Result{RequeueAfter: sandboxRequeueInterval}, auditSandbox(ctx, r.Client, r.AuditLogger, sandbox, nil)
			}
			return ctrl.Result{RequeueAfter: sandboxRequeueInterval}, deliverAudit(ctx, r.Client, r.AuditLogger, sandbox)
		}
	}

	if err := auditSandbox(ctx, r.Client, r.AuditLogger, sandbox, nil); err != nil {
		return ctrl.Result{}, err
	}

	// Ensure the sandbox namespace and its policies on the target cluster.
	if !exists {
		if err := r.ensureSandboxIsolation(ctx, sandbox, app, nsName, targetClient); err != nil {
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

	// Phase 20.2: Estimate sandbox cost
	estimatedCost := r.estimateSandboxCost(ctx, sandbox, nsName)
	sandbox.Status.EstimatedMonthlyCost = fmt.Sprintf("%.2f", estimatedCost)

	// Update status
	sandbox.Status.Namespace = nsName
	sandbox.Status.Cluster = targetClusterName
	if sandbox.Status.Phase != "BudgetExceeded" && sandbox.Status.Phase != "Destroying" {
		sandbox.Status.Phase = "Active"
	}
	ready, err := r.readyCondition(ctx, sandbox, nsName, targetClient)
	if err != nil {
		return ctrl.Result{}, err
	}
	setCondition(&sandbox.Status.Conditions, ready)
	if err := r.Status().Update(ctx, sandbox); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoSandbox", "name", sandbox.Name, "namespace", nsName)
	if ready.Status != metav1.ConditionTrue {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	return ctrl.Result{RequeueAfter: sandboxRequeueInterval}, nil
}

// endIdle deletes a sandbox that nobody has applied anything to for longer than the
// application allows, and warns a day before. The rights in it end with that, while its
// namespace stays until the audit log has the reason, see auditSandboxEnd.
func (r *ChoSandboxReconciler) endIdle(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, app *choristerv1alpha1.ChoApplication) (ended bool, err error) {
	if sandbox.Status.LastApplyTime == nil || app == nil || app.Spec.Policy.Sandbox == nil || app.Spec.Policy.Sandbox.MaxIdleDays == nil {
		return false, nil
	}
	maxIdleDays := *app.Spec.Policy.Sandbox.MaxIdleDays
	idle := time.Since(sandbox.Status.LastApplyTime.Time)
	threshold := time.Duration(maxIdleDays) * 24 * time.Hour
	switch {
	case maxIdleDays <= 0 || idle < threshold-24*time.Hour:
		return false, nil
	case idle < threshold:
		setCondition(&sandbox.Status.Conditions, metav1.Condition{
			Type:               "IdleWarning",
			Status:             metav1.ConditionTrue,
			Reason:             "ApproachingIdleThreshold",
			Message:            fmt.Sprintf("Sandbox idle for %s, will be auto-destroyed after %d days", idle.Truncate(time.Hour).String(), maxIdleDays),
			ObservedGeneration: sandbox.Generation,
		})
		return false, nil
	}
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

// resolveTargetClient returns the client for sandbox workloads and the cluster name.
// If a sandbox-role cluster is registered, it returns that remote client.
// Otherwise it falls back to the local (home) client with an empty cluster name.
func (r *ChoSandboxReconciler) resolveTargetClient(ctx context.Context) (client.Client, string) {
	if r.ClusterClients == nil {
		return r.Client, ""
	}
	c, err := r.ClusterClients.ClientForRole(ctx, multicluster.ClusterRoleSandbox)
	if err != nil {
		return r.Client, ""
	}
	// If the returned client is the same as local, we're in single-cluster mode.
	if c == r.ClusterClients.Local() {
		return r.Client, ""
	}
	// Find the cluster name for the sandbox role.
	name := r.resolveClusterNameForRole(ctx, multicluster.ClusterRoleSandbox)
	return c, name
}

// resolveClusterNameForRole looks up the ChoCluster to find the first cluster name with the given role.
func (r *ChoSandboxReconciler) resolveClusterNameForRole(ctx context.Context, role multicluster.ClusterRole) string {
	clusterList := &choristerv1alpha1.ChoClusterList{}
	if err := r.List(ctx, clusterList); err != nil || len(clusterList.Items) == 0 {
		return ""
	}
	for _, entry := range clusterList.Items[0].Spec.Clusters {
		if entry.Role == string(role) {
			return entry.Name
		}
	}
	return ""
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
// back what is missing or changed. app is nil when the application is unknown.
func (r *ChoSandboxReconciler) ensureSandboxIsolation(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, app *choristerv1alpha1.ChoApplication, nsName string, targetClient client.Client) error {
	psaLevel := "restricted"
	if app != nil {
		psaLevel = psaLevelForCompliance(app.Spec.Policy.Compliance)
	}
	if err := ensureIsolatedNamespace(ctx, targetClient, ownership.ForSandbox(sandbox), psaLevel); err != nil {
		return err
	}
	return r.keepSandboxClosed(ctx, sandbox, nsName, targetClient)
}

// keepSandboxClosed creates the policies of a sandbox, or puts back what is missing or
// changed. Events about what others changed are saved for the next deliverAudit.
func (r *ChoSandboxReconciler) keepSandboxClosed(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, nsName string, targetClient client.Client) error {
	labels := map[string]string{labelApplication: sandbox.Spec.Application, labelSandbox: sandbox.Spec.Name}
	wanted := []*unstructured.Unstructured{
		toUnstructured(compiler.CompileDefaultDeny(nsName, labels)),
		toUnstructured(compiler.CompileAllowSameNamespace(nsName, labels)),
		toUnstructured(compiler.CompileAllowDNS(nsName, labels)),
	}
	keeper := &ruleKeeper{home: r.Client, target: targetClient, obj: sandbox}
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
	return goerrors.Join(inspectErr, keeper.write(ctx, wanted))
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
			"They started before this was forbidden here and keep running until someone deletes them", strings.Join(pods, ", "))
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

// estimateSandboxCost calculates the estimated monthly cost of sandbox resources
// using cost rates from the ChoCluster.
func (r *ChoSandboxReconciler) estimateSandboxCost(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, nsName string) float64 {
	rates := r.lookupCostRates(ctx)
	if rates == nil {
		return 0
	}

	var totalCPUCores, totalMemoryGB, totalStorageGB float64

	// Sum ChoCompute resources
	computeList := &choristerv1alpha1.ChoComputeList{}
	if err := r.List(ctx, computeList, client.InNamespace(nsName)); err == nil {
		for _, c := range computeList.Items {
			cpu, mem := extractResourceRequests(c.Spec.Resources)
			replicas := float64(1)
			if c.Spec.Replicas != nil {
				replicas = float64(*c.Spec.Replicas)
			}
			totalCPUCores += cpu * replicas
			totalMemoryGB += mem * replicas
		}
	}

	// Sum ChoDatabase resources
	dbList := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.List(ctx, dbList, client.InNamespace(nsName)); err == nil {
		for _, d := range dbList.Items {
			cpu, mem := extractResourceRequests(d.Spec.Resources)
			instances := 1.0
			if d.Spec.HA {
				instances = 2.0
			}
			totalCPUCores += cpu * instances
			totalMemoryGB += mem * instances
			totalStorageGB += extractStorageGB(d.Spec.Resources)
		}
	}

	// Sum ChoQueue resources
	queueList := &choristerv1alpha1.ChoQueueList{}
	if err := r.List(ctx, queueList, client.InNamespace(nsName)); err == nil {
		for _, q := range queueList.Items {
			cpu, mem := extractResourceRequests(q.Spec.Resources)
			totalCPUCores += cpu
			totalMemoryGB += mem
			totalStorageGB += extractStorageGB(q.Spec.Resources)
		}
	}

	// Sum ChoCache resources
	cacheList := &choristerv1alpha1.ChoCacheList{}
	if err := r.List(ctx, cacheList, client.InNamespace(nsName)); err == nil {
		for _, c := range cacheList.Items {
			cpu, mem := extractResourceRequests(c.Spec.Resources)
			totalCPUCores += cpu
			totalMemoryGB += mem
		}
	}

	// Calculate monthly cost
	var cost float64
	if rates.CPUPerHour != nil {
		cost += totalCPUCores * rates.CPUPerHour.AsApproximateFloat64() * hoursPerMonth
	}
	if rates.MemoryPerGBHour != nil {
		cost += totalMemoryGB * rates.MemoryPerGBHour.AsApproximateFloat64() * hoursPerMonth
	}
	if rates.StoragePerGBMonth != nil {
		cost += totalStorageGB * rates.StoragePerGBMonth.AsApproximateFloat64()
	}

	return math.Round(cost*100) / 100
}

// lookupCostRates finds cost rates from the first ChoCluster in the cluster.
func (r *ChoSandboxReconciler) lookupCostRates(ctx context.Context) *choristerv1alpha1.CostRates {
	clusterList := &choristerv1alpha1.ChoClusterList{}
	if err := r.List(ctx, clusterList); err != nil || len(clusterList.Items) == 0 {
		return nil
	}
	cluster := &clusterList.Items[0]
	if cluster.Spec.FinOps == nil || cluster.Spec.FinOps.Rates == nil {
		return nil
	}
	return cluster.Spec.FinOps.Rates
}

// checkDomainBudget checks if creating/maintaining this sandbox would exceed
// the domain's sandbox budget. Returns (exceeded, totalCost, budget, error).
func (r *ChoSandboxReconciler) checkDomainBudget(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, app *choristerv1alpha1.ChoApplication) (bool, float64, float64, error) {
	budget := float64(*app.Spec.Policy.Sandbox.DefaultBudgetPerDomain)
	if budget <= 0 {
		return false, 0, 0, nil
	}

	// List all sandboxes for the same application and domain
	sandboxList := &choristerv1alpha1.ChoSandboxList{}
	if err := r.List(ctx, sandboxList, client.InNamespace(sandbox.Namespace)); err != nil {
		return false, 0, budget, err
	}

	var totalCost float64
	for i := range sandboxList.Items {
		s := &sandboxList.Items[i]
		if s.Spec.Application == sandbox.Spec.Application && s.Spec.Domain == sandbox.Spec.Domain {
			nsName := SandboxNamespace(s.Spec.Application, s.Spec.Domain, s.Spec.Name)
			cost := r.estimateSandboxCost(ctx, s, nsName)
			totalCost += cost
		}
	}

	return totalCost > budget, totalCost, budget, nil
}

// extractResourceRequests extracts CPU (in cores) and memory (in GB) from resource requirements.
func extractResourceRequests(resources *corev1.ResourceRequirements) (cpuCores, memoryGB float64) {
	if resources == nil {
		return 0, 0
	}
	if resources.Requests != nil {
		if cpu, ok := resources.Requests[corev1.ResourceCPU]; ok {
			cpuCores = cpu.AsApproximateFloat64()
		}
		if mem, ok := resources.Requests[corev1.ResourceMemory]; ok {
			memoryGB = mem.AsApproximateFloat64() / (1024 * 1024 * 1024)
		}
	}
	return cpuCores, memoryGB
}

// extractStorageGB extracts storage (in GB) from resource requirements.
func extractStorageGB(resources *corev1.ResourceRequirements) float64 {
	if resources == nil || resources.Requests == nil {
		return 0
	}
	if storage, ok := resources.Requests[corev1.ResourceStorage]; ok {
		return storage.AsApproximateFloat64() / (1024 * 1024 * 1024)
	}
	return 0
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoSandboxReconciler) SetupWithManager(mgr ctrl.Manager) error {
	c, err := ctrl.NewControllerManagedBy(mgr).
		WithOptions(closesOnTime()).
		For(&choristerv1alpha1.ChoSandbox{}).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.sandboxesOf)).
		Named("chosandbox").
		Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, r.sandboxesOf, append([]schema.GroupVersionKind{clusterPolicyKind, roleBindingKind}, pathKinds...)...)
}

// sandboxesOf maps a namespace, or an object in it, to its sandbox, and a cluster-wide
// policy to all sandboxes. It hears nothing from other clusters: a sandbox there is looked
// at every sandboxRequeueInterval.
func (r *ChoSandboxReconciler) sandboxesOf(ctx context.Context, object client.Object) []reconcile.Request {
	namespace := object.GetNamespace()
	if _, ok := object.(*corev1.Namespace); ok {
		namespace = object.GetName()
	}
	list := &choristerv1alpha1.ChoSandboxList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list sandboxes for a namespace")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if namespace == "" || ownership.ForSandbox(&list.Items[i]).Namespace == namespace {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}
