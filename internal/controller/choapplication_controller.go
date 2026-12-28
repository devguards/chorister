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
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	applicationFinalizerName = choristerv1alpha1.ApplicationFinalizer
	labelApplication         = ownership.LabelApplication
	labelDomain              = ownership.LabelDomain
)

// ChoApplicationReconciler reconciles a ChoApplication object
type ChoApplicationReconciler struct {
	client.Client
	// APIReader reads past the cache, so that nothing that was created a moment ago
	// outlives its application. Falls back to Client when nil.
	APIReader   client.Reader
	Scheme      *runtime.Scheme
	AuditLogger audit.Logger
	// ClusterClients has the cluster of production, if that is another one.
	ClusterClients multicluster.ClientFactory

	// elsewhere is what the nodes of that cluster said last. All applications ask, one after the other, and each would
	// wait until a cluster that is gone doesn't answer, also one that somebody wants to isolate.
	elsewhere struct {
		at      time.Time
		cluster string
		found   encryption.Transit
	}

	// complete is when this process last found all in production that is on record, by the
	// UID of the application.
	complete sync.Map
	// origins says where the pods in production came from when this process last looked, by the
	// UID of the application. A pod outlives its owner for a moment.
	origins sync.Map
	// clusterGone is when this process first saw a database that is being deleted without its SGCluster, by the
	// UID of the database.
	clusterGone sync.Map
}

// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=persistentvolumes,verbs=get
// +kubebuilder:rbac:groups=apps,resources=replicasets;controllerrevisions,verbs=list
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnodes,verbs=get;list
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases;chocaches;choqueues;chocomputes;chonetworks;chostorages,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chodomainmemberships;chopromotionrequests;chosandboxes,verbs=get;list;watch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=resourcequotas,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=limitranges,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=autoscaling.k8s.io,resources=verticalpodautoscalers,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies;tracingpoliciesnamespaced,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumclusterwidenetworkpolicies,verbs=get;list;watch

// Reconcile moves the cluster state to match the desired ChoApplication spec.
func (r *ChoApplicationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (_ ctrl.Result, err error) {
	log := logf.FromContext(ctx)

	// Fetch the ChoApplication
	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, req.NamespacedName, app); err != nil {
		if errors.IsNotFound(err) {
			app.Name, app.Namespace = req.Name, req.Namespace
			return ctrl.Result{}, r.recordDeletions(ctx, app)
		}
		return ctrl.Result{}, err
	}

	if r.AuditLogger == nil {
		return ctrl.Result{}, errNoAuditLogger
	}

	// Without this, Ready would keep the value of an earlier generation.
	defer func() { r.reportFailure(ctx, app, err) }()

	// First, because all that comes later can fail, for as long as nobody decides about another database.
	if err := r.forgetAllowed(ctx, app); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// Handle deletion via finalizer
	if !app.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(app, applicationFinalizerName) {
			owners, err := ownership.ListOwners(ctx, r.Client)
			if err != nil {
				return ctrl.Result{}, err
			}
			// Until the log has the deletion, the namespaces stay, and what others open in them is undone.
			unseen, err := r.findOwners(ctx, app, owners)
			if err != nil {
				return ctrl.Result{}, err
			}
			inspectErr := r.inspectRules(ctx, app, nil, owners, unseen)
			if errors.IsConflict(inspectErr) {
				return ctrl.Result{}, inspectErr
			}
			closeErr := goerrors.Join(inspectErr, r.closePaths(ctx, app, nil, owners))
			if err := r.recordDeletions(ctx, app); err != nil {
				return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
			}
			// What keepRunning opens waits for the log, as in normal life. What goes doesn't.
			lastErr := auditLastEdits(ctx, r.Client, r.AuditLogger, app)
			if lastErr == nil {
				keepErr := r.keepRunning(ctx, app, owners)
				if errors.IsConflict(keepErr) {
					return ctrl.Result{}, keepErr
				}
				closeErr = goerrors.Join(closeErr, keepErr)
			}
			left, dependentsErr := r.deleteDependents(ctx, app)
			if lastErr != nil {
				return ctrl.Result{}, r.notRecorded(ctx, app, goerrors.Join(closeErr, dependentsErr), lastErr)
			}
			if err := r.cleanupDomainNamespaces(ctx, app); err != nil {
				return ctrl.Result{}, r.notRecorded(ctx, app, goerrors.Join(closeErr, dependentsErr), err)
			}
			if dependentsErr != nil {
				return ctrl.Result{}, dependentsErr
			}
			logins, err := r.loginsLeft(ctx, app)
			if err != nil {
				return ctrl.Result{}, err
			}
			if left += logins; left > 0 {
				log.Info("Application waits for what goes with it", "left", left)
				return ctrl.Result{RequeueAfter: retryAtMost}, nil // The last one to go wakes us earlier.
			}
			if err := auditEnd(ctx, r.Client, r.AuditLogger, app, audit.ActionApplicationDeleted, map[string]string{}); err != nil {
				return ctrl.Result{}, err
			}
			if err := patchFinalizer(ctx, r.Client, app, applicationFinalizerName, controllerutil.RemoveFinalizer); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(app, applicationFinalizerName) {
		if err := patchFinalizer(ctx, r.Client, app, applicationFinalizerName, controllerutil.AddFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		// Re-fetch after update to avoid conflicts
		if err := r.Get(ctx, req.NamespacedName, app); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err := freeDeclared(ctx, r.Client, app); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.freeOpenings(ctx, app); err != nil {
		return ctrl.Result{}, err
	}

	// Build desired domain namespace set
	desiredDomains := make(map[string]string, len(app.Spec.Domains))
	for _, d := range app.Spec.Domains {
		nsName := fmt.Sprintf("%s-%s", app.Name, d.Name)
		desiredDomains[d.Name] = nsName
	}

	// Validate consumes/supplies declarations
	validationErrors := validation.ValidateLinks(app)
	cycleErr := validation.ValidateCycleDetection(app)
	if cycleErr != nil {
		validationErrors = append(validationErrors, cycleErr.Error())
	}

	// Validate compliance escalation (domain sensitivity vs app compliance)
	validationErrors = append(validationErrors, validation.ValidateComplianceEscalation(app)...)

	neighbours, err := r.neighbours(ctx, app)
	if err != nil {
		return ctrl.Result{}, err
	}

	owners, err := ownership.ListOwners(ctx, r.Client)
	if err != nil {
		return ctrl.Result{}, err
	}
	unseen, err := r.findOwners(ctx, app, owners)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Below, paths are opened and things are created. That is not done before it is
	// on record. Closing doesn't wait: a path nobody declares any more would stay
	// open for as long as the audit log is down. Putting back what is on record already
	// doesn't wait either.
	inspectErr := r.closeRemoved(ctx, app, neighbours, owners)
	if !errors.IsConflict(inspectErr) {
		inspectErr = goerrors.Join(inspectErr, r.inspectRules(ctx, app, neighbours, owners, unseen))
	}
	if errors.IsConflict(inspectErr) {
		return ctrl.Result{}, inspectErr
	}
	closeErr := goerrors.Join(inspectErr, r.closePaths(ctx, app, neighbours, owners))
	if err := r.closeRequests(ctx, app); err != nil {
		return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
	}
	if app.Status.Audited == nil {
		// Another one can have had the name until a moment ago, and its end has to come first.
		if err := checkApplications(ctx, r.live(), r.AuditLogger); err != nil {
			return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
		}
	}
	if err := r.forgetDatabases(ctx, app); err != nil {
		return ctrl.Result{}, err
	}
	if err := auditSpec(ctx, r.Client, r.AuditLogger, app, app.Spec); err != nil {
		return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
	}
	if len(unedited(app)) > 0 {
		return r.holdBack(ctx, app, neighbours, owners, closeErr)
	}
	if err := r.settleOpenings(ctx, app); err != nil {
		return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
	}

	// Before anything that can fail, so that a failure can't leave behind what was true before it.
	encrypted := r.encryptedInProduction(ctx, app)
	setCondition(&app.Status.Conditions, encrypted)
	setCondition(&app.Status.Conditions, auditCondition(ctx, r.AuditLogger, auditCheckInterval))

	// The network first: a problem further down must not keep a path open.
	owners, err = r.reconcileNetworkIsolation(ctx, app, neighbours)
	if goerrors.Is(err, errUnedited) {
		return r.holdBack(ctx, app, neighbours, owners, closeErr)
	}
	err = goerrors.Join(inspectErr, err)
	// Here, for the same reason.
	databases, waiting, pathsErr := r.reportPaths(ctx, app, neighbours, owners, err != nil)
	err = goerrors.Join(err, pathsErr)
	// Also after an error above: Tetragon can be missing for good, and then nothing would limit a domain.
	for _, domain := range app.Spec.Domains {
		if owners.HasDomain(app, domain.Name) {
			err = goerrors.Join(err, r.ensureResourceQuota(ctx, app, desiredDomains[domain.Name]),
				r.ensureLimitRange(ctx, app, desiredDomains[domain.Name]))
		}
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	// What a domain consumes has to be there, too: a database can be archived or deleted.
	_, problems := compiler.ResolvePaths(app, databases)
	wrongPorts, _ := compiler.WrongSupplies(app, databases)
	validationErrors = slices.Concat(problems, validationErrors, compiler.UnreachableSupplies(app, databases), wrongPorts)

	for _, domain := range app.Spec.Domains {
		nsName := desiredDomains[domain.Name]

		// Phase 15.3: Domain health monitoring
		r.updateDomainHealthStatus(ctx, app, domain, nsName)

		log.Info("Reconciled domain namespace", "namespace", nsName, "domain", domain.Name)
	}

	// Update status
	var going []string
	for _, domain := range app.Spec.Domains {
		if !owners.HasDomain(app, domain.Name) { // All others had an error above.
			going = append(going, fmt.Sprintf("Namespace %s of domain %s", desiredDomains[domain.Name], domain.Name))
			delete(desiredDomains, domain.Name)
		}
	}
	app.Status.DomainNamespaces = desiredDomains
	app.Status.Phase = "Active"

	// Phase 19: Initialise egress health entries for declared targets
	r.updateEgressHealthStatus(app)

	if len(validationErrors) > 0 {
		setCondition(&app.Status.Conditions, metav1.Condition{
			Type:               "Valid",
			Status:             metav1.ConditionFalse,
			Reason:             "ValidationFailed",
			Message:            joinMessages(validationErrors),
			ObservedGeneration: app.Generation,
		})
	} else {
		setCondition(&app.Status.Conditions, metav1.Condition{
			Type:               "Valid",
			Status:             metav1.ConditionTrue,
			Reason:             "Valid",
			Message:            "All consumes/supplies declarations are valid",
			ObservedGeneration: app.Generation,
		})
	}

	ready := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            "All domain namespaces reconciled",
		ObservedGeneration: app.Generation,
	}
	if len(going) > 0 {
		ready.Status, ready.Reason = metav1.ConditionFalse, "NamespaceGoes"
		ready.Message = redact.Join(going, " and ") + " is being deleted. chorister makes a new one as soon as it is gone, and nobody has access there and nothing runs there until then. All else is in place"
		if len(going) > 1 {
			ready.Message = redact.Join(going, " and ") + " are being deleted. chorister makes new ones as soon as they are gone, and nobody has access there and nothing runs there until then. All else is in place"
		}
	} else if len(validationErrors) > 0 {
		ready.Status, ready.Reason = metav1.ConditionFalse, "ValidationFailed"
		ready.Message = "The spec has problems, see condition Valid. What is right in it is in place"
	} else if encrypted.Status != metav1.ConditionTrue {
		// Everything is in place, but traffic can be read on the way, or nobody knows.
		ready.Status, ready.Reason, ready.Message = encrypted.Status, encrypted.Reason, encrypted.Message
	}
	setCondition(&app.Status.Conditions, ready)
	reportNotEnforced(app, &app.Status.Conditions)

	if err := r.Status().Update(ctx, app); err != nil {
		return ctrl.Result{}, err
	}

	again := ctrl.Result{RequeueAfter: encryptionCheckInterval}
	if len(waiting) > 0 {
		again.RequeueAfter = linkCheckInterval // Nothing wakes us when the target writes its policy.
	}
	if len(app.WithoutBackup()) > 0 && (again.RequeueAfter == 0 || again.RequeueAfter > retryAtMost) {
		again.RequeueAfter = retryAtMost // Nor when the last volume of a database is gone.
	}
	if len(going) > 0 && (again.RequeueAfter == 0 || again.RequeueAfter > goneCheckInterval) {
		again.RequeueAfter = goneCheckInterval
	}
	return lookAgain(app, again), nil
}

// goneCheckInterval is how often chorister looks whether a namespace is gone in which it can't begin anything.
const goneCheckInterval = 5 * time.Second

// holdBack reports that the spec of an application changed without an edit. What that takes
// away is closed already, and what it adds waits.
func (r *ChoApplicationReconciler) holdBack(ctx context.Context, app *choristerv1alpha1.ChoApplication, neighbours map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, closeErr error) (ctrl.Result, error) {
	message := uneditedMessage(app)
	_, _, err := r.reportPaths(ctx, app, neighbours, owners, true)
	setCondition(&app.Status.Conditions, auditCondition(ctx, r.AuditLogger, auditCheckInterval))
	if err := goerrors.Join(closeErr, err); err != nil {
		return ctrl.Result{}, err // reportFailure says so in Ready, and saves it.
	}
	setCondition(&app.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             choristerv1alpha1.ReasonChangedWithoutEdit,
		Message:            message,
		ObservedGeneration: app.Generation,
	})
	recorded := maps.Equal(unedited(app), app.Status.Audited.Unedited)
	if err := r.Status().Update(ctx, app); err != nil {
		return ctrl.Result{}, err
	}
	if !recorded { // The API server answered the last write with this content.
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return ctrl.Result{RequeueAfter: uneditedInterval}, nil
}

func uniqueImagesFromComputes(computes []choristerv1alpha1.ChoCompute) []string {
	seen := map[string]struct{}{}
	images := make([]string, 0, len(computes))
	for _, compute := range computes {
		if compute.Spec.Image == "" {
			continue
		}
		if _, ok := seen[compute.Spec.Image]; ok {
			continue
		}
		seen[compute.Spec.Image] = struct{}{}
		images = append(images, compute.Spec.Image)
	}
	return images
}

// ensureResourceQuota creates a ResourceQuota in the domain namespace if quotas are configured.
func (r *ChoApplicationReconciler) ensureResourceQuota(ctx context.Context, app *choristerv1alpha1.ChoApplication, nsName string) error {
	if app.Spec.Policy.Quotas == nil || app.Spec.Policy.Quotas.DefaultPerDomain == nil {
		return r.dropLimit(ctx, app, nsName, domainQuotaName, &corev1.ResourceQuota{})
	}

	quota := app.Spec.Policy.Quotas.DefaultPerDomain

	hard := corev1.ResourceList{}
	if !quota.CPU.IsZero() {
		hard[corev1.ResourceLimitsCPU] = quota.CPU
		hard[corev1.ResourceRequestsCPU] = quota.CPU
	}
	if !quota.Memory.IsZero() {
		hard[corev1.ResourceLimitsMemory] = quota.Memory
		hard[corev1.ResourceRequestsMemory] = quota.Memory
	}
	if !quota.Storage.IsZero() {
		hard[corev1.ResourceRequestsStorage] = quota.Storage
	}

	for name, value := range hard { // As the API server does, or this would differ at each look.
		value = value.DeepCopy()
		value.RoundUp(resource.Milli)
		hard[name] = value
	}

	desired := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name:      domainQuotaName,
			Namespace: nsName,
			Labels: map[string]string{
				labelApplication: app.Name,
			},
		},
		Spec: corev1.ResourceQuotaSpec{
			Hard: hard,
		},
	}

	return putRight(ctx, r.Client, r.Client, app, desired)
}

// dropLimit deletes what a quota that isn't declared any more left behind.
func (r *ChoApplicationReconciler) dropLimit(ctx context.Context, app *choristerv1alpha1.ChoApplication, nsName, name string, limit client.Object) error {
	limit.SetNamespace(nsName)
	limit.SetName(name)
	limit.SetLabels(map[string]string{labelApplication: app.Name})
	return dropRight(ctx, r.Client, r.Client, app, limit)
}

// ensureLimitRange creates a LimitRange in the domain namespace if quotas are configured.
func (r *ChoApplicationReconciler) ensureLimitRange(ctx context.Context, app *choristerv1alpha1.ChoApplication, nsName string) error {
	if app.Spec.Policy.Quotas == nil || app.Spec.Policy.Quotas.DefaultPerDomain == nil {
		return r.dropLimit(ctx, app, nsName, domainLimitRangeName, &corev1.LimitRange{})
	}

	quota := app.Spec.Policy.Quotas.DefaultPerDomain

	defaultLimit := corev1.ResourceList{}
	defaultRequest := corev1.ResourceList{}
	if !quota.CPU.IsZero() {
		// Default container limit = 1/4 of total quota, request = 1/8
		cpuMillis := quota.CPU.MilliValue()
		defaultLimit[corev1.ResourceCPU] = *resource.NewMilliQuantity(cpuMillis/4, resource.DecimalSI)
		defaultRequest[corev1.ResourceCPU] = *resource.NewMilliQuantity(cpuMillis/8, resource.DecimalSI)
	}
	if !quota.Memory.IsZero() {
		// Default container limit = 1/4 of total quota, request = 1/8
		memBytes := quota.Memory.Value()
		defaultLimit[corev1.ResourceMemory] = *resource.NewQuantity(memBytes/4, quota.Memory.Format)
		defaultRequest[corev1.ResourceMemory] = *resource.NewQuantity(memBytes/8, quota.Memory.Format)
	}

	desired := &corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{
			Name:      domainLimitRangeName,
			Namespace: nsName,
			Labels: map[string]string{
				labelApplication: app.Name,
			},
		},
		Spec: corev1.LimitRangeSpec{
			Limits: []corev1.LimitRangeItem{
				{
					Type:           corev1.LimitTypeContainer,
					Default:        defaultLimit,
					DefaultRequest: defaultRequest,
				},
			},
		},
	}

	return putRight(ctx, r.Client, r.Client, app, desired)
}

// deleteDependents deletes the memberships, promotion requests and sandboxes that name the
// application, rights first, and returns how many there still were. Their own controllers
// put it on record and clean up. The application stays until they are done: they look at it
// to tell why theirs goes, and a new application of the same name must not inherit them.
func (r *ChoApplicationReconciler) deleteDependents(ctx context.Context, app *choristerv1alpha1.ChoApplication) (left int, err error) {
	var reader client.Reader = r.Client
	if r.APIReader != nil {
		reader = r.APIReader
	}
	var errs []error
	for _, list := range []client.ObjectList{&choristerv1alpha1.ChoDomainMembershipList{}, &choristerv1alpha1.ChoOpeningRequestList{},
		&choristerv1alpha1.ChoPromotionRequestList{}, &choristerv1alpha1.ChoSandboxList{}} {
		if err := reader.List(ctx, list, client.InNamespace(app.Namespace)); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, meta.EachListItem(list, func(item runtime.Object) error {
			obj := item.(client.Object)
			if auditSubjectOf(obj).application != app.Name {
				return nil
			}
			left++
			if obj.GetDeletionTimestamp().IsZero() {
				errs = append(errs, client.IgnoreNotFound(r.Delete(ctx, obj)))
			}
			return nil
		}))
	}
	return left, goerrors.Join(errs...)
}

// loginsLeft returns how many databases of the application still have logins of other domains on
// record. The controller of the databases takes those away and records it, and nothing about an
// application comes after its end. Only namespaces that are being deleted count: in any other,
// nobody takes them away.
func (r *ChoApplicationReconciler) loginsLeft(ctx context.Context, app *choristerv1alpha1.ChoApplication) (left int, err error) {
	databases := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.live().List(ctx, databases); err != nil {
		return 0, err
	}
	for _, db := range databases.Items {
		if len(db.Status.Consumers) == 0 {
			continue
		}
		ns := &corev1.Namespace{}
		if err := r.live().Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); errors.IsNotFound(err) {
			continue
		} else if err != nil {
			return 0, err
		}
		owner, _, err := promotedInto(ctx, r.live(), ns)
		if err != nil {
			return 0, err
		}
		if owner != nil && owner.UID == app.UID && !ns.DeletionTimestamp.IsZero() {
			left++
		}
	}
	return left, nil
}

// cleanupDomainNamespaces deletes all domain namespaces tracked in status.
func (r *ChoApplicationReconciler) cleanupDomainNamespaces(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	log := logf.FromContext(ctx)
	// Before the first one goes, all have to be settled.
	if _, err := lastbackup.Of(ctx, r.live(), app, slices.Sorted(maps.Keys(app.Status.DomainNamespaces))...); err != nil { // Sorted, or Ready changes at each look.
		return err
	}
	for _, domainName := range slices.Sorted(maps.Keys(app.Status.DomainNamespaces)) {
		nsName := app.Status.DomainNamespaces[domainName]
		if err := r.deleteNamespace(ctx, app, domainName); err != nil {
			return err
		}
		log.Info("Cleaned up domain namespace", "namespace", nsName, "domain", domainName)
	}
	return nil
}

// forgetAllowed takes the databases that are gone out of the annotation that allows to delete them.
// A new one with the same name must not go because somebody gave up the old one.
func (r *ChoApplicationReconciler) forgetAllowed(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	names := app.WithoutBackup()
	if len(names) == 0 {
		return nil
	}
	there, err := lastbackup.Of(ctx, r.live(), app, lastbackup.Domains(app)...)
	if unsaved := (*lastbackup.Error)(nil); err != nil && !goerrors.As(err, &unsaved) {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		domain, database, _ := strings.Cut(name, "/")
		// The event that it is gone needs the name of who allowed it.
		return !slices.ContainsFunc(app.Status.Promoted[domain].Resources, func(c choristerv1alpha1.PromotedComponent) bool {
			return c.Kind == kindDatabase && c.Name == database && lastbackup.Allowed(app, name, types.UID(c.UID))
		}) && !slices.ContainsFunc(there, func(d lastbackup.Database) bool {
			return d.Name == name && lastbackup.Allowed(app, name, d.UID)
		})
	})
	if len(kept) == len(names) {
		return nil
	}
	before := app.DeepCopy()
	app.Annotations[choristerv1alpha1.WithoutBackupAnnotation] = strings.Join(kept, ",")
	if len(kept) == 0 {
		delete(app.Annotations, choristerv1alpha1.WithoutBackupAnnotation)
	}
	return r.Patch(ctx, app, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

// deleteNamespace records and deletes the namespace of a domain if it exists and
// belongs to it. It returns a *lastbackup.Error if that has production data to lose.
func (r *ChoApplicationReconciler) deleteNamespace(ctx context.Context, app *choristerv1alpha1.ChoApplication, domainName string) error {
	var before *choristerv1alpha1.ChoApplicationStatus
	err := deleteClaimed(ctx, r.Client, ownership.ForDomain(app, domainName), func(ns *corev1.Namespace) error {
		databases, err := lastbackup.Of(ctx, r.live(), app, domainName)
		if err != nil {
			return err
		}
		details := map[string]string{"namespace": ns.Name, "reason": "domain removed from the application"}
		lastbackup.Note(details, app, databases...)
		var actor string
		if app.DeletionTimestamp.IsZero() {
			actor = remover(app, domainName, details)
		} else {
			details["reason"] = reasonOfApplication
			actor = deleter(app, details)
			byOwnAccount(app, actor, details)
		}
		event := newAuditEvent(app, "DomainNamespaceDeleted", actor, auditResultStarted, details,
			string(ns.UID), strconv.FormatInt(app.Generation, 10)) // The domain can come back before the namespace goes.
		event.Domain = domainName
		if err := writeAudit(ctx, r.Client, r.AuditLogger, app, event); err != nil {
			return err
		}
		// If a rule of somebody refuses the deletion, the namespace stays, and so does the record of what has to be there.
		if err := r.Delete(ctx, ns.DeepCopy(), client.Preconditions{UID: &ns.UID}, client.DryRunAll); client.IgnoreNotFound(err) != nil {
			return err
		}
		before = app.Status.DeepCopy()
		if err := r.letGo(ctx, app, domainName); err != nil {
			return err
		}
		return r.keeper(app).inspectLast(ctx, r.AuditLogger, ns.Name)
	})
	if errors.IsConflict(err) && before != nil { // Somebody deleted it first, after all. Back on the record with it, so that the next look says so.
		app.Status.Promoted, app.Status.NamespaceUIDs, app.Status.NamespaceSeals = before.Promoted, before.NamespaceUIDs, before.NamespaceSeals
		app.Status.DeletedNamespaces = before.DeletedNamespaces
		return goerrors.Join(err, saveLast(ctx, r.Client, app))
	}
	if err == nil {
		err = r.letAlone(ctx, app, domainName)
	}
	if err != nil {
		return err
	}
	return r.letGo(ctx, app, domainName) // also if somebody else had deleted it
}

// deleteClaimed deletes the namespace of a claim, unless it belongs to somebody else.
// record is called first, once per deletion.
func deleteClaimed(ctx context.Context, c client.Client, claim ownership.Claim, record func(*corev1.Namespace) error) error {
	ns, err := liveNamespace(ctx, c, claim.Namespace)
	if err != nil {
		return err
	}
	if claim.UID != "" && lostNamespace(claim.Namespace, string(claim.UID), ns, nil) != nil { // Whoever did that comes on record first, at the next look.
		return replaced(claim.Namespace, "somebody deleted it just now")
	}
	if ns.UID == "" {
		return nil
	}
	if err := claim.Check(ns); err != nil {
		logf.FromContext(ctx).Info("Left a namespace alone", "namespace", claim.Namespace, "reason", err.Error())
		return nil
	}
	if !ns.DeletionTimestamp.IsZero() {
		return nil // It is on record already: by this, or by checkNamespaces if somebody else did it.
	}
	if err := record(ns); err != nil {
		return err
	}
	// Somebody can have made another one with its name meanwhile, and that isn't chorister's.
	return client.IgnoreNotFound(c.Delete(ctx, ns, client.Preconditions{UID: &ns.UID}))
}

// maxMessage is how many characters the API accepts in the message of a condition.
// It refuses the whole status if one message is longer.
const maxMessage = 32768

// joinMessages makes one message of several, and counts those that don't fit.
func joinMessages(messages []string) string {
	const room = len("; and 1000000 more")
	messages = redact.Items(messages)
	length := 0
	for i, message := range messages {
		length += utf8.RuneCountInString(message) + len("; ")
		if length > maxMessage-room && i > 0 {
			return fmt.Sprintf("%s; and %d more", strings.Join(messages[:i], "; "), len(messages)-i)
		}
	}
	return strings.Join(messages, "; ")
}

// setCondition updates or adds a condition in the conditions slice.
func setCondition(conditions *[]metav1.Condition, condition metav1.Condition) {
	if text := []rune(condition.Message); len(text) > maxMessage {
		kept := maxMessage - 100
		condition.Message = fmt.Sprintf("%s... (%d characters more)", string(text[:kept]), len(text)-kept)
	}
	now := metav1.Now()
	condition.LastTransitionTime = now
	for i, existing := range *conditions {
		if existing.Type == condition.Type {
			// One that hasn't come yet is wrong, and would stay so for good.
			if existing.Status == condition.Status && !isAhead(existing.LastTransitionTime) {
				condition.LastTransitionTime = existing.LastTransitionTime
			}
			(*conditions)[i] = condition
			return
		}
	}
	*conditions = append(*conditions, condition)
}

// isAhead says whether at, which is from a status, hasn't come yet by more than clocks differ. Then chorister didn't write it.
func isAhead(at metav1.Time) bool {
	return at.After(time.Now().Add(clocksDiffer))
}

// ---------------------------------------------------------------------------
// Phase 15.3: Domain health monitoring
// ---------------------------------------------------------------------------

func (r *ChoApplicationReconciler) updateDomainHealthStatus(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec, nsName string) {
	log := logf.FromContext(ctx)

	lacking, err := r.lacking(ctx, nsName)
	if err != nil {
		log.Error(err, "Failed to list workloads for health check", "namespace", nsName)
		return
	}
	var podList corev1.PodList
	if err := r.List(ctx, &podList, client.InNamespace(nsName)); err != nil {
		log.Error(err, "Failed to list pods for health check", "namespace", nsName)
		return
	}
	condition := healthOf(domain.Name, podList.Items, lacking)
	condition.ObservedGeneration = app.Generation
	setCondition(&app.Status.Conditions, condition)
}

type podHealth int

const (
	podDone     podHealth = iota // finished, or on its way out: it says nothing about its domain
	podNotReady                  // also one that waits for a node, which has no condition Ready yet
	podReady
)

func healthOfPod(pod *corev1.Pod) podHealth {
	if pod.Status.Phase == corev1.PodSucceeded {
		return podDone
	}
	if pod.DeletionTimestamp != nil {
		// A StatefulSet makes the next one only when this one is gone. On a lost machine that is never.
		if owner := metav1.GetControllerOf(pod); owner != nil && owner.Kind == "StatefulSet" {
			return podNotReady
		}
		return podDone
	}
	if slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
		return c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue
	}) {
		return podReady
	}
	return podNotReady
}

// healthOf returns the condition DomainHealthy for a domain with these pods. lacking says
// which others should be there.
func healthOf(domain string, pods []corev1.Pod, lacking []string) metav1.Condition {
	condition := metav1.Condition{Type: "DomainHealthy-" + domain}
	var waiting []string
	running := 0
	for i := range pods {
		switch healthOfPod(&pods[i]) {
		case podNotReady:
			waiting = append(waiting, pods[i].Name)
			running++
		case podReady:
			running++
		}
	}
	slices.Sort(waiting) // A list from the cache has no order.
	switch {
	case len(lacking) > 0:
		condition.Status, condition.Reason = metav1.ConditionFalse, "PodsMissing"
		condition.Message = fmt.Sprintf("Pods of domain %s are missing: %s", domain, joinMessages(lacking))
	case running == 0:
		condition.Status, condition.Reason = metav1.ConditionUnknown, "NoPods"
		condition.Message = fmt.Sprintf("Domain %s runs no pods", domain)
	case len(waiting) == 0:
		condition.Status, condition.Reason = metav1.ConditionTrue, "Healthy"
		condition.Message = fmt.Sprintf("Domain %s is healthy", domain)
	default:
		condition.Status, condition.Reason = metav1.ConditionFalse, "Degraded"
		condition.Message = fmt.Sprintf("%d of %d pods of domain %s aren't ready, such as %s", len(waiting), running, domain, waiting[0])
	}
	return condition
}

// podChanges lets through what can change DomainHealthy, or whether a component explains the
// pod. A pod gets many more updates.
var podChanges = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		before, ok := e.ObjectOld.(*corev1.Pod)
		after, ok2 := e.ObjectNew.(*corev1.Pod)
		return ok && ok2 && (healthOfPod(before) != healthOfPod(after) || podState(before) != podState(after))
	},
	GenericFunc: func(event.GenericEvent) bool { return false },
}

// updateEgressHealthStatus initialises the per-FQDN egress health map so
// operators can see the full configured allowlist. Runtime verification
// (Hubble flow data) is not wired yet, so entries are recorded as Unknown
// with no lastChecked or errorRate — the controller must never report a
// measurement it did not take.
func (r *ChoApplicationReconciler) updateEgressHealthStatus(app *choristerv1alpha1.ChoApplication) {
	if app.Spec.Policy.Network == nil || app.Spec.Policy.Network.Egress == nil {
		return
	}
	if app.Status.EgressHealth == nil {
		app.Status.EgressHealth = make(map[string]choristerv1alpha1.EgressHealthStatus, len(app.Spec.Policy.Network.Egress.Allowlist))
	}
	for _, target := range app.Spec.Policy.Network.Egress.Allowlist {
		key := fmt.Sprintf("%s:%d", target.Host, target.Port)
		if _, exists := app.Status.EgressHealth[key]; !exists {
			app.Status.EgressHealth[key] = choristerv1alpha1.EgressHealthStatus{
				Status: "Unknown",
			}
		}
	}
}

// applicationNamedBy maps a membership, promotion request or sandbox to its application.
func applicationNamedBy(_ context.Context, object client.Object) []reconcile.Request {
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: object.GetNamespace(), Name: auditSubjectOf(object).application}}}
}

// goes lets through only that an object is gone.
var goes = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	UpdateFunc:  func(event.UpdateEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoApplicationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	specChanges := builder.WithPredicates(predicate.GenerationChangedPredicate{})
	specOrAltered := builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, alteredChanges))
	// An application that is being deleted waits until they are gone.
	onlyGone := builder.WithPredicates(goes)
	specOrState := func(more ...predicate.Predicate) builder.Predicates {
		return builder.WithPredicates(predicate.Or(append(more, predicate.GenerationChangedPredicate{}, archivedChanges)...))
	}
	c, err := ctrl.NewControllerManagedBy(mgr).
		WithEventFilter(seesDeletions).
		WithOptions(closesOnTime()).
		For(&choristerv1alpha1.ChoApplication{}).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.linkedApplications),
			// Isolating a domain is an annotation, and it closes the links to it.
			builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}, databasesGo, comesInForce))).
		Watches(&choristerv1alpha1.ChoOpeningRequest{}, handler.EnqueueRequestsFromMapFunc(applicationOfOpening)).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace)).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.applicationOfPod), builder.WithPredicates(podChanges)).
		Watches(&choristerv1alpha1.ChoDatabase{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specOrState(alteredChanges)).
		Watches(&choristerv1alpha1.ChoCache{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specOrState(alteredChanges)).
		Watches(&choristerv1alpha1.ChoQueue{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specOrState(alteredChanges)).
		Watches(&choristerv1alpha1.ChoCompute{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specOrAltered).
		Watches(&choristerv1alpha1.ChoNetwork{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specChanges).
		Watches(&choristerv1alpha1.ChoStorage{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specOrAltered).
		Watches(&corev1.PersistentVolumeClaim{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), volumeChanges).
		Watches(&appsv1.Deployment{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), builder.WithPredicates(missingPodsChange)).
		Watches(&appsv1.StatefulSet{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), builder.WithPredicates(missingPodsChange)).
		Watches(&corev1.ResourceQuota{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), builder.WithPredicates(limitChanges)).
		Watches(&corev1.LimitRange{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), builder.WithPredicates(limitChanges)).
		Watches(&autoscalingv2.HorizontalPodAutoscaler{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), builder.WithPredicates(limitChanges)).
		Watches(&policyv1.PodDisruptionBudget{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), builder.WithPredicates(limitChanges)).
		// Which components belong in production changes when one has copied its own.
		Watches(&choristerv1alpha1.ChoPromotionRequest{}, handler.EnqueueRequestsFromMapFunc(applicationNamedBy)).
		Watches(&choristerv1alpha1.ChoDomainMembership{}, handler.EnqueueRequestsFromMapFunc(applicationNamedBy), onlyGone).
		Watches(&choristerv1alpha1.ChoDomainMembership{}, handler.EnqueueRequestsFromMapFunc(r.waitsForApprovers)).
		Watches(&choristerv1alpha1.ChoSandbox{}, handler.EnqueueRequestsFromMapFunc(applicationNamedBy), onlyGone).
		Watches(&choristerv1alpha1.ChoCluster{}, enqueueAll(r.Client, &choristerv1alpha1.ChoApplicationList{}), specChanges). // for its DNS setting
		Named("choapplication").
		Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, r.applicationsOfRule, slices.Concat([]schema.GroupVersionKind{clusterPolicyKind, roleBindingKind, roleKind, vpaKind}, stackGresKinds, pathKinds)...)
}
