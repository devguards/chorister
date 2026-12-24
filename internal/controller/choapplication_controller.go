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
	"unicode/utf8"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/scanning"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	applicationFinalizerName = "chorister.dev/application-cleanup"
	labelApplication         = ownership.LabelApplication
	labelDomain              = ownership.LabelDomain
)

// ChoApplicationReconciler reconciles a ChoApplication object
type ChoApplicationReconciler struct {
	client.Client
	Scheme      *runtime.Scheme
	Scanner     scanning.Scanner
	AuditLogger audit.Logger
}

// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases;chocaches;choqueues,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=resourcequotas,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=limitranges,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies;tracingpoliciesnamespaced,verbs=get;list;watch;create;update;patch;delete

// Reconcile moves the cluster state to match the desired ChoApplication spec.
func (r *ChoApplicationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (_ ctrl.Result, err error) {
	log := logf.FromContext(ctx)

	// Fetch the ChoApplication
	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, req.NamespacedName, app); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if r.AuditLogger == nil {
		return ctrl.Result{}, errNoAuditLogger
	}

	// Without this, Ready would keep the value of an earlier generation.
	defer func() { r.reportFailure(ctx, app, err) }()

	// Handle deletion via finalizer
	if !app.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(app, applicationFinalizerName) {
			closeErr := r.closePaths(ctx, app, nil)
			if err := r.cleanupDomainNamespaces(ctx, app); err != nil {
				return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
			}
			controllerutil.RemoveFinalizer(app, applicationFinalizerName)
			if err := r.Update(ctx, app); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(app, applicationFinalizerName) {
		controllerutil.AddFinalizer(app, applicationFinalizerName)
		if err := r.Update(ctx, app); err != nil {
			return ctrl.Result{}, err
		}
		// Re-fetch after update to avoid conflicts
		if err := r.Get(ctx, req.NamespacedName, app); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Build desired domain namespace set
	desiredDomains := make(map[string]string, len(app.Spec.Domains))
	for _, d := range app.Spec.Domains {
		nsName := fmt.Sprintf("%s-%s", app.Name, d.Name)
		desiredDomains[d.Name] = nsName
	}

	// Validate consumes/supplies declarations
	validationErrors := append(validation.ValidateConsumesSupplies(app), validation.ValidateLinks(app)...)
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

	// Below, paths are opened and things are created. That is not done before it is
	// on record. Closing doesn't wait: a path nobody declares any more would stay
	// open for as long as the audit log is down.
	closeErr := r.closePaths(ctx, app, neighbours)
	if err := auditSpec(ctx, r.Client, r.AuditLogger, app, app.Spec); err != nil {
		return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
	}
	if err := auditIsolation(ctx, r.Client, r.AuditLogger, app); err != nil {
		return ctrl.Result{}, r.notRecorded(ctx, app, closeErr, err)
	}

	// The network first: a problem further down must not keep a path open.
	owners, err := r.reconcileNetworkIsolation(ctx, app, neighbours)
	waiting, waitingErr := r.waitingLinks(ctx, app, neighbours, owners)
	err = goerrors.Join(err, waitingErr)
	// Here, so that a failure can't leave behind what was true before it.
	setLinksCondition(app, neighbours, owners, waiting, err != nil)
	if err != nil {
		return ctrl.Result{}, err
	}

	unreachable, err := r.unreachableSupplies(ctx, app)
	if err != nil {
		return ctrl.Result{}, err
	}
	validationErrors = append(validationErrors, unreachable...)

	// Reconcile namespaces and their resources
	var scans scanSummary
	for _, domain := range app.Spec.Domains {
		nsName := desiredDomains[domain.Name]

		if err := r.ensureResourceQuota(ctx, app, nsName); err != nil {
			return ctrl.Result{}, err
		}

		if err := r.ensureLimitRange(ctx, app, nsName); err != nil {
			return ctrl.Result{}, err
		}

		if err := r.ensurePeriodicVulnerabilityScanning(ctx, app, domain, nsName, &scans); err != nil {
			return ctrl.Result{}, err
		}

		// Phase 15.3: Domain health monitoring
		r.updateDomainHealthStatus(ctx, app, domain, nsName)

		log.Info("Reconciled domain namespace", "namespace", nsName, "domain", domain.Name)
	}

	// Update status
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

	setEncryptionCondition(app)
	scans.setCondition(app)
	ready := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            "All domain namespaces reconciled",
		ObservedGeneration: app.Generation,
	}
	if len(validationErrors) > 0 {
		ready.Status, ready.Reason = metav1.ConditionFalse, "ValidationFailed"
		ready.Message = "The spec has problems, see condition Valid. What is right in it is in place"
	}
	setCondition(&app.Status.Conditions, ready)
	setCondition(&app.Status.Conditions, auditCondition(ctx, r.AuditLogger, auditCheckInterval))

	if err := r.Status().Update(ctx, app); err != nil {
		return ctrl.Result{}, err
	}

	if len(waiting) > 0 {
		return ctrl.Result{RequeueAfter: linkCheckInterval}, nil // Nothing wakes us when the target writes its policy.
	}
	return ctrl.Result{}, nil
}

// scanSummary collects what the scans of all domains came to, for one condition.
type scanSummary struct {
	images      int
	scanner     string
	empty       []string // namespaces without an image to scan
	unavailable error
}

func (s *scanSummary) setCondition(app *choristerv1alpha1.ChoApplication) {
	condition := metav1.Condition{Type: "VulnerabilityScanningReady", ObservedGeneration: app.Generation}
	nothing := "nothing to scan, because there is no ChoCompute: " + strings.Join(s.empty, ", ")
	switch {
	case s.unavailable != nil:
		condition.Status, condition.Reason = metav1.ConditionFalse, "ScannerUnavailable"
		condition.Message = fmt.Sprintf("Continuous vulnerability scanning is not running: %v", s.unavailable)
	case s.images > 0:
		condition.Status, condition.Reason = metav1.ConditionTrue, "ScanCompleted"
		condition.Message = fmt.Sprintf("Scanned %d images with %s", s.images, s.scanner)
		if len(s.empty) > 0 {
			condition.Message += "; " + nothing
		}
	case len(s.empty) > 0:
		condition.Status, condition.Reason = metav1.ConditionUnknown, "NothingToScan"
		condition.Message = "No image was scanned; " + nothing
	default: // The compliance level doesn't ask for scans.
		return
	}
	setCondition(&app.Status.Conditions, condition)
}

func (r *ChoApplicationReconciler) ensurePeriodicVulnerabilityScanning(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec, nsName string, scans *scanSummary) error {
	if app.Spec.Policy.Compliance != "standard" && app.Spec.Policy.Compliance != "regulated" {
		return nil
	}

	cronJobName := "vulnerability-scan"
	cronJob := &batchv1.CronJob{}
	err := r.Get(ctx, types.NamespacedName{Name: cronJobName, Namespace: nsName}, cronJob)
	if errors.IsNotFound(err) {
		cronJob = &batchv1.CronJob{
			ObjectMeta: metav1.ObjectMeta{
				Name:      cronJobName,
				Namespace: nsName,
				Labels: map[string]string{
					labelApplication: app.Name,
					labelDomain:      domain.Name,
				},
			},
			Spec: batchv1.CronJobSpec{
				Schedule: "0 3 * * *",
				JobTemplate: batchv1.JobTemplateSpec{
					Spec: batchv1.JobSpec{
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								RestartPolicy: corev1.RestartPolicyNever,
								Containers: []corev1.Container{{
									Name:  "scanner",
									Image: "ghcr.io/aquasecurity/trivy:latest",
									Args:  []string{"image", "--quiet"},
								}},
							},
						},
					},
				},
			},
		}
		if err := r.Create(ctx, cronJob); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	computeList := &choristerv1alpha1.ChoComputeList{}
	if err := r.List(ctx, computeList, client.InNamespace(nsName)); err != nil {
		return err
	}
	reportName := fmt.Sprintf("%s-%s-vulnerability-report", app.Name, domain.Name)
	images := uniqueImagesFromComputes(computeList.Items)
	if len(images) == 0 {
		// A report says which images were scanned. The last one is about images that
		// are gone.
		scans.empty = append(scans.empty, nsName)
		return client.IgnoreNotFound(r.Delete(ctx, &choristerv1alpha1.ChoVulnerabilityReport{
			ObjectMeta: metav1.ObjectMeta{Name: reportName, Namespace: app.Namespace}}))
	}
	result, err := r.getScanner().ScanImages(ctx, images)
	if err != nil {
		// A missing scanner backend must not wedge the whole application
		// reconcile: record the degradation honestly and continue. Promotion
		// gating (which fails closed) is enforced separately in the
		// ChoPromotionRequest reconciler.
		if goerrors.Is(err, scanning.ErrScannerUnavailable) {
			scans.unavailable = err
			return nil
		}
		return err
	}
	scans.images += len(images)
	scans.scanner = result.Scanner

	report := &choristerv1alpha1.ChoVulnerabilityReport{}
	reportKey := types.NamespacedName{Name: reportName, Namespace: app.Namespace}
	if err := r.Get(ctx, reportKey, report); err != nil {
		if !errors.IsNotFound(err) {
			return err
		}
		report = &choristerv1alpha1.ChoVulnerabilityReport{
			ObjectMeta: metav1.ObjectMeta{
				Name:      reportName,
				Namespace: app.Namespace,
				Labels: map[string]string{
					labelApplication: app.Name,
					labelDomain:      domain.Name,
				},
			},
			Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{
				Application: app.Name,
				Domain:      domain.Name,
				Trigger:     "periodic",
				TargetRef:   nsName,
				Images:      images,
			},
		}
		if err := r.Create(ctx, report); err != nil {
			return err
		}
		if err := r.Get(ctx, reportKey, report); err != nil {
			return err
		}
	} else {
		report.Spec.Application = app.Name
		report.Spec.Domain = domain.Name
		report.Spec.Trigger = "periodic"
		report.Spec.TargetRef = nsName
		report.Spec.Images = images
		if err := r.Update(ctx, report); err != nil {
			return err
		}
	}

	now := metav1.Now()
	report.Status.Scanner = result.Scanner
	report.Status.CriticalCount = result.CriticalCount
	report.Status.Findings = result.Findings
	report.Status.ScannedAt = &now
	if result.CriticalCount > 0 {
		report.Status.Phase = "FindingsPresent"
		setCondition(&report.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "CriticalFindings", Message: "Periodic scan found critical vulnerabilities"})
	} else {
		report.Status.Phase = "Clean"
		setCondition(&report.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "ScanComplete", Message: "Periodic scan completed without critical findings"})
	}
	return r.Status().Update(ctx, report)
}

func (r *ChoApplicationReconciler) getScanner() scanning.Scanner {
	if r.Scanner != nil {
		return r.Scanner
	}
	return scanning.NewDefaultScanner()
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

// psaLevelForCompliance maps a compliance profile to a Pod Security Admission level.
func psaLevelForCompliance(compliance string) string {
	switch compliance {
	case "regulated":
		return "restricted"
	case "standard":
		return "restricted"
	case "essential":
		return "restricted"
	default:
		return "baseline"
	}
}

// ensureResourceQuota creates a ResourceQuota in the domain namespace if quotas are configured.
func (r *ChoApplicationReconciler) ensureResourceQuota(ctx context.Context, app *choristerv1alpha1.ChoApplication, nsName string) error {
	if app.Spec.Policy.Quotas == nil || app.Spec.Policy.Quotas.DefaultPerDomain == nil {
		return nil
	}

	quota := app.Spec.Policy.Quotas.DefaultPerDomain
	quotaName := "domain-quota"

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

	desired := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name:      quotaName,
			Namespace: nsName,
			Labels: map[string]string{
				labelApplication: app.Name,
			},
		},
		Spec: corev1.ResourceQuotaSpec{
			Hard: hard,
		},
	}

	existing := &corev1.ResourceQuota{}
	err := r.Get(ctx, types.NamespacedName{Name: quotaName, Namespace: nsName}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec.Hard, desired.Spec.Hard) {
		existing.Spec.Hard = desired.Spec.Hard
		existing.Labels = desired.Labels
		return r.Update(ctx, existing)
	}
	return nil
}

// ensureLimitRange creates a LimitRange in the domain namespace if quotas are configured.
func (r *ChoApplicationReconciler) ensureLimitRange(ctx context.Context, app *choristerv1alpha1.ChoApplication, nsName string) error {
	if app.Spec.Policy.Quotas == nil || app.Spec.Policy.Quotas.DefaultPerDomain == nil {
		return nil
	}

	quota := app.Spec.Policy.Quotas.DefaultPerDomain
	limitRangeName := "domain-limit-range"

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
		defaultLimit[corev1.ResourceMemory] = *resource.NewQuantity(memBytes/4, resource.BinarySI)
		defaultRequest[corev1.ResourceMemory] = *resource.NewQuantity(memBytes/8, resource.BinarySI)
	}

	desired := &corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{
			Name:      limitRangeName,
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

	existing := &corev1.LimitRange{}
	err := r.Get(ctx, types.NamespacedName{Name: limitRangeName, Namespace: nsName}, existing)
	if errors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}

	if !equality.Semantic.DeepEqual(existing.Spec, desired.Spec) {
		existing.Spec = desired.Spec
		existing.Labels = desired.Labels
		return r.Update(ctx, existing)
	}
	return nil
}

// cleanupDomainNamespaces deletes all domain namespaces tracked in status.
func (r *ChoApplicationReconciler) cleanupDomainNamespaces(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	log := logf.FromContext(ctx)
	if err := deliverAudit(ctx, r.Client, r.AuditLogger, app); err != nil {
		return err
	}
	for domainName, nsName := range app.Status.DomainNamespaces {
		if err := r.deleteNamespace(ctx, app, domainName); err != nil {
			return err
		}
		log.Info("Cleaned up domain namespace", "namespace", nsName, "domain", domainName)
	}
	return nil
}

// deleteNamespace records and deletes the namespace of a domain if it exists and
// belongs to it.
func (r *ChoApplicationReconciler) deleteNamespace(ctx context.Context, app *choristerv1alpha1.ChoApplication, domainName string) error {
	return deleteClaimed(ctx, r.Client, ownership.ForDomain(app, domainName), func(ns *corev1.Namespace) error {
		reason := "domain removed from the application"
		if !app.DeletionTimestamp.IsZero() {
			reason = "application deleted"
		}
		event := newAuditEvent(app, "DomainNamespaceDeleted", auditActorUnknown, auditResultStarted,
			map[string]string{"namespace": ns.Name, "reason": reason}, string(ns.UID))
		event.Domain = domainName
		return writeAudit(ctx, r.Client, r.AuditLogger, app, event)
	})
}

// deleteClaimed deletes the namespace of a claim, unless it belongs to somebody else.
// record is called first, once per deletion.
func deleteClaimed(ctx context.Context, c client.Client, claim ownership.Claim, record func(*corev1.Namespace) error) error {
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, types.NamespacedName{Name: claim.Namespace}, ns); err != nil {
		return client.IgnoreNotFound(err)
	}
	if err := claim.Check(ns); err != nil {
		logf.FromContext(ctx).Info("Left a namespace alone", "namespace", claim.Namespace, "reason", err.Error())
		return nil
	}
	if !ns.DeletionTimestamp.IsZero() {
		return nil // already recorded
	}
	if err := record(ns); err != nil {
		return err
	}
	return client.IgnoreNotFound(c.Delete(ctx, ns))
}

// maxMessage is how many characters the API accepts in the message of a condition.
// It refuses the whole status if one message is longer.
const maxMessage = 32768

// joinMessages makes one message of several, and counts those that don't fit.
func joinMessages(messages []string) string {
	const room = len("; and 1000000 more")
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
			if existing.Status != condition.Status {
				(*conditions)[i] = condition
			} else {
				// Keep existing transition time if status hasn't changed
				condition.LastTransitionTime = existing.LastTransitionTime
				(*conditions)[i] = condition
			}
			return
		}
	}
	*conditions = append(*conditions, condition)
}

// ---------------------------------------------------------------------------
// Phase 15.3: Domain health monitoring
// ---------------------------------------------------------------------------

func (r *ChoApplicationReconciler) updateDomainHealthStatus(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec, nsName string) {
	log := logf.FromContext(ctx)

	// Check if any pods are unhealthy in the domain namespace
	var podList corev1.PodList
	if err := r.List(ctx, &podList, client.InNamespace(nsName)); err != nil {
		log.Error(err, "Failed to list pods for health check", "namespace", nsName)
		return
	}

	healthy := true
	for i := range podList.Items {
		pod := &podList.Items[i]
		for _, cond := range pod.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status != corev1.ConditionTrue {
				healthy = false
				break
			}
		}
	}

	status := metav1.ConditionTrue
	reason := "Healthy"
	message := fmt.Sprintf("Domain %s is healthy", domain.Name)
	if !healthy {
		status = metav1.ConditionFalse
		reason = "Degraded"
		message = fmt.Sprintf("Domain %s has unhealthy pods", domain.Name)
	}
	setCondition(&app.Status.Conditions, metav1.Condition{
		Type:               fmt.Sprintf("DomainHealthy-%s", domain.Name),
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: app.Generation,
	})
}

// IsDomainIsolated checks if the given domain has the isolation annotation.
func IsDomainIsolated(app *choristerv1alpha1.ChoApplication, domainName string) bool {
	if app.Annotations == nil {
		return false
	}
	return app.Annotations[isolationAnnotationPrefix+domainName] == "true"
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

// SetupWithManager sets up the controller with the Manager.
func (r *ChoApplicationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	specChanges := builder.WithPredicates(predicate.GenerationChangedPredicate{})
	return ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoApplication{}).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.linkedApplications), specChanges).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace)).
		// A new image has to be scanned, and there may have been nothing to scan before.
		Watches(&choristerv1alpha1.ChoCompute{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specChanges).
		Watches(&choristerv1alpha1.ChoDatabase{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specChanges).
		Watches(&choristerv1alpha1.ChoCache{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specChanges).
		Watches(&choristerv1alpha1.ChoQueue{}, handler.EnqueueRequestsFromMapFunc(r.applicationsOfNamespace), specChanges).
		Named("choapplication").
		Complete(r)
}
