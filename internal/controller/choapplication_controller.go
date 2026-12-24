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

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/scanning"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	applicationFinalizerName = "chorister.dev/application-cleanup"
	labelApplication         = "chorister.dev/application"
	labelDomain              = "chorister.dev/domain"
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
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=resourcequotas,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=limitranges,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=httproutes;referencegrants,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies;ciliumenvoyconfigs,verbs=get;list;watch;create;update;patch;delete

// Reconcile moves the cluster state to match the desired ChoApplication spec.
func (r *ChoApplicationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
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

	// Handle deletion via finalizer
	if !app.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(app, applicationFinalizerName) {
			if err := r.cleanupDomainNamespaces(ctx, app); err != nil {
				return ctrl.Result{}, err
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
	validationErrors := validation.ValidateConsumesSupplies(app)
	cycleErr := validation.ValidateCycleDetection(app)
	if cycleErr != nil {
		validationErrors = append(validationErrors, cycleErr.Error())
	}

	// Validate compliance escalation (domain sensitivity vs app compliance)
	validationErrors = append(validationErrors, validation.ValidateComplianceEscalation(app)...)

	// Closing network paths belongs here, before the audit write: it must not wait
	// for a broken audit log. For now, removed links are pruned further down, in
	// ensureConsumesNetworkPolicies, and do wait.

	// Below, paths are opened and things are created. That is not done before it is
	// on record.
	if err := auditSpec(ctx, r.Client, r.AuditLogger, app, app.Spec, app.Status.DomainNamespaces != nil); err != nil {
		return ctrl.Result{}, err
	}
	if err := auditIsolation(ctx, r.Client, r.AuditLogger, app); err != nil {
		return ctrl.Result{}, err
	}

	// Reconcile namespaces and their resources
	for _, domain := range app.Spec.Domains {
		nsName := desiredDomains[domain.Name]

		if err := r.ensureNamespace(ctx, app, domain.Name, nsName); err != nil {
			return ctrl.Result{}, err
		}

		if err := ensureDomainPolicies(ctx, r.Client, app, domain.Name, nsName); err != nil {
			return ctrl.Result{}, err
		}

		if err := r.ensureResourceQuota(ctx, app, nsName); err != nil {
			return ctrl.Result{}, err
		}

		if err := r.ensureLimitRange(ctx, app, nsName); err != nil {
			return ctrl.Result{}, err
		}

		if err := r.ensurePeriodicVulnerabilityScanning(ctx, app, domain, nsName); err != nil {
			return ctrl.Result{}, err
		}

		// Phase 15.1: L7 CiliumNetworkPolicy for restricted domains
		if err := r.ensureRestrictedDomainL7Policy(ctx, app, domain); err != nil {
			return ctrl.Result{}, err
		}

		// Phase 15.2: Tetragon TracingPolicy for restricted/regulated domains
		if err := r.ensureTetragonTracingPolicy(ctx, app, domain); err != nil {
			return ctrl.Result{}, err
		}

		// Phase 16.1: cert-manager Certificate for confidential/restricted domains
		if err := r.ensureDomainCertificate(ctx, app, domain); err != nil {
			return ctrl.Result{}, err
		}

		// Phase 16.2: Cilium encryption policy for confidential/restricted cross-domain traffic
		if err := r.ensureCiliumEncryptionPolicy(ctx, app, domain); err != nil {
			return ctrl.Result{}, err
		}

		// Phase 15.3: Domain health monitoring
		r.updateDomainHealthStatus(ctx, app, domain, nsName)

		log.Info("Reconciled domain namespace", "namespace", nsName, "domain", domain.Name)
	}

	if err := r.ensureCrossApplicationLinks(ctx, app); err != nil {
		return ctrl.Result{}, err
	}

	// Remove namespaces for domains that no longer exist
	if app.Status.DomainNamespaces != nil {
		for domainName, nsName := range app.Status.DomainNamespaces {
			if _, exists := desiredDomains[domainName]; !exists {
				if err := r.deleteNamespace(ctx, app, domainName, nsName); err != nil {
					return ctrl.Result{}, err
				}
				log.Info("Deleted removed domain namespace", "namespace", nsName, "domain", domainName)
			}
		}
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
			Message:            strings.Join(validationErrors, "; "),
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

	setCondition(&app.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            "All domain namespaces reconciled",
		ObservedGeneration: app.Generation,
	})
	setCondition(&app.Status.Conditions, auditCondition(ctx, r.AuditLogger, auditCheckInterval))

	if err := r.Status().Update(ctx, app); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

func (r *ChoApplicationReconciler) ensurePeriodicVulnerabilityScanning(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec, nsName string) error {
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
	images := uniqueImagesFromComputes(computeList.Items)
	result, err := r.getScanner().ScanImages(ctx, images)
	if err != nil {
		// A missing scanner backend must not wedge the whole application
		// reconcile: record the degradation honestly and continue. Promotion
		// gating (which fails closed) is enforced separately in the
		// ChoPromotionRequest reconciler.
		if goerrors.Is(err, scanning.ErrScannerUnavailable) {
			setCondition(&app.Status.Conditions, metav1.Condition{
				Type:               "VulnerabilityScanningReady",
				Status:             metav1.ConditionFalse,
				Reason:             "ScannerUnavailable",
				Message:            fmt.Sprintf("Continuous vulnerability scanning is not running: %v", err),
				ObservedGeneration: app.Generation,
			})
			return nil
		}
		return err
	}
	setCondition(&app.Status.Conditions, metav1.Condition{
		Type:               "VulnerabilityScanningReady",
		Status:             metav1.ConditionTrue,
		Reason:             "ScanCompleted",
		Message:            fmt.Sprintf("Scanned %d images with %s", len(images), result.Scanner),
		ObservedGeneration: app.Generation,
	})

	reportName := fmt.Sprintf("%s-%s-vulnerability-report", app.Name, domain.Name)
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

func (r *ChoApplicationReconciler) ensureCrossApplicationLinks(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	for _, link := range app.Spec.Links {
		for _, consumer := range link.Consumers {
			artifacts := compiler.CompileCrossApplicationLink(app, link, consumer)
			for _, obj := range []*unstructured.Unstructured{artifacts.HTTPRoute, artifacts.ReferenceGrant, artifacts.CiliumPolicy, artifacts.CiliumEnvoyConfig} {
				if err := ensureUnstructured(ctx, r.Client, obj); err != nil {
					return err
				}
			}

			existingPolicy := &networkingv1.NetworkPolicy{}
			key := types.NamespacedName{Name: artifacts.DirectDenyPolicy.Name, Namespace: artifacts.DirectDenyPolicy.Namespace}
			if err := r.Get(ctx, key, existingPolicy); err != nil {
				if errors.IsNotFound(err) {
					if err := r.Create(ctx, artifacts.DirectDenyPolicy); err != nil {
						return err
					}
					continue
				}
				return err
			}
			existingPolicy.Spec = artifacts.DirectDenyPolicy.Spec
			existingPolicy.Labels = artifacts.DirectDenyPolicy.Labels
			if err := r.Update(ctx, existingPolicy); err != nil {
				return err
			}
		}
	}
	return nil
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

// ensureNamespace creates or updates a domain namespace with the correct labels.
func (r *ChoApplicationReconciler) ensureNamespace(ctx context.Context, app *choristerv1alpha1.ChoApplication, domainName, nsName string) error {
	return ensureIsolatedNamespace(ctx, r.Client, nsName, map[string]string{
		labelApplication: app.Name,
		labelDomain:      domainName,
	}, psaLevelForCompliance(app.Spec.Policy.Compliance))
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
	for domainName, nsName := range app.Status.DomainNamespaces {
		if err := r.deleteNamespace(ctx, app, domainName, nsName); err != nil {
			return err
		}
		log.Info("Cleaned up domain namespace", "namespace", nsName, "domain", domainName)
	}
	return nil
}

// deleteNamespace records and deletes the namespace of a domain if it exists.
func (r *ChoApplicationReconciler) deleteNamespace(ctx context.Context, app *choristerv1alpha1.ChoApplication, domainName, nsName string) error {
	ns := &corev1.Namespace{}
	err := r.Get(ctx, types.NamespacedName{Name: nsName}, ns)
	if errors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !ns.DeletionTimestamp.IsZero() {
		return nil // already recorded
	}
	reason := "domain removed from the application"
	if !app.DeletionTimestamp.IsZero() {
		reason = "application deleted"
	}
	event := newAuditEvent(app, "DomainNamespaceDeleted", auditActorUnknown, auditResultStarted,
		map[string]string{"namespace": nsName, "reason": reason}, string(ns.UID))
	event.Domain = domainName
	if err := writeAudit(ctx, r.Client, r.AuditLogger, app, event); err != nil {
		return err
	}
	return r.Delete(ctx, ns)
}

// setCondition updates or adds a condition in the conditions slice.
func setCondition(conditions *[]metav1.Condition, condition metav1.Condition) {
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
// Phase 15.1: Restricted domain L7 CiliumNetworkPolicy
// ---------------------------------------------------------------------------

func (r *ChoApplicationReconciler) ensureRestrictedDomainL7Policy(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec) error {
	if domain.Sensitivity != "restricted" {
		return nil
	}
	policy := compiler.CompileRestrictedDomainL7Policy(app, domain)
	return ensureUnstructured(ctx, r.Client, policy)
}

// ---------------------------------------------------------------------------
// Phase 15.2: Tetragon TracingPolicy for runtime detection
// ---------------------------------------------------------------------------

func (r *ChoApplicationReconciler) ensureTetragonTracingPolicy(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec) error {
	isRegulated := app.Spec.Policy.Compliance == "regulated"
	isRestricted := domain.Sensitivity == "restricted"
	if !isRegulated && !isRestricted {
		return nil
	}
	policy := compiler.CompileTetragonTracingPolicy(app, domain)
	return ensureUnstructured(ctx, r.Client, policy)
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

// ---------------------------------------------------------------------------
// Phase 16.1: cert-manager Certificate per domain
// ---------------------------------------------------------------------------

func (r *ChoApplicationReconciler) ensureDomainCertificate(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec) error {
	if domain.Sensitivity != "confidential" && domain.Sensitivity != "restricted" {
		return nil
	}
	cert := compiler.CompileCertManagerCertificate(app, domain)
	return ensureUnstructured(ctx, r.Client, cert)
}

// ---------------------------------------------------------------------------
// Phase 16.2: Cilium encryption for cross-domain traffic
// ---------------------------------------------------------------------------

func (r *ChoApplicationReconciler) ensureCiliumEncryptionPolicy(ctx context.Context, app *choristerv1alpha1.ChoApplication, domain choristerv1alpha1.DomainSpec) error {
	if domain.Sensitivity != "confidential" && domain.Sensitivity != "restricted" {
		return nil
	}
	// Only enforce if the domain has cross-domain traffic (consumes or supplies)
	if domain.Consumes == nil && domain.Supplies == nil {
		return nil
	}
	policy := compiler.CompileCiliumEncryptionPolicy(app, domain)
	return ensureUnstructured(ctx, r.Client, policy)
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoApplicationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoApplication{}).
		Named("choapplication").
		Complete(r)
}
