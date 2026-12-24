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
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/scanning"
	"github.com/chorister-dev/chorister/internal/validation"
)

// ChoPromotionRequestReconciler reconciles a ChoPromotionRequest object
type ChoPromotionRequestReconciler struct {
	client.Client
	// APIReader reads the pull secrets of a sandbox, to not keep every secret of the
	// cluster in memory. Falls back to Client when nil.
	APIReader      client.Reader
	Scheme         *runtime.Scheme
	Scanner        scanning.Scanner
	ClusterClients multicluster.ClientFactory
	AuditLogger    audit.Logger
	// RolloutLimit is how long promoted resources may take to run. Zero means defaultRolloutLimit.
	RolloutLimit time.Duration
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chopromotionrequests,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chopromotionrequests/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chopromotionrequests/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choapplications,verbs=get;list;watch
// +kubebuilder:rbac:groups=chorister.dev,resources=chocomputes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=choqueues,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chocaches,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chonetworks,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chostorages,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets;serviceaccounts,verbs=get
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chovulnerabilityreports/status,verbs=get;update;patch

// Reconcile drives the promotion request through its lifecycle:
// Pending → Approved → Executing → Completed/Failed
//
// Executing has two parts: copying the resources, and waiting until they run.
func (r *ChoPromotionRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	pr := &choristerv1alpha1.ChoPromotionRequest{}
	if err := r.Get(ctx, req.NamespacedName, pr); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if r.AuditLogger == nil {
		return ctrl.Result{}, errNoAuditLogger
	}
	if !pr.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalizePromotion(ctx, pr)
	}
	// Before the content is there, nobody can approve. So whatever was approved
	// can't disappear without an event.
	if controllerutil.AddFinalizer(pr, choristerv1alpha1.PromotionFinalizer) {
		if err := r.Update(ctx, pr); err != nil {
			return ctrl.Result{}, err
		}
	}
	content, refusal := r.promotionContent(ctx, pr)
	if unresolved := (*unresolvedError)(nil); goerrors.As(refusal, &unresolved) {
		log.Info("Promotion request waits for the digests of its images", "name", pr.Name, "reason", unresolved.message)
		return ctrl.Result{RequeueAfter: imageRetryInterval}, r.Status().Update(ctx, pr)
	}
	if refusal != nil && !ownership.IsRefused(refusal) {
		return ctrl.Result{}, refusal
	}
	if err := auditPromotionDecisions(ctx, r.Client, r.AuditLogger, pr); err != nil {
		return ctrl.Result{}, err
	}

	// Terminal states — nothing to do
	if isTerminalPromotion(pr) {
		if meta.RemoveStatusCondition(&pr.Status.Conditions, conditionChangesRecorded) { // rejected while it waited
			return ctrl.Result{}, r.Status().Update(ctx, pr)
		}
		return ctrl.Result{}, nil
	}

	// From here on, the sandbox doesn't matter anymore.
	if isCopied(pr) {
		return r.waitForRollout(ctx, pr)
	}

	if refusal != nil {
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonNamespaceRefused, refusal.Error())
	}

	// Approvals are for what the sandbox held at the time of the request.
	if current, err := content.summary(); err != nil {
		return ctrl.Result{}, err
	} else if current.Hash != pr.Status.Content.Hash {
		return ctrl.Result{}, r.askAgain(ctx, pr, "SandboxChanged", "The sandbox changed after the request")
	}

	// Initial state: set to Pending
	if pr.Status.Phase == "" {
		pr.Status.Phase = "Pending"
		setCondition(&pr.Status.Conditions, metav1.Condition{
			Type:               "Pending",
			Status:             metav1.ConditionTrue,
			Reason:             "AwaitingApproval",
			Message:            "Promotion request is awaiting required approvals",
			ObservedGeneration: pr.Generation,
		})
		if err := r.Status().Update(ctx, pr); err != nil {
			return ctrl.Result{}, err
		}
		log.Info("Created promotion request", "name", pr.Name, "phase", "Pending")
		return ctrl.Result{}, nil
	}

	// If Pending, check if approvals are sufficient
	if pr.Status.Phase == "Pending" {
		// Look up the ChoApplication to get promotion policy
		app := &choristerv1alpha1.ChoApplication{}
		if err := r.Get(ctx, types.NamespacedName{Name: pr.Spec.Application, Namespace: pr.Namespace}, app); err != nil {
			if errors.IsNotFound(err) {
				return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "ApplicationNotFound",
					fmt.Sprintf("Application %q not found", pr.Spec.Application))
			}
			return ctrl.Result{}, err
		}

		if proceed, res, err := r.checkPolicy(ctx, pr, app, content); err != nil || !proceed {
			return res, err
		}
		approvals := len(validApprovals(pr, app.Spec.Policy.Promotion.AllowedRoles))
		if err := r.moveTo(ctx, pr, choristerv1alpha1.PromotionApproved, "ApprovalsComplete",
			fmt.Sprintf("%d of %d required approvals received, by %s", approvals, app.Spec.Policy.Promotion.RequiredApprovers, rulesOf(app))); err != nil {
			return ctrl.Result{}, err
		}
		log.Info("Promotion request approved", "name", pr.Name, "approvals", approvals)
		// Re-fetch and continue to execution
		if err := r.Get(ctx, req.NamespacedName, pr); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Checked again under Executing: a promotion can be picked up there after a restart. The
	// rules too, as they may have changed since: one that they no longer let through must not
	// go on because it was approved before.
	app := &choristerv1alpha1.ChoApplication{}
	if pr.Status.Phase == choristerv1alpha1.PromotionApproved || pr.Status.Phase == choristerv1alpha1.PromotionExecuting {
		if err := r.Get(ctx, types.NamespacedName{Name: pr.Spec.Application, Namespace: pr.Namespace}, app); err != nil {
			return ctrl.Result{}, err
		}
		// Another application of the same name may have this namespace.
		err := ownership.RequireOwner(ctx, r.Client, app.Name+"-"+pr.Spec.Domain, ownership.ApplicationOwner(app))
		if ownership.IsRefused(err) {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonNamespaceRefused, err.Error())
		}
		if err != nil {
			return ctrl.Result{}, err
		}
		if proceed, res, err := r.checkPolicy(ctx, pr, app, content); err != nil || !proceed {
			return res, err
		}
	}

	// If Approved, execute the promotion
	if pr.Status.Phase == "Approved" {
		// Check for archived dependencies in the production namespace
		prodNs := fmt.Sprintf("%s-%s", pr.Spec.Application, pr.Spec.Domain)
		if archivedErrs := r.checkArchivedDependencies(ctx, prodNs, content); len(archivedErrs) > 0 {
			log.Info("Promotion blocked: archived dependencies found", "name", pr.Name, "errors", archivedErrs)
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "ArchivedDependency",
				fmt.Sprintf("Promotion blocked: %s", archivedErrs[0]))
		}

		if err := r.moveTo(ctx, pr, choristerv1alpha1.PromotionExecuting, "CopyingManifests",
			"Copying sandbox resources to production namespace, by "+rulesOf(app)); err != nil {
			return ctrl.Result{}, err
		}

		// Re-fetch after status update
		if err := r.Get(ctx, req.NamespacedName, pr); err != nil {
			return ctrl.Result{}, err
		}
	}

	// If Executing, copy resources (handles both fresh transition and retry after conflict/crash)
	if pr.Status.Phase == "Executing" {
		sandboxNs := SandboxNamespace(pr.Spec.Application, pr.Spec.Domain, pr.Spec.Sandbox)
		prodNs := fmt.Sprintf("%s-%s", pr.Spec.Application, pr.Spec.Domain)

		// Resolve the production cluster client.
		prodClient, targetClusterName := r.resolveProductionClient(ctx)

		err := content.copyTo(ctx, prodClient, prodNs, pr)
		if errors.IsConflict(err) {
			return ctrl.Result{}, err // Something wrote its status in between. Copying starts over.
		}
		if err != nil {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "ExecutionFailed",
				fmt.Sprintf("Failed to copy resources: %v", err))
		}

		if err := content.removeLeftovers(ctx, prodClient, prodNs, pr); err != nil {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "ExecutionFailed",
				fmt.Sprintf("Failed to remove what the sandbox doesn't have: %v", err))
		}

		// Archive stateful resources that exist in production but not in sandbox
		if err := r.archiveOrphanedStatefulResources(ctx, content, prodNs, pr); err != nil {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "ArchiveFailed",
				fmt.Sprintf("Failed to archive orphaned resources: %v", err))
		}

		pr.Status.CompiledWithRevision = pr.Spec.CompiledWithRevision
		pr.Status.TargetCluster = targetClusterName
		setCondition(&pr.Status.Conditions, metav1.Condition{
			Type:               choristerv1alpha1.PromotionCopied,
			Status:             metav1.ConditionTrue,
			Reason:             "ResourcesCopied",
			Message:            "Resources copied to production namespace " + prodNs,
			ObservedGeneration: pr.Generation,
		})
		if err := r.Status().Update(ctx, pr); err != nil {
			return ctrl.Result{}, err
		}
		log.Info("Copied promoted resources", "name", pr.Name, "sandbox", sandboxNs, "production", prodNs, "targetCluster", targetClusterName)
		return r.waitForRollout(ctx, pr)
	}

	return ctrl.Result{}, nil
}

const (
	// conditionChangesRecorded is there, and False, while a promotion waits for the audit log.
	conditionChangesRecorded = "ChangesRecorded"
	recordCheckInterval      = 5 * time.Second
)

// checkPolicy tells whether the rules of the application let a promotion through now.
// Stricter ones and an isolation count at once. If the latest change of the application isn't in the audit
// log yet, the promotion waits: that change may be what lets it through, by asking for
// fewer approvals or no scan, or by ending an isolation.
func (r *ChoPromotionRequestReconciler) checkPolicy(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, app *choristerv1alpha1.ChoApplication, content promotionContent) (bool, ctrl.Result, error) {
	policy := app.Spec.Policy.Promotion
	valid := validApprovals(pr, policy.AllowedRoles)
	recorded, waits, until, err := r.recordedApprovals(ctx, pr, valid)
	if err != nil {
		return false, ctrl.Result{}, err
	}
	if approvals := len(valid); approvals < policy.RequiredApprovers {
		if pr.Status.Phase != choristerv1alpha1.PromotionPending {
			if stand := meta.FindStatusCondition(pr.Status.Conditions, conditionApprovalsStand); stand != nil {
				return false, ctrl.Result{}, r.askAgain(ctx, pr, stand.Reason, fmt.Sprintf(
					"%d of %d required approvals are left. %s", approvals, policy.RequiredApprovers, stand.Message))
			}
			return false, ctrl.Result{}, r.askAgain(ctx, pr, "PolicyChanged", fmt.Sprintf(
				"After the approval, the policy of the application changed: %d of the %d approvals it asks for now were received", approvals, policy.RequiredApprovers))
		}
		if meta.RemoveStatusCondition(&pr.Status.Conditions, conditionChangesRecorded) {
			return false, ctrl.Result{}, r.Status().Update(ctx, pr)
		}
		return false, ctrl.Result{RequeueAfter: until}, nil
	}
	meta.RemoveStatusCondition(&pr.Status.Conditions, conditionApprovalsStand)
	if app.IsIsolated(pr.Spec.Domain) {
		return false, ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "DomainIsolated",
			fmt.Sprintf("Domain %q is isolated; promotion blocked", pr.Spec.Domain))
	}
	// The policy may have been a weaker one when the request was made.
	if images := withoutDigest(pr.Status.Content); approval.StrictCompliance(app) && len(images) > 0 {
		return false, ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "NoDigest",
			fmt.Sprintf("The policy of the application now asks for images with a digest, ask again. Approved without one: %s", strings.Join(images, ", ")))
	}
	waitsFor := ""
	if !onRecord(app) {
		waitsFor = "application " + app.Name
	} else if recorded < policy.RequiredApprovers {
		waitsFor = strings.Join(waits, ", ")
	}
	if waitsFor != "" {
		setCondition(&pr.Status.Conditions, metav1.Condition{
			Type:               conditionChangesRecorded,
			Status:             metav1.ConditionFalse,
			Reason:             reasonWaitingForAuditLog,
			Message:            fmt.Sprintf("The promotion waits until the audit log has the latest change of %s", waitsFor),
			ObservedGeneration: pr.Generation,
		})
		return false, ctrl.Result{RequeueAfter: recordCheckInterval}, r.Status().Update(ctx, pr)
	}
	if scan := meta.FindStatusCondition(pr.Status.Conditions, conditionSecurityScan); approval.NeedsSecurityScan(app) &&
		(scan == nil || scan.Status == metav1.ConditionFalse) { // The content is the same, so once is enough.
		return r.gatePromotionOnSecurityScan(ctx, pr, content)
	}
	return true, ctrl.Result{}, nil
}

// rulesOf says for an event which rules let a promotion through. The event about the
// application that names this generation has them in full.
func rulesOf(app *choristerv1alpha1.ChoApplication) string {
	return "the " + rulesIn(app.Generation, app.Name)
}

func rulesIn(generation int64, application string) string {
	return fmt.Sprintf("rules in generation %d of application %s", generation, application)
}

// askAgain ends a promotion because something changed after people had agreed to it.
func (r *ChoPromotionRequestReconciler) askAgain(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, reason, message string) error {
	message += ", ask again"
	if pr.Status.Phase == choristerv1alpha1.PromotionExecuting {
		message += ". An interrupted attempt may have copied some of the approved resources already"
	}
	return r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reason, message)
}

// promotionContent reads what the promotion copies. The first time, it saves the
// summary in the status, which the approvals then stand for. It returns a
// RefusedError for somebody else's sandbox, before anything of it can be seen, and
// an unresolvedError if the request has to wait for the digest of an image.
func (r *ChoPromotionRequestReconciler) promotionContent(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) (promotionContent, error) {
	if isTerminalPromotion(pr) || isCopied(pr) {
		return nil, nil
	}
	sandboxNs := SandboxNamespace(pr.Spec.Application, pr.Spec.Domain, pr.Spec.Sandbox)
	if err := r.checkSandbox(ctx, pr, sandboxNs); err != nil {
		return nil, err
	}
	content, err := readPromotionContent(ctx, r.Client, sandboxNs)
	if err != nil {
		return nil, err
	}
	if pr.Status.Content != nil {
		content.useDigests(pr.Status.Content)
		return content, nil
	}
	if err := r.resolveImages(ctx, pr, sandboxNs, content); err != nil {
		return nil, err
	}
	summary, err := content.summary()
	if err != nil {
		return nil, err
	}
	if summary.Removes, err = r.removes(ctx, pr, content); err != nil {
		return nil, err
	}
	pr.Status.Content = summary
	return content, r.Status().Update(ctx, pr)
}

// removes lists what the promotion would delete from production. It tells nothing about the
// namespace of another application: the promotion fails for that later on.
func (r *ChoPromotionRequestReconciler) removes(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, content promotionContent) ([]choristerv1alpha1.PromotedResource, error) {
	namespace := pr.Spec.Application + "-" + pr.Spec.Domain
	owner := ownership.ApplicationOwner(&choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: pr.Namespace, Name: pr.Spec.Application}})
	if err := ownership.RequireOwner(ctx, r.Client, namespace, owner); ownership.IsRefused(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	production, _ := r.resolveProductionClient(ctx)
	there, err := readPromotionContent(ctx, production, namespace)
	if err != nil {
		return nil, err
	}
	summary, err := content.leftovers(there).summary()
	if err != nil {
		return nil, err
	}
	return summary.Resources, nil
}

// moveTo saves the next phase of a promotion request and records it. Until the
// log has it, the next reconciliation goes no further than trying that again.
func (r *ChoPromotionRequestReconciler) moveTo(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, phase, reason, message string) error {
	result := auditResultSuccess
	details := contentDetails(pr, map[string]string{"sandbox": pr.Spec.Sandbox, "reason": reason, "message": message})
	switch phase {
	case choristerv1alpha1.PromotionExecuting:
		result = auditResultStarted
	case choristerv1alpha1.PromotionFailed:
		result = auditResultFailure
	case choristerv1alpha1.PromotionCompleted:
		if pr.Status.TargetCluster != "" {
			details["targetCluster"] = pr.Status.TargetCluster
		}
	}
	pr.Status.Phase = phase
	meta.RemoveStatusCondition(&pr.Status.Conditions, conditionChangesRecorded)
	setCondition(&pr.Status.Conditions, metav1.Condition{
		Type:               phase,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: pr.Generation,
	})
	facts := slices.Clone(auditedFacts(pr.Status.Audited))
	if phase == choristerv1alpha1.PromotionRejected {
		facts = append(facts, factRejected)
	}
	return recordChange(ctx, r.Client, r.AuditLogger, pr, choristerv1alpha1.AuditedState{Generation: pr.Generation, Facts: facts},
		newAuditEvent(pr, "Promotion"+phase, auditActorController, result, details))
}

func isTerminalPromotion(pr *choristerv1alpha1.ChoPromotionRequest) bool {
	switch pr.Status.Phase {
	case choristerv1alpha1.PromotionCompleted, choristerv1alpha1.PromotionFailed, choristerv1alpha1.PromotionRejected:
		return true
	}
	return false
}

// checkSandbox makes sure that a sandbox namespace belongs to the sandbox the request
// names. It is found by name, and another sandbox can have the same one: that of
// another team, or that of domain "b-c" of application "a" for "c" of "a-b".
func (r *ChoPromotionRequestReconciler) checkSandbox(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, sandboxNs string) error {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: sandboxNs}, ns); err != nil {
		return client.IgnoreNotFound(err) // Nothing to copy.
	}
	owner := ns.Annotations[ownership.Annotation]
	name, sameTeam := strings.CutPrefix(owner, "ChoSandbox/"+pr.Namespace+"/")
	if !sameTeam {
		return &ownership.RefusedError{Namespace: sandboxNs, Reason: fmt.Sprintf("it belongs to %q, not to a sandbox in namespace %s", owner, pr.Namespace)}
	}
	sandbox := &choristerv1alpha1.ChoSandbox{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: pr.Namespace}, sandbox); client.IgnoreNotFound(err) != nil {
		return err
	}
	if spec := sandbox.Spec; spec.Application != pr.Spec.Application || spec.Domain != pr.Spec.Domain || spec.Name != pr.Spec.Sandbox {
		return &ownership.RefusedError{Namespace: sandboxNs, Reason: fmt.Sprintf("it belongs to %q, which is not sandbox %q of domain %q of application %q",
			owner, pr.Spec.Sandbox, pr.Spec.Domain, pr.Spec.Application)}
	}
	return nil
}

func isRoleAllowed(role string, allowed []string) bool {
	return slices.Contains(allowed, role)
}

// recordedApprovals counts those of approvals whose approver has the role according to the
// audit log too, and says which memberships wait, as the log doesn't have the latest change. until is
// how long the first of all these memberships still lasts, or 0.
func (r *ChoPromotionRequestReconciler) recordedApprovals(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, approvals []choristerv1alpha1.PromotionApproval) (count int, waits []string, until time.Duration, err error) {
	now := time.Now()
	for _, a := range approvals {
		standing, err := approval.StandingOf(ctx, r.Client, pr, a, now)
		if err != nil {
			return 0, nil, 0, err
		}
		if end := standing.Until; end != nil {
			if left := max(end.Sub(now), 0) + time.Second; until == 0 || left < until {
				until = left
			}
		}
		switch {
		case standing.Waits != "":
			waits = append(waits, "membership "+standing.Waits)
		case standing.Lost != "": // just now, see endLostApprovals
			waits = append(waits, "the membership of "+a.Approver)
		default:
			count++
		}
	}
	return count, waits, until, nil
}

// validApprovals returns the approvals that the webhook admitted, from allowed
// roles. Each approver counts at most once, and the requester can never approve
// their own request.
func validApprovals(pr *choristerv1alpha1.ChoPromotionRequest, allowedRoles []string) []choristerv1alpha1.PromotionApproval {
	var valid []choristerv1alpha1.PromotionApproval
	seen := map[string]bool{}
	for _, a := range pr.Status.Approvals {
		if seen[a.Approver] || a.Approver == pr.Spec.RequestedBy || !approval.Sealed(pr, a) {
			continue
		}
		seen[a.Approver] = true
		if isRoleAllowed(a.Role, allowedRoles) {
			valid = append(valid, a)
		}
	}
	return valid
}

func (r *ChoPromotionRequestReconciler) getScanner() scanning.Scanner {
	if r.Scanner != nil {
		return r.Scanner
	}
	return scanning.NewDefaultScanner()
}

// conditionSecurityScan says what the scan of the images of a promotion found.
const conditionSecurityScan = "SecurityScanReady"

// gatePromotionOnSecurityScan runs the required scan before a promotion:
// proceed=true means it found nothing critical, or that there is no image to scan
// and so no report. Without a scan, the promotion doesn't go on: it says why in the
// condition SecurityScanReady and tries again.
func (r *ChoPromotionRequestReconciler) gatePromotionOnSecurityScan(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, content promotionContent) (bool, ctrl.Result, error) {
	// Saved with the next phase, or below if there is none.
	setScan := func(status metav1.ConditionStatus, reason, message string) {
		setCondition(&pr.Status.Conditions, metav1.Condition{
			Type: conditionSecurityScan, Status: status, Reason: reason, Message: message, ObservedGeneration: pr.Generation,
		})
	}

	images := uniqueImagesFromComputes(content.computes())
	if len(images) == 0 {
		setScan(metav1.ConditionUnknown, "NothingToScan", "No image was scanned: the promotion has no ChoCompute")
		return true, ctrl.Result{}, nil
	}
	// The image comes from the sandbox, and so does the login to look at it.
	sandboxNs := SandboxNamespace(pr.Spec.Application, pr.Spec.Domain, pr.Spec.Sandbox)
	credentials, problems, err := pullCredentials(ctx, r.secretReader(), sandboxNs)
	if err != nil {
		return false, ctrl.Result{}, err
	}
	result, err := r.getScanner().ScanImages(ctx, images, credentials)
	if err != nil {
		reason := reasonScanFailed
		if goerrors.Is(err, scanning.ErrScannerUnavailable) {
			reason = "ScannerUnavailable"
		}
		setScan(metav1.ConditionFalse, reason, fmt.Sprintf("Promotion is blocked until its images are scanned: %s",
			joinMessages(append([]string{stableText(err)}, problems...))))
		if err := r.Status().Update(ctx, pr); err != nil {
			return false, ctrl.Result{}, err
		}
		logf.FromContext(ctx).Error(err, "Security scan failed; promotion blocked", "name", pr.Name)
		return false, ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
	}
	if result.CriticalCount > 0 {
		setScan(metav1.ConditionFalse, "CriticalFindings", fmt.Sprintf("Scanned %d images with %s: %d critical findings, see ChoVulnerabilityReport %s-scan",
			len(images), result.Scanner, result.CriticalCount, pr.Name))
	} else {
		setScan(metav1.ConditionTrue, "ScanCompleted", fmt.Sprintf("Scanned %d images with %s: nothing critical", len(images), result.Scanner))
	}
	blocked, err := r.recordPromotionScan(ctx, pr, images, result)
	return !blocked && err == nil, ctrl.Result{}, err
}

// recordPromotionScan writes the report and rejects the promotion if there are
// critical findings.
func (r *ChoPromotionRequestReconciler) recordPromotionScan(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, images []string, result scanning.ScanResult) (bool, error) {
	report := &choristerv1alpha1.ChoVulnerabilityReport{}
	key := types.NamespacedName{Name: pr.Name + "-scan", Namespace: pr.Namespace}
	if err := r.Get(ctx, key, report); err != nil {
		if !errors.IsNotFound(err) {
			return false, err
		}
		report = &choristerv1alpha1.ChoVulnerabilityReport{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{
				Application: pr.Spec.Application,
				Domain:      pr.Spec.Domain,
				Trigger:     "promotion",
				TargetRef:   pr.Name,
				Images:      images,
			},
		}
		if err := r.Create(ctx, report); err != nil {
			return false, err
		}
		if err := r.Get(ctx, key, report); err != nil {
			return false, err
		}
	} else {
		report.Spec.Images = images
		report.Spec.Application = pr.Spec.Application
		report.Spec.Domain = pr.Spec.Domain
		report.Spec.Trigger = "promotion"
		report.Spec.TargetRef = pr.Name
		if err := r.Update(ctx, report); err != nil {
			return false, err
		}
	}

	now := metav1.Now()
	report.Status.Scanner = result.Scanner
	report.Status.CriticalCount = result.CriticalCount
	report.Status.Findings = result.Findings
	report.Status.ScannedAt = &now
	if result.CriticalCount > 0 {
		report.Status.Phase = "Blocked"
		setCondition(&report.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "CriticalFindings", Message: "Promotion blocked by critical image vulnerabilities"})
		if err := r.Status().Update(ctx, report); err != nil {
			return false, err
		}

		if err := r.moveTo(ctx, pr, choristerv1alpha1.PromotionRejected, "ImageScanFailed",
			"Promotion blocked by critical image vulnerabilities"); err != nil {
			return false, err
		}
		return true, nil
	}

	report.Status.Phase = "Passed"
	setCondition(&report.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "ScanPassed", Message: "Promotion scan completed without critical findings"})
	return false, r.Status().Update(ctx, report)
}

// archiveOrphanedStatefulResources transitions stateful resources to Archived
// when they exist in production but not in sandbox.
func (r *ChoPromotionRequestReconciler) archiveOrphanedStatefulResources(
	ctx context.Context, content promotionContent, prodNs string, pr *choristerv1alpha1.ChoPromotionRequest,
) error {
	log := logf.FromContext(ctx)
	retention := r.getArchiveRetention(ctx, pr)

	// Archive orphaned ChoDatabase resources
	if err := r.archiveOrphanedDatabases(ctx, content.names("ChoDatabase"), prodNs, retention, log); err != nil {
		return err
	}

	// Archive orphaned ChoQueue resources
	if err := r.archiveOrphanedQueues(ctx, content.names("ChoQueue"), prodNs, retention, log); err != nil {
		return err
	}

	// Archive orphaned ChoStorage resources
	if err := r.archiveOrphanedStorages(ctx, content.names("ChoStorage"), prodNs, retention, log); err != nil {
		return err
	}

	// Archive orphaned ChoCache resources
	if err := r.archiveOrphanedCaches(ctx, content.names("ChoCache"), prodNs, retention, log); err != nil {
		return err
	}

	return nil
}

func (r *ChoPromotionRequestReconciler) archiveOrphanedDatabases(
	ctx context.Context, sandboxNames map[string]bool, prodNs string, retention time.Duration, log logr.Logger,
) error {
	prodDBs := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.List(ctx, prodDBs, client.InNamespace(prodNs)); err != nil {
		return fmt.Errorf("listing production ChoDatabases: %w", err)
	}

	for i := range prodDBs.Items {
		db := &prodDBs.Items[i]
		if sandboxNames[db.Name] || db.Status.Lifecycle == "Archived" || db.Status.Lifecycle == "Deletable" {
			continue
		}
		now := metav1.Now()
		deletableAfter := metav1.NewTime(now.Add(retention))
		db.Status.Lifecycle = "Archived"
		db.Status.ArchivedAt = &now
		db.Status.DeletableAfter = &deletableAfter
		db.Status.Ready = false
		setCondition(&db.Status.Conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionFalse,
			Reason:  "Archived",
			Message: "Resource archived during promotion (removed from sandbox DSL)",
		})
		if err := r.Status().Update(ctx, db); err != nil {
			return fmt.Errorf("archiving ChoDatabase %s: %w", db.Name, err)
		}
		log.Info("Archived orphaned ChoDatabase", "name", db.Name, "namespace", prodNs)
	}
	return nil
}

func (r *ChoPromotionRequestReconciler) archiveOrphanedQueues(
	ctx context.Context, sandboxNames map[string]bool, prodNs string, retention time.Duration, log logr.Logger,
) error {
	prodQueues := &choristerv1alpha1.ChoQueueList{}
	if err := r.List(ctx, prodQueues, client.InNamespace(prodNs)); err != nil {
		return fmt.Errorf("listing production ChoQueues: %w", err)
	}

	for i := range prodQueues.Items {
		q := &prodQueues.Items[i]
		if sandboxNames[q.Name] || q.Status.Lifecycle == "Archived" || q.Status.Lifecycle == "Deletable" {
			continue
		}
		now := metav1.Now()
		deletableAfter := metav1.NewTime(now.Add(retention))
		q.Status.Lifecycle = "Archived"
		q.Status.ArchivedAt = &now
		q.Status.DeletableAfter = &deletableAfter
		q.Status.Ready = false
		setCondition(&q.Status.Conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionFalse,
			Reason:  "Archived",
			Message: "Resource archived during promotion (removed from sandbox DSL)",
		})
		if err := r.Status().Update(ctx, q); err != nil {
			return fmt.Errorf("archiving ChoQueue %s: %w", q.Name, err)
		}
		log.Info("Archived orphaned ChoQueue", "name", q.Name, "namespace", prodNs)
	}
	return nil
}

func (r *ChoPromotionRequestReconciler) archiveOrphanedStorages(
	ctx context.Context, sandboxNames map[string]bool, prodNs string, retention time.Duration, log logr.Logger,
) error {
	prodStorages := &choristerv1alpha1.ChoStorageList{}
	if err := r.List(ctx, prodStorages, client.InNamespace(prodNs)); err != nil {
		return fmt.Errorf("listing production ChoStorages: %w", err)
	}

	for i := range prodStorages.Items {
		s := &prodStorages.Items[i]
		if sandboxNames[s.Name] || s.Status.Lifecycle == "Archived" || s.Status.Lifecycle == "Deletable" {
			continue
		}
		now := metav1.Now()
		deletableAfter := metav1.NewTime(now.Add(retention))
		s.Status.Lifecycle = "Archived"
		s.Status.ArchivedAt = &now
		s.Status.DeletableAfter = &deletableAfter
		s.Status.Ready = false
		setCondition(&s.Status.Conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionFalse,
			Reason:  "Archived",
			Message: "Resource archived during promotion (removed from sandbox DSL)",
		})
		if err := r.Status().Update(ctx, s); err != nil {
			return fmt.Errorf("archiving ChoStorage %s: %w", s.Name, err)
		}
		log.Info("Archived orphaned ChoStorage", "name", s.Name, "namespace", prodNs)
	}
	return nil
}

func (r *ChoPromotionRequestReconciler) archiveOrphanedCaches(
	ctx context.Context, sandboxNames map[string]bool, prodNs string, retention time.Duration, log logr.Logger,
) error {
	prodCaches := &choristerv1alpha1.ChoCacheList{}
	if err := r.List(ctx, prodCaches, client.InNamespace(prodNs)); err != nil {
		return fmt.Errorf("listing production ChoCaches: %w", err)
	}

	for i := range prodCaches.Items {
		c := &prodCaches.Items[i]
		if sandboxNames[c.Name] || c.Status.Lifecycle == "Archived" || c.Status.Lifecycle == "Deletable" {
			continue
		}
		now := metav1.Now()
		deletableAfter := metav1.NewTime(now.Add(retention))
		c.Status.Lifecycle = "Archived"
		c.Status.ArchivedAt = &now
		c.Status.DeletableAfter = &deletableAfter
		c.Status.Ready = false
		setCondition(&c.Status.Conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionFalse,
			Reason:  "Archived",
			Message: "Resource archived during promotion (removed from sandbox DSL)",
		})
		if err := r.Status().Update(ctx, c); err != nil {
			return fmt.Errorf("archiving ChoCache %s: %w", c.Name, err)
		}
		log.Info("Archived orphaned ChoCache", "name", c.Name, "namespace", prodNs)
	}
	return nil
}

// checkArchivedDependencies lists stateful resources in the production namespace
// and returns validation errors if any are in the Archived lifecycle state, except those
// that the promotion brings back.
func (r *ChoPromotionRequestReconciler) checkArchivedDependencies(ctx context.Context, prodNs string, content promotionContent) []string {
	databases := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.List(ctx, databases, client.InNamespace(prodNs)); err != nil {
		return []string{fmt.Sprintf("listing production ChoDatabases: %v", err)}
	}

	queues := &choristerv1alpha1.ChoQueueList{}
	if err := r.List(ctx, queues, client.InNamespace(prodNs)); err != nil {
		return []string{fmt.Sprintf("listing production ChoQueues: %v", err)}
	}

	storages := &choristerv1alpha1.ChoStorageList{}
	if err := r.List(ctx, storages, client.InNamespace(prodNs)); err != nil {
		return []string{fmt.Sprintf("listing production ChoStorages: %v", err)}
	}

	back := content.names("ChoDatabase")
	databases.Items = slices.DeleteFunc(databases.Items, func(o choristerv1alpha1.ChoDatabase) bool { return back[o.Name] })
	back = content.names("ChoQueue")
	queues.Items = slices.DeleteFunc(queues.Items, func(o choristerv1alpha1.ChoQueue) bool { return back[o.Name] })
	back = content.names("ChoStorage")
	storages.Items = slices.DeleteFunc(storages.Items, func(o choristerv1alpha1.ChoStorage) bool { return back[o.Name] })
	return validation.ValidateArchivedResourceDependencies(databases.Items, queues.Items, storages.Items)
}

// getArchiveRetention returns the archive retention duration from the application policy.
func (r *ChoPromotionRequestReconciler) getArchiveRetention(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) time.Duration {
	defaultRetention := 30 * 24 * time.Hour

	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, types.NamespacedName{Name: pr.Spec.Application, Namespace: pr.Namespace}, app); err != nil {
		return defaultRetention
	}

	if app.Spec.Policy.ArchiveRetention == "" {
		return defaultRetention
	}

	duration, err := validation.ParseRetentionDuration(app.Spec.Policy.ArchiveRetention)
	if err != nil {
		return defaultRetention
	}
	if duration < defaultRetention {
		logf.FromContext(ctx).Info("ArchiveRetention below 30-day minimum; clamping to default",
			"configured", app.Spec.Policy.ArchiveRetention, "applied", defaultRetention)
		return defaultRetention
	}
	return duration
}

// resolveProductionClient returns the client for production workloads and the cluster name.
// If a production-role cluster is registered, it returns that remote client.
// Otherwise it falls back to the local (home) client with an empty cluster name.
func (r *ChoPromotionRequestReconciler) resolveProductionClient(ctx context.Context) (client.Client, string) {
	if r.ClusterClients == nil {
		return r.Client, ""
	}
	c, err := r.ClusterClients.ClientForRole(ctx, multicluster.ClusterRoleProduction)
	if err != nil {
		return r.Client, ""
	}
	// If the returned client is the same as local, we're in single-cluster mode.
	if c == r.ClusterClients.Local() {
		return r.Client, ""
	}
	// Find the cluster name for the production role.
	name := r.resolveClusterNameForRole(ctx, multicluster.ClusterRoleProduction)
	return c, name
}

// resolveClusterNameForRole looks up the ChoCluster to find the first cluster name with the given role.
func (r *ChoPromotionRequestReconciler) resolveClusterNameForRole(ctx context.Context, role multicluster.ClusterRole) string {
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

// SetupWithManager sets up the controller with the Manager.
func (r *ChoPromotionRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&choristerv1alpha1.ChoPromotionRequest{}).
		Watches(&choristerv1alpha1.ChoDomainMembership{}, handler.EnqueueRequestsFromMapFunc(r.requestsOfMember)).
		Named("chopromotionrequest").
		Complete(r)
}
