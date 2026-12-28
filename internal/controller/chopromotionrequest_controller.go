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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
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
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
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
	if err := patchFinalizer(ctx, r.Client, pr, choristerv1alpha1.PromotionFinalizer, controllerutil.AddFinalizer); err != nil {
		return ctrl.Result{}, err
	}
	if err := freeDeclared(ctx, r.Client, pr); err != nil {
		return ctrl.Result{}, err
	}
	production, cluster, unconnected := r.resolveProductionClient(ctx, pr)
	var content promotionContent
	var refusal error
	if unconnected == nil {
		content, refusal = r.promotionContent(ctx, pr, production, cluster)
	}
	if unresolved := (*unresolvedError)(nil); goerrors.As(refusal, &unresolved) {
		meta.RemoveStatusCondition(&pr.Status.Conditions, conditionTrafficEncrypted) // Nobody looks at the nodes until then.
		log.Info("Promotion request waits for the digests of its images", "name", pr.Name, "reason", unresolved.message)
		return ctrl.Result{RequeueAfter: imageRetryInterval}, r.Status().Update(ctx, pr)
	}
	tooBig := (*tooBigError)(nil)
	if refusal != nil && !ownership.IsRefused(refusal) && !goerrors.Is(refusal, errUnedited) && !goerrors.As(refusal, &tooBig) {
		return ctrl.Result{}, refusal
	}
	if err := auditPromotionDecisions(ctx, r.Client, r.AuditLogger, pr); err != nil {
		return ctrl.Result{}, err
	}

	// Terminal states — nothing to do
	if isTerminalPromotion(pr) {
		if endWaiting(pr) { // rejected while it waited
			return ctrl.Result{}, r.Status().Update(ctx, pr)
		}
		return ctrl.Result{}, nil
	}
	if err := approval.CheckRequester(pr); err != nil {
		return ctrl.Result{}, r.askAgain(ctx, pr, "RequesterUnknown", err.Error())
	}
	if err := approval.CheckContent(pr); err != nil {
		return ctrl.Result{}, r.askAgain(ctx, pr, "ContentRefused", err.Error())
	}

	if unconnected != nil {
		meta.RemoveStatusCondition(&pr.Status.Conditions, conditionTrafficEncrypted) // Nobody can ask its nodes now.
		setCondition(&pr.Status.Conditions, clusterNotConnected(conditionClusterConnected, pr, unconnected))
		return ctrl.Result{RequeueAfter: clusterRetryInterval}, r.Status().Update(ctx, pr)
	}
	if meta.RemoveStatusCondition(&pr.Status.Conditions, conditionClusterConnected) {
		if err := r.Status().Update(ctx, pr); err != nil {
			return ctrl.Result{}, err
		}
	}

	// From here on, the sandbox doesn't matter anymore.
	if isCopied(pr) {
		return r.waitForRollout(ctx, pr, production)
	}

	if goerrors.Is(refusal, errUnedited) {
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, choristerv1alpha1.ReasonChangedWithoutEdit, "The sandbox can't be promoted: "+refusal.Error())
	}
	if tooBig != nil {
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "TooMuchToShow", "Promotion blocked: "+tooBig.Error())
	}
	if refusal != nil {
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonNamespaceRefused, refusal.Error())
	}

	// They are for the cluster where production was then, too.
	if cluster != pr.Status.TargetCluster {
		return ctrl.Result{}, r.askAgain(ctx, pr, "ClusterChanged",
			fmt.Sprintf("After the request, %s became the cluster of production. The request was for %s", clusterText(cluster), clusterText(pr.Status.TargetCluster)))
	}

	// Approvals are for what the sandbox held at the time of the request.
	if current, err := content.summary(); err != nil {
		return ctrl.Result{}, err
	} else if current.Hash != pr.Status.Content.Hash {
		return ctrl.Result{}, r.askAgain(ctx, pr, "SandboxChanged", "The sandbox changed after the request")
	}

	// Before anybody approves in vain, and again right before copying starts.
	if pr.Status.Phase != choristerv1alpha1.PromotionExecuting {
		there, err := r.productionContent(ctx, pr, production)
		if err != nil {
			return ctrl.Result{}, err
		}
		if unseen, err := content.unseen(there, pr.Status.Content); err != nil {
			return ctrl.Result{}, err
		} else if len(unseen) > 0 {
			return ctrl.Result{}, r.askAgain(ctx, pr, "ProductionChanged",
				fmt.Sprintf("Production changed after the request (%s), so this promotion would change more than the approvers see", redact.Join(unseen, ", ")))
		}
		if problem := content.cantReplace(there); problem != "" {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "CantReplace", "Promotion blocked: "+problem)
		}
		others, err := r.consumers(ctx, pr, production)
		if err != nil {
			return ctrl.Result{}, err
		}
		elsewhere, err := r.startsToUse(ctx, pr, production, content, there)
		if err != nil {
			return ctrl.Result{}, err
		}
		if uses := append(content.usesArchived(there, pr.Status.Content, others), elsewhere...); len(uses) > 0 {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "ArchivedDependency",
				fmt.Sprintf("Promotion blocked: %s. Put what they use into the sandbox, or take out what refers to it, and ask again", opening.Some(uses, "; ")))
		}
		gives, err := content.givesUp(ctx, production, pr.Spec.Application+"-"+pr.Spec.Domain, there)
		if err != nil {
			return ctrl.Result{}, err
		}
		if err := content.asRead(ctx, production, pr, there, gives); err != nil {
			return r.notAsRead(ctx, pr, err)
		}
		if meta.RemoveStatusCondition(&pr.Status.Conditions, conditionDatabasesSettled) {
			if err := r.Status().Update(ctx, pr); err != nil {
				return ctrl.Result{}, err
			}
		}
		if problem, err := content.cantRestore(ctx, production, pr.Spec.Application+"-"+pr.Spec.Domain, there); err != nil {
			return ctrl.Result{}, err
		} else if problem != "" {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "CantRestore", "Promotion blocked: "+problem)
		}
		for _, one := range gives {
			if !slices.Contains(pr.Status.Content.Warnings, one.says) {
				return ctrl.Result{}, r.askAgain(ctx, pr, "DataLost", "What production has of a database changed after the request, and the approvers don't see it: "+one.says)
			}
		}
		if problem, err := content.cantResize(ctx, production, pr.Spec.Application+"-"+pr.Spec.Domain); err != nil {
			return ctrl.Result{}, err
		} else if problem != "" {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "CantResize", "Promotion blocked: "+problem)
		}
		if problem := content.samePath(there, pr.Status.Content); problem != "" {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonPathTaken, "Promotion blocked: "+problem+", and ask again")
		}
		if problem := content.wrongPort(); problem != "" {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonWrongPort, "Promotion blocked: "+problem+". Correct one of them in the sandbox, and ask again")
		}
		if problems, waits, err := r.notAllowed(ctx, pr, content); err != nil {
			return ctrl.Result{}, err
		} else if waits {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "NetworkNotAllowed",
				fmt.Sprintf("Promotion blocked: application %[1]q declares what this needs, but nobody has approved that yet. Who can: chorister requests --app %[1]s. "+
					"Ask again after that. By what is approved: %[2]s", pr.Spec.Application, redact.Join(problems, "; ")))
		} else if len(problems) > 0 {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "NetworkNotAllowed",
				fmt.Sprintf("Promotion blocked: %s. Have an administrator allow it in the application, or take it out of the sandbox, and ask again", redact.Join(problems, "; ")))
		}
		ways, err := r.ways(ctx, pr)
		if err != nil {
			return ctrl.Result{}, err
		}
		for _, way := range ways {
			if !way.shownIn(pr.Status.Content.Ways) {
				return ctrl.Result{}, r.askAgain(ctx, pr, "WaysChanged", "The application opened a way after the request, which the approvers don't see: "+way.String())
			}
		}
		_, starts, err := content.claimChanges(ctx, production, nil, pr.Spec.Application+"-"+pr.Spec.Domain, there)
		if err != nil {
			return ctrl.Result{}, err
		}
		if !slices.EqualFunc(starts, pr.Status.Content.StartsWith, choristerv1alpha1.FoundClaim.Same) {
			return ctrl.Result{}, r.askAgain(ctx, pr, "OldDataChanged",
				"Which data is there already, for what this promotion puts into production, changed after the request")
		}
	}

	// Before anybody approves, so that they know. What has begun goes on: half of it would be worse.
	inClear := false
	if pr.Status.Phase != choristerv1alpha1.PromotionExecuting {
		var changed bool
		if inClear, changed = awaitEncryption(ctx, pr, production); changed && pr.Status.Phase != "" {
			if err := r.Status().Update(ctx, pr); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	nextLook := encryptionCheckInterval // Or the approvers would read what was so long ago.
	if inClear {
		nextLook = clusterRetryInterval
	}

	// Initial state: set to Pending
	if pr.Status.Phase == "" {
		toPending(pr)
		if err := r.Status().Update(ctx, pr); err != nil {
			return ctrl.Result{}, err
		}
		log.Info("Created promotion request", "name", pr.Name, "phase", "Pending")
		return ctrl.Result{RequeueAfter: nextLook}, nil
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

		if proceed, res, err := r.checkPolicy(ctx, pr, app, content); err != nil {
			return res, err
		} else if !proceed {
			if !isTerminalPromotion(pr) && (res.RequeueAfter == 0 || res.RequeueAfter > nextLook) {
				res.RequeueAfter = nextLook
			}
			return res, nil
		} else if inClear {
			return ctrl.Result{RequeueAfter: nextLook}, r.Status().Update(ctx, pr) // With what the scan said.
		}
		rules := opening.InForce(app).Spec.Policy.Promotion
		approvals := len(validApprovals(pr, rules.AllowedRoles))
		if err := r.moveTo(ctx, pr, choristerv1alpha1.PromotionApproved, "ApprovalsComplete",
			fmt.Sprintf("%d of %d required approvals received, by %s", approvals, rules.RequiredApprovers, rulesOf(app))); err != nil {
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
		err := ownership.RequireOwner(ctx, production, app.Name+"-"+pr.Spec.Domain, ownership.ApplicationOwner(app))
		if ownership.IsRefused(err) {
			message := err.Error()
			if cluster != "" {
				message = fmt.Sprintf("In the cluster %s: %s", cluster, message)
				// From here, nobody would write its network policies, so it would be open.
				if refused := (*ownership.RefusedError)(nil); goerrors.As(err, &refused) && refused.Missing {
					message += fmt.Sprintf(". The chorister over there makes it: create the ChoApplication %s/%s in the cluster %s first",
						app.Namespace, app.Name, cluster)
				}
			}
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonNamespaceRefused, message)
		}
		if err != nil {
			return ctrl.Result{}, err
		}
		if proceed, res, err := r.checkPolicy(ctx, pr, app, content); err != nil || !proceed {
			return res, err
		}
		production = placedFor(production, app)
	}

	// If Approved, execute the promotion
	if pr.Status.Phase == "Approved" {
		// Again, because what is above can take minutes: a scan does.
		if inClear, _ = awaitEncryption(ctx, pr, production); inClear {
			return ctrl.Result{RequeueAfter: clusterRetryInterval}, r.Status().Update(ctx, pr)
		}
		pr.Status.Removals = &choristerv1alpha1.PromotionRemovals{} // From here on, chorister notes what it removes.
		if err := r.moveTo(ctx, pr, choristerv1alpha1.PromotionExecuting, "CopyingManifests",
			"Started copying sandbox resources to production namespace, by "+rulesOf(app)); err != nil {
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

		// Somebody can isolate the domain while this goes on.
		goOn := r.unlessIsolated(ctx, pr)
		end := func(err error, reason, what string) error {
			switch {
			case errors.IsConflict(err):
				return err // Something wrote its status in between. Copying starts over.
			case goerrors.Is(err, errDomainIsolated):
				return r.failIsolated(ctx, pr, nil)
			}
			return r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reason, fmt.Sprintf("Failed to %s: %v", what, err))
		}

		if err := content.copyTo(ctx, production, prodNs, pr, goOn); goerrors.As(err, new(*notAsRead)) {
			return r.notAsRead(ctx, pr, err)
		} else if err != nil {
			return ctrl.Result{}, end(err, reasonExecutionFailed, "copy resources")
		}

		// Some of it can stay until what comes runs. waitForRollout removes that, and tries again what fails here.
		goes, _, _, _, err := goingOut(ctx, production, prodNs, pr, app)
		if err != nil {
			return ctrl.Result{}, err
		}
		if err := r.noteRemovals(ctx, pr, goes); err != nil {
			return ctrl.Result{}, err
		}
		if err := removeOld(ctx, production, goes, pr, goOn); errors.IsConflict(err) || goerrors.Is(err, errDomainIsolated) {
			return ctrl.Result{}, end(err, reasonExecutionFailed, "remove what the sandbox doesn't have")
		} else if err != nil {
			log.Error(err, "Failed to remove everything that the promotion takes away, trying again", "name", pr.Name)
		}

		// Archive stateful resources that exist in production but not in sandbox
		if err := content.archiveOrphans(ctx, production, prodNs, pr, app, goOn); err != nil {
			return ctrl.Result{}, end(err, "ArchiveFailed", "archive orphaned resources")
		}

		// First, so that no request is Copied without it. If this fails, copying starts over.
		seen := metav1.Now()
		inUse, archived, err := readProduction(ctx, production, prodNs)
		if err != nil {
			return ctrl.Result{}, err
		}
		if err := recordPromoted(ctx, r.Client, app, pr, pr.Status.Content.Resources, inUse, archived, seen); err != nil {
			return ctrl.Result{}, err
		}

		meta.RemoveStatusCondition(&pr.Status.Conditions, conditionDatabasesSettled)
		pr.Status.CompiledWithRevision = pr.Spec.CompiledWithRevision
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
		log.Info("Copied promoted resources", "name", pr.Name, "sandbox", sandboxNs, "production", prodNs, "targetCluster", cluster)
		return r.waitForRollout(ctx, pr, production)
	}

	return ctrl.Result{}, nil
}

// toPending has a new request wait for its approvals.
func toPending(pr *choristerv1alpha1.ChoPromotionRequest) {
	pr.Status.Phase = choristerv1alpha1.PromotionPending
	setCondition(&pr.Status.Conditions, metav1.Condition{
		Type:               choristerv1alpha1.PromotionPending,
		Status:             metav1.ConditionTrue,
		Reason:             "AwaitingApproval",
		Message:            "Promotion request is awaiting required approvals",
		ObservedGeneration: pr.Generation,
	})
}

// conditionDatabasesSettled is there, and False, while a promotion waits because production can't get now what its approvers read of a database.
const conditionDatabasesSettled = "DatabasesSettled"

// notAsRead has a promotion wait, or ends it, by what asRead returned.
func (r *ChoPromotionRequestReconciler) notAsRead(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, err error) (ctrl.Result, error) {
	why := (*notAsRead)(nil)
	if !goerrors.As(err, &why) {
		return ctrl.Result{}, err
	}
	if !why.waits {
		return ctrl.Result{}, r.askAgain(ctx, pr, reasonNotReplaced, why.message)
	}
	if pr.Status.Phase == "" {
		toPending(pr)
	}
	meta.RemoveStatusCondition(&pr.Status.Conditions, conditionTrafficEncrypted) // Nobody looks at the nodes until then.
	setCondition(&pr.Status.Conditions, metav1.Condition{Type: conditionDatabasesSettled, Status: metav1.ConditionFalse, Reason: "Waiting",
		Message: why.message, ObservedGeneration: pr.Generation})
	return ctrl.Result{RequeueAfter: clusterRetryInterval}, r.Status().Update(ctx, pr)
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
	policy := opening.InForce(app).Spec.Policy.Promotion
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
		return false, ctrl.Result{}, r.failIsolated(ctx, pr, nil)
	}
	// The policy may have been a weaker one when the request was made.
	if images := withoutDigest(pr.Status.Content); approval.StrictCompliance(app) && len(images) > 0 {
		return false, ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "NoDigest",
			fmt.Sprintf("The policy of the application now asks for images with a digest, ask again. Approved without one: %s", redact.Join(images, ", ")))
	}
	waitsFor := ""
	if !onRecord(app) {
		waitsFor = "application " + app.Name
	} else if recorded < policy.RequiredApprovers {
		waitsFor = redact.Join(waits, ", ")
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
	scan := meta.FindStatusCondition(pr.Status.Conditions, conditionSecurityScan)
	if scan != nil && scan.Status == metav1.ConditionTrue && pr.Status.Phase != choristerv1alpha1.PromotionExecuting &&
		(time.Since(scan.LastTransitionTime.Time) > scanCounts || isAhead(scan.LastTransitionTime)) {
		// Without it, the next one gets a time of its own.
		meta.RemoveStatusCondition(&pr.Status.Conditions, conditionSecurityScan)
		scan = nil
	}
	if approval.NeedsSecurityScan(app) && (scan == nil || scan.Status == metav1.ConditionFalse) {
		return r.gatePromotionOnSecurityScan(ctx, pr, content)
	}
	return true, ctrl.Result{}, nil
}

// notAllowed says what the ChoNetworks ask for and the application doesn't allow. In production that stays
// closed, so the promotion would wait for it until somebody gives up. waits is true if the application
// declares all of that and it only lacks an approval.
func (r *ChoPromotionRequestReconciler) notAllowed(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, content promotionContent) (problems []string, waits bool, err error) {
	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, types.NamespacedName{Name: pr.Spec.Application, Namespace: pr.Namespace}, app); err != nil {
		return nil, false, client.IgnoreNotFound(err) // Without one, the promotion fails later on.
	}
	declared := true
	for _, one := range content {
		if network, ok := one.object.(*choristerv1alpha1.ChoNetwork); ok {
			ingress, egress := validation.ValidateNetwork(network, opening.InForce(app))
			problems = slices.Concat(problems, ingress, egress)
			ingress, egress = validation.ValidateNetwork(network, app)
			declared = declared && len(ingress)+len(egress) == 0
		}
	}
	return problems, declared && len(problems) > 0, nil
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
	return r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reason, message+", ask again")
}

// tooBigError is for a request that can't hold what its approvers have to see. Leaving a part out would let them
// approve what they don't know of.
type tooBigError struct{ error }

// promotionContent reads what the promotion copies. The first time, it saves the
// summary in the status, which the approvals then stand for. It returns a
// RefusedError for somebody else's sandbox, before anything of it can be seen, and
// an unresolvedError if the request has to wait for the digest of an image, a tooBigError, and errUnedited
// if something in the sandbox changed without an edit.
func (r *ChoPromotionRequestReconciler) promotionContent(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, target client.Client, cluster string) (promotionContent, error) {
	if isTerminalPromotion(pr) || isCopied(pr) {
		return nil, nil
	}
	sandboxNs := SandboxNamespace(pr.Spec.Application, pr.Spec.Domain, pr.Spec.Sandbox)
	if pr.Status.Content != nil {
		_, content, err := r.readSandbox(ctx, pr, sandboxNs)
		if err != nil {
			return nil, err
		}
		content.useDigests(pr.Status.Content)
		return content, nil
	}
	content, editors, readAt, err := r.recordedContent(ctx, pr, sandboxNs)
	if err != nil {
		return nil, err
	}
	if err := r.resolveImages(ctx, pr, sandboxNs, content); err != nil {
		return nil, err
	}
	summary, err := content.summary()
	if err != nil {
		return nil, err
	}
	summary.ReadAt, summary.Editors = &readAt, editors
	production, err := r.productionContent(ctx, pr, target)
	if err != nil {
		return nil, err
	}
	if summary.Changes, err = content.changes(production, pr); err != nil {
		return nil, err
	}
	removes, err := content.leftovers(production).summary()
	if err != nil {
		return nil, err
	}
	summary.Removes, summary.Archived = removes.Resources, production.archived()
	app := &choristerv1alpha1.ChoApplication{} // Without one, the promotion fails later on.
	if err := r.Get(ctx, types.NamespacedName{Name: pr.Spec.Application, Namespace: pr.Namespace}, app); client.IgnoreNotFound(err) != nil {
		return nil, err
	}
	until := metav1.NewTime(time.Now().Add(archiveRetention(app)))
	for _, orphan := range content.orphans(production) {
		summary.Archives = append(summary.Archives, choristerv1alpha1.ArchivedResource{Kind: orphan.kind, Name: orphan.object.GetName(), DeletableAfter: &until})
	}
	if production != nil {
		if summary.Leaves, summary.StartsWith, err = content.claimChanges(ctx, target, app, pr.Spec.Application+"-"+pr.Spec.Domain, production); err != nil {
			return nil, err
		}
	}
	if summary.Warnings, err = content.withoutBackups(ctx, target, production); err != nil {
		return nil, err
	}
	summary.Warnings = append(summary.Warnings, content.resizes(production)...)
	summary.Warnings = append(summary.Warnings, content.secondInstances()...)
	summary.Warnings = append(summary.Warnings, content.closedPaths()...)
	limited := app
	if cluster != "" { // chorister makes no quota elsewhere.
		limited = nil
	}
	early, err := content.goesTooEarly(ctx, target, pr.Spec.Application+"-"+pr.Spec.Domain, production, limited, summary)
	if err != nil {
		return nil, err
	}
	summary.Warnings = append(summary.Warnings, early...)
	secrets, err := content.withoutSecrets(ctx, target, app, pr.Spec.Application+"-"+pr.Spec.Domain)
	if err != nil {
		return nil, err
	}
	summary.Warnings = append(summary.Warnings, secrets...)
	if limited != nil {
		over, err := content.overQuota(limited, production)
		if err != nil {
			return nil, err
		}
		summary.Warnings = append(summary.Warnings, over...)
	}
	gives, err := content.givesUp(ctx, target, pr.Spec.Application+"-"+pr.Spec.Domain, production)
	if err != nil {
		return nil, err
	}
	points, unsure, err := content.restorePoints(ctx, target, pr.Spec.Application+"-"+pr.Spec.Domain, production)
	if err != nil {
		return nil, err
	}
	summary.RestorePoints, summary.Warnings = points, append(summary.Warnings, unsure...)
	for _, name := range slices.Sorted(maps.Keys(gives)) {
		summary.Warnings = append(summary.Warnings, gives[name].says)
		if until := gives[name].until; until != "" {
			summary.Warnings = append(summary.Warnings, until)
		}
	}
	ways, err := r.ways(ctx, pr)
	if err != nil {
		return nil, err
	}
	for _, way := range ways {
		summary.Ways = append(summary.Ways, way.String())
	}
	if problem := approval.ImagesProblem(pr); problem != "" {
		summary.Warnings = append(summary.Warnings, problem)
	}
	if err := opening.ContentTooBig(summary); err != nil {
		return nil, &tooBigError{err}
	}
	pr.Status.Content, pr.Status.TargetCluster = summary, cluster
	approval.SealContent(pr)
	return content, r.Status().Update(ctx, pr)
}

// readSandbox reads what a request copies. The sandbox comes first, so that its record isn't
// newer than what is in it.
func (r *ChoPromotionRequestReconciler) readSandbox(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, sandboxNs string) (*choristerv1alpha1.ChoSandbox, promotionContent, error) {
	sandbox, err := r.checkSandbox(ctx, pr, sandboxNs)
	if err != nil {
		return nil, nil, err
	}
	content, err := readPromotionContent(ctx, r.Client, sandboxNs)
	if err == nil {
		err = content.checkPlace(ownership.Place{Application: pr.Spec.Application, Domain: pr.Spec.Domain})
	}
	if err == nil {
		err = content.checkEdited() // Before the images get their digests.
	}
	return sandbox, content, err
}

// recordedContent reads the sandbox for a new request, once the audit log says who made it
// what it is, and returns those who did since the last promotion, and when that was. An event can tell of several edits of a person. If
// one of them was before the request and one after it, nobody could say from the log whether
// that person changed what the request copies. So what is there gets its events now, and an
// event from after this time is about something that the request doesn't have.
func (r *ChoPromotionRequestReconciler) recordedContent(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, sandboxNs string) (promotionContent, []choristerv1alpha1.ContentEditor, metav1.MicroTime, error) {
	sandboxes := &ChoSandboxReconciler{Client: r.Client, APIReader: r.APIReader, AuditLogger: r.AuditLogger}
	for range 3 {
		sandbox, content, err := r.readSandbox(ctx, pr, sandboxNs)
		readAt := metav1.NowMicro()
		if err != nil {
			return nil, nil, readAt, err
		}
		objects := []client.Object{sandbox}
		for _, c := range content {
			if network, ok := c.object.(*choristerv1alpha1.ChoNetwork); ok {
				objects = append(objects, network)
			}
		}
		wrote := false
		for i, object := range objects {
			before := object.GetResourceVersion()
			switch network, _ := object.(*choristerv1alpha1.ChoNetwork); {
			case i == 0:
				if err = deliverAudit(ctx, r.Client, r.AuditLogger, sandbox); err == nil {
					_, err = sandboxes.auditContent(ctx, sandbox, sandboxNs, r.Client, content, true)
				}
			case !network.DeletionTimestamp.IsZero():
				err = auditLastEdits(ctx, r.Client, r.AuditLogger, network)
			default: // Which paths that opens is up to its own controller.
				// One from while the webhooks were off can go without a trace until it has the finalizer. Once the sandbox knows
				// it, that would look as if somebody had taken the finalizer away.
				if err = patchFinalizer(ctx, r.Client, network, choristerv1alpha1.NetworkFinalizer, controllerutil.AddFinalizer); err == nil {
					err = auditSpec(ctx, r.Client, r.AuditLogger, network, network.Spec)
				}
			}
			if failed := (*auditWriteError)(nil); goerrors.As(err, &failed) {
				reportAuditFailure(ctx, r.Client, pr, failed.cause)
			}
			if err != nil {
				return nil, nil, readAt, err
			}
			wrote = wrote || object.GetResourceVersion() != before
		}
		if !wrote {
			editors, err := r.editorsOf(ctx, sandbox)
			return content, editors, readAt, err
		}
	}
	return nil, nil, metav1.MicroTime{}, fmt.Errorf("sandbox %q changes all the time, so the audit log can't have all of it", pr.Spec.Sandbox)
}

// productionContent reads what production has now. It returns nothing for the namespace
// of another application: the promotion fails for that later on.
func (r *ChoPromotionRequestReconciler) productionContent(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, target client.Client) (promotionContent, error) {
	return productionOf(ctx, target, pr.Namespace, pr.Spec.Application, pr.Spec.Domain)
}

// productionOf is productionContent for the domain of an application in namespace home.
func productionOf(ctx context.Context, target client.Client, home, application, domain string) (promotionContent, error) {
	namespace := application + "-" + domain
	owner := ownership.ApplicationOwner(&choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: home, Name: application}})
	if err := ownership.RequireOwner(ctx, target, namespace, owner); ownership.IsRefused(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return readPromotionContent(ctx, target, namespace)
}

// moveTo saves the next phase of a promotion request and records it. Until the
// log has it, the next reconciliation goes no further than trying that again.
func (r *ChoPromotionRequestReconciler) moveTo(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, phase, reason, message string) error {
	result := auditResultSuccess
	if pr.Status.Phase == choristerv1alpha1.PromotionExecuting && !isCopied(pr) &&
		(phase == choristerv1alpha1.PromotionFailed || phase == choristerv1alpha1.PromotionRejected) {
		state, err := r.leaveHalfway(ctx, pr)
		if err != nil {
			return err
		}
		message += ". " + state
	}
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
	endWaiting(pr)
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

// endWaiting makes the conditions of a request that goes on, or is over, no longer say that
// something waits. It returns whether one did.
func endWaiting(pr *choristerv1alpha1.ChoPromotionRequest) bool {
	changed := meta.RemoveStatusCondition(&pr.Status.Conditions, conditionChangesRecorded)
	changed = meta.RemoveStatusCondition(&pr.Status.Conditions, conditionClusterConnected) || changed
	changed = meta.RemoveStatusCondition(&pr.Status.Conditions, conditionDatabasesSettled) || changed
	changed = meta.RemoveStatusCondition(&pr.Status.Conditions, conditionTrafficEncrypted) || changed
	for _, c := range slices.Clone(pr.Status.Conditions) {
		before := c
		switch c.Type {
		case choristerv1alpha1.PromotionPending:
			c.Status, c.Reason, c.Message = metav1.ConditionFalse, "NotWaiting", "The promotion request doesn't wait for approvals anymore"
		case choristerv1alpha1.PromotionExecuting:
			if isTerminalPromotion(pr) {
				c.Status = metav1.ConditionFalse
			}
		case conditionSecurityScan:
			if why, waits := strings.CutPrefix(c.Message, untilScanned); waits {
				c.Message = "The images weren't scanned: " + why
			}
		case approval.ConditionImagesResolved:
			if why, waits := strings.CutPrefix(c.Message, untilResolved); waits {
				c.Message = "It wasn't known which images the tags stand for: " + why
			}
		}
		if c != before {
			setCondition(&pr.Status.Conditions, c)
			changed = true
		}
	}
	return changed
}

func isTerminalPromotion(pr *choristerv1alpha1.ChoPromotionRequest) bool {
	switch pr.Status.Phase {
	case choristerv1alpha1.PromotionCompleted, choristerv1alpha1.PromotionFailed, choristerv1alpha1.PromotionRejected, choristerv1alpha1.PromotionReplaced:
		return true
	}
	return false
}

// checkSandbox makes sure that a sandbox namespace belongs to the sandbox the request
// names. It is found by name, and another sandbox can have the same one: that of
// another team, or that of domain "b-c" of application "a" for "c" of "a-b". It returns the sandbox.
func (r *ChoPromotionRequestReconciler) checkSandbox(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, sandboxNs string) (*choristerv1alpha1.ChoSandbox, error) {
	// What isn't there would read like an empty sandbox, and that takes everything out of production.
	missing := func(state string) error {
		return &ownership.RefusedError{Namespace: sandboxNs, Missing: true, Reason: fmt.Sprintf(
			"sandbox %q of domain %q of application %q %s", pr.Spec.Sandbox, pr.Spec.Domain, pr.Spec.Application, state)}
	}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: sandboxNs}, ns); errors.IsNotFound(err) {
		return nil, missing("doesn't exist")
	} else if err != nil {
		return nil, err
	}
	if !ns.DeletionTimestamp.IsZero() {
		return nil, missing("is being deleted")
	}
	owner := ns.Annotations[ownership.Annotation]
	name, sameTeam := strings.CutPrefix(owner, "ChoSandbox/"+pr.Namespace+"/")
	if !sameTeam {
		return nil, &ownership.RefusedError{Namespace: sandboxNs, Reason: redact.Sprintf("it belongs to %q, not to a sandbox in namespace %s", owner, pr.Namespace)}
	}
	sandbox := &choristerv1alpha1.ChoSandbox{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: pr.Namespace}, sandbox); client.IgnoreNotFound(err) != nil {
		return nil, err
	}
	if spec := sandbox.Spec; spec.Application != pr.Spec.Application || spec.Domain != pr.Spec.Domain || spec.Name != pr.Spec.Sandbox {
		return nil, &ownership.RefusedError{Namespace: sandboxNs, Reason: redact.Sprintf("it belongs to %q, which is not sandbox %q of domain %q of application %q",
			owner, pr.Spec.Sandbox, pr.Spec.Domain, pr.Spec.Application)}
	}
	if !sandbox.DeletionTimestamp.IsZero() {
		return nil, missing("is being deleted")
	}
	return sandbox, nil
}

func isRoleAllowed(role string, allowed []string) bool {
	return slices.Contains(allowed, role)
}

// recordedApprovals counts those of approvals whose approver has the role according to the
// audit log too, and says whose memberships wait, as the log doesn't have the latest change. until is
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
		case standing.Waits, standing.Lost != "": // the latter just now, see endLostApprovals
			waits = append(waits, "the membership of "+redact.Item(a.Approver))
		default:
			count++
		}
	}
	return count, waits, until, nil
}

// validApprovals returns the approvals that the webhook admitted, from allowed
// roles. Each approver counts at most once, and only if they are independent.
func validApprovals(pr *choristerv1alpha1.ChoPromotionRequest, allowedRoles []string) []choristerv1alpha1.PromotionApproval {
	var valid []choristerv1alpha1.PromotionApproval
	seen := map[string]bool{}
	for _, a := range pr.Status.Approvals {
		who := strings.ToLower(strings.TrimSpace(a.Approver))
		if seen[who] || approval.Independent(pr, a.Approver) != nil || !approval.Sealed(pr, a) {
			continue
		}
		seen[who] = true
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

// scanCounts is how long a promotion can wait after a scan before its images are scanned again. They are the same, but
// what is known of them isn't.
const scanCounts = 24 * time.Hour

// Conditions start like this while a promotion waits, and endWaiting takes it out again.
const (
	untilScanned  = "Promotion is blocked until its images are scanned: "
	untilResolved = "This can't be approved until it is known which images the tags stand for: "
)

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
		setScan(metav1.ConditionFalse, reason, untilScanned+joinMessages(append([]string{stableText(err)}, problems...)))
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
	} else if !report.DeletionTimestamp.IsZero() {
		return false, fmt.Errorf("the report %s of an earlier scan is being deleted, which goes into the audit log first", key.Name)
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

// archiveRetention returns how long the policy of an application keeps what a promotion archives.
func archiveRetention(app *choristerv1alpha1.ChoApplication) time.Duration {
	const atLeast = 30 * 24 * time.Hour
	if app.Spec.Policy.ArchiveRetention == "" {
		return atLeast
	}
	duration, err := validation.ParseRetentionDuration(app.Spec.Policy.ArchiveRetention)
	if err != nil {
		return atLeast
	}
	return max(duration, atLeast)
}

// resolveProductionClient returns the client for production and the name of its cluster, which
// is empty for the home cluster. It returns an error if chorister can't get to that cluster,
// or if the cluster that a request was made for isn't there for production any more.
func (r *ChoPromotionRequestReconciler) resolveProductionClient(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) (c client.Client, cluster string, err error) {
	switch {
	case r.ClusterClients == nil || isTerminalPromotion(pr):
		return r.Client, "", nil
	case isCopied(pr): // What it copied is there, wherever production is now.
		cluster = pr.Status.TargetCluster
		c, err = r.ClusterClients.ClientFor(ctx, cluster)
	default:
		c, cluster, err = r.ClusterClients.ClientForRole(ctx, multicluster.ClusterRoleProduction)
		if err == nil && cluster == "" && pr.Status.TargetCluster != "" {
			err = fmt.Errorf("the request is for %s, which isn't registered for production any more", clusterText(pr.Status.TargetCluster))
		}
	}
	return answering(ctx, r.Client, c, cluster, pr.Spec.Application+"-"+pr.Spec.Domain, err)
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoPromotionRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// A promotion copies labels as well.
	edited := builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.LabelChangedPredicate{}))
	b := ctrl.NewControllerManagedBy(mgr)
	for _, o := range []client.Object{&choristerv1alpha1.ChoCompute{}, &choristerv1alpha1.ChoDatabase{}, &choristerv1alpha1.ChoQueue{},
		&choristerv1alpha1.ChoCache{}, &choristerv1alpha1.ChoNetwork{}, &choristerv1alpha1.ChoStorage{}} {
		b = b.Watches(o, handler.EnqueueRequestsFromMapFunc(r.requestsOfSandbox), edited)
	}
	return b.
		WithEventFilter(seesDeletions).
		For(&choristerv1alpha1.ChoPromotionRequest{}).
		Watches(&choristerv1alpha1.ChoDomainMembership{}, handler.EnqueueRequestsFromMapFunc(r.requestsOfMember)).
		Watches(&choristerv1alpha1.ChoApplication{}, handler.EnqueueRequestsFromMapFunc(r.requestsOfApplication),
			builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}, comesInForce))).
		Named("chopromotionrequest").
		Complete(r)
}
