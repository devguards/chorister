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

package v1alpha1

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"gomodules.xyz/jsonpatch/v2"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/redact"
)

// nolint:unused
var chopromotionrequestlog = logf.Log.WithName("chopromotionrequest-resource")

// SetupChoPromotionRequestWebhookWithManager registers the webhook for ChoPromotionRequest in the manager.
func SetupChoPromotionRequestWebhookWithManager(mgr ctrl.Manager) error {
	// Only the controller may move a request to Approved and beyond, so the
	// webhook has to know what the controller is called.
	self, err := controllerUser(mgr)
	if err != nil {
		return err
	}
	validator := &ChoPromotionRequestCustomValidator{Client: mgr.GetClient(), ControllerUser: self}
	mgr.GetWebhookServer().Register(sealDecisionsPath, &webhook.Admission{Handler: &decisionSealer{
		validator: validator, decoder: admission.NewDecoder(mgr.GetScheme())}})
	return ctrl.NewWebhookManagedBy(mgr, &choristerv1alpha1.ChoPromotionRequest{}).WithValidator(validator).Complete()
}

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-chopromotionrequest,mutating=false,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=chopromotionrequests;chopromotionrequests/status,verbs=create;update,versions=v1alpha1,name=vchopromotionrequest-v1alpha1.kb.io,admissionReviewVersions=v1

// ChoPromotionRequestCustomValidator validates ChoPromotionRequest resources.
// A request names the user who creates it. Writes on the status subresource
// are validated against the authenticated admission user: an approval or a
// rejection can only be recorded by the identity it names, and only when that
// identity holds an active ChoDomainMembership granting the claimed role, which the
// application has to count (or withdraws its own request). Everything else in the status is the controller's.
// +kubebuilder:object:generate=false
type ChoPromotionRequestCustomValidator struct {
	Client client.Client
	// ControllerUser is the username the controller itself acts as.
	ControllerUser string
}

// ValidateCreate implements webhook.CustomValidator.
func (v *ChoPromotionRequestCustomValidator) ValidateCreate(ctx context.Context, obj *choristerv1alpha1.ChoPromotionRequest) (admission.Warnings, error) {
	chopromotionrequestlog.Info("Validation for ChoPromotionRequest upon creation", "name", obj.GetName())
	if err := validateChoPromotionRequest(obj); err != nil {
		return nil, err
	}
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("creating a promotion request requires admission context: %w", err)
	}
	if obj.Spec.RequestedBy != req.UserInfo.Username {
		return nil, forbidPromotion(obj, "requestedBy is %q but the authenticated user is %q — a promotion can only be requested in your own name",
			obj.Spec.RequestedBy, req.UserInfo.Username)
	}
	if err := approval.CheckIsolated(ctx, v.Client, obj); err != nil {
		return nil, forbidPromotion(obj, "%w", err)
	}
	return nil, nil
}

// ValidateUpdate implements webhook.CustomValidator.
func (v *ChoPromotionRequestCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *choristerv1alpha1.ChoPromotionRequest) (admission.Warnings, error) {
	chopromotionrequestlog.Info("Validation for ChoPromotionRequest upon update", "name", newObj.GetName())
	if err := validateChoPromotionRequest(newObj); err != nil {
		return nil, err
	}
	if err := v.validateFinalizer(ctx, oldObj, newObj); err != nil {
		return nil, err
	}
	if err := v.validateApprovalChanges(ctx, oldObj, newObj); err != nil {
		return nil, err
	}
	return nil, v.validateStatusOwnership(ctx, oldObj, newObj)
}

// validateFinalizer keeps others from removing the controller's finalizer, because
// then a request could be deleted without an audit event.
func (v *ChoPromotionRequestCustomValidator) validateFinalizer(ctx context.Context, oldPR, newPR *choristerv1alpha1.ChoPromotionRequest) error {
	if !controllerutil.ContainsFinalizer(oldPR, choristerv1alpha1.PromotionFinalizer) ||
		controllerutil.ContainsFinalizer(newPR, choristerv1alpha1.PromotionFinalizer) {
		return nil
	}
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return fmt.Errorf("removing a finalizer requires admission context: %w", err)
	}
	if !byController(v.ControllerUser, req.UserInfo) {
		return forbidPromotion(newPR, "only the controller may remove the finalizer %s: it records the deletion first", choristerv1alpha1.PromotionFinalizer)
	}
	return nil
}

// maxClockSkew is how far the clock of whoever approves or rejects may be off.
const maxClockSkew = 5 * time.Minute

// validateTime refuses a time that isn't now. Approvals and rejections carry the
// time their author sent, and it goes into the audit log.
func validateTime(name string, at metav1.Time) error {
	if now := time.Now(); now.Sub(at.Time).Abs() > maxClockSkew {
		return fmt.Errorf("%s is %s, but it is %s now: send the current time, or check the clock of your machine",
			name, at.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return nil
}

// validateStatusOwnership allows anyone but the controller only to add an
// approval (checked by validateApprovalChanges) or to reject a pending request
// in their own name. Without it an approver, who needs write access to the
// status, could set phase to Approved and skip the other approvals and the scan.
func (v *ChoPromotionRequestCustomValidator) validateStatusOwnership(ctx context.Context, oldPR, newPR *choristerv1alpha1.ChoPromotionRequest) error {
	if equality.Semantic.DeepEqual(oldPR.Status, newPR.Status) {
		return nil
	}
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return fmt.Errorf("status writes require admission context: %w", err)
	}
	username := req.UserInfo.Username
	if byController(v.ControllerUser, req.UserInfo) {
		return nil
	}

	allowed := oldPR.Status.DeepCopy()
	allowed.Approvals = newPR.Status.Approvals
	if rejection := newPR.Status.Rejection; oldPR.Status.Phase != choristerv1alpha1.PromotionRejected && newPR.Status.Phase == choristerv1alpha1.PromotionRejected {
		if rejection == nil || rejection.RejectedBy != username {
			return forbidPromotion(newPR, "a rejection must name the authenticated user %q in status.rejection", username)
		}
		if err := validateTime("rejectedAt", rejection.RejectedAt); err != nil {
			return forbidPromotion(newPR, "%w", err)
		}
		if err := approval.CheckRejection(ctx, v.Client, oldPR, rejection, time.Now()); err != nil {
			return forbidPromotion(newPR, "%w", err)
		}
		if !approval.RejectionSealed(newPR) && !wouldHaveSeal(req, rejection.Seal) {
			return forbidPromotion(newPR, notSealed, "rejection")
		}
		allowed.Phase = choristerv1alpha1.PromotionRejected
		allowed.Rejection = rejection
		if c := meta.FindStatusCondition(newPR.Status.Conditions, choristerv1alpha1.PromotionRejected); c != nil {
			meta.SetStatusCondition(&allowed.Conditions, *c)
		}
	}
	if !equality.Semantic.DeepEqual(*allowed, newPR.Status) {
		return forbidPromotion(newPR, "%q may only add their own approval or reject the request; the rest of the status belongs to the controller", username)
	}
	return nil
}

// notSealed is for when the other webhook is missing: it has to come first.
const notSealed = "chorister did not seal this %s, because its webhook configuration \"chorister-mutating-webhook-configuration\" is missing or was changed"

func forbidPromotion(pr *choristerv1alpha1.ChoPromotionRequest, format string, args ...any) error {
	return apierrors.NewForbidden(
		schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
		pr.Name, fmt.Errorf(format, args...))
}

// validateApprovalChanges enforces the integrity of status.approvals:
// approvals are append-only, and every appended approval must (a) name the
// authenticated user performing the write, (b) not duplicate an existing
// approver, (c) not come from the requester, and (d) claim a role the
// approver actually holds via an active ChoDomainMembership and that the
// application's promotion policy counts.
func (v *ChoPromotionRequestCustomValidator) validateApprovalChanges(ctx context.Context, oldPR, newPR *choristerv1alpha1.ChoPromotionRequest) error {
	oldApprovals := oldPR.Status.Approvals
	newApprovals := newPR.Status.Approvals

	if equality.Semantic.DeepEqual(oldApprovals, newApprovals) {
		return nil
	}
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return fmt.Errorf("approval writes require admission context: %w", err)
	}
	if byController(v.ControllerUser, req.UserInfo) {
		// It takes out what this webhook never admitted.
		if slices.ContainsFunc(newApprovals, func(a choristerv1alpha1.PromotionApproval) bool {
			return !slices.ContainsFunc(oldApprovals, func(b choristerv1alpha1.PromotionApproval) bool { return equality.Semantic.DeepEqual(a, b) })
		}) {
			return forbidPromotion(newPR, "the controller gives no approvals")
		}
		return nil
	}
	if len(newApprovals) < len(oldApprovals) {
		return apierrors.NewForbidden(
			schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
			newPR.Name, fmt.Errorf("approvals are append-only and cannot be removed"))
	}
	for i := range oldApprovals {
		if !equality.Semantic.DeepEqual(newApprovals[i], oldApprovals[i]) {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, fmt.Errorf("existing approvals cannot be modified"))
		}
	}

	added := newApprovals[len(oldApprovals):]
	username := req.UserInfo.Username

	seen := map[string]bool{}
	for _, a := range added {
		if a.Approver != username {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, redact.Errorf("approval names %q but the authenticated user is %q — approvals must be recorded by the approver themselves", a.Approver, username))
		}
		if seen[a.Approver] {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, redact.Errorf("duplicate approval by %q in a single update", a.Approver))
		}
		seen[a.Approver] = true
		if err := validateTime("approvedAt", a.ApprovedAt); err != nil {
			return forbidPromotion(newPR, "%w", err)
		}

		if err := approval.CheckContent(oldPR); err != nil {
			return forbidPromotion(newPR, "%w. Ask again with a new request", err)
		}
		if err := approval.CanApprove(oldPR, a.Approver); err != nil {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, err)
		}

		roles, refused, err := approval.MembershipRoles(ctx, v.Client, newPR, a.Approver, true, time.Now())
		if err != nil {
			return err
		}
		if !approval.HasRole(roles, a.Role) && refused != nil {
			return forbidPromotion(newPR, "%w", refused)
		}
		if !approval.HasRole(roles, a.Role) {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, redact.Errorf("role %q is not granted to %q by any active ChoDomainMembership for application %q domain %q that the audit log knows%s", a.Role, a.Approver, newPR.Spec.Application, newPR.Spec.Domain,
					approval.WhyNoRole(ctx, v.Client, newPR, a.Approver, true, time.Now())))
		}
		allowed, err := approval.AllowedRoles(ctx, v.Client, newPR)
		if err != nil {
			return err
		}
		if !approval.HasRole(allowed, a.Role) {
			return forbidPromotion(newPR, "%w", approval.NotCounted(newPR, a.Approver, []string{a.Role}, allowed,
				approval.WhyNoRole(ctx, v.Client, newPR, a.Approver, true, time.Now())))
		}
		if err := approval.CheckIsolated(ctx, v.Client, newPR); err != nil {
			return forbidPromotion(newPR, "%w", err)
		}
		if !approval.Sealed(newPR, a) && !wouldHaveSeal(req, a.Seal) {
			return forbidPromotion(newPR, notSealed, "approval")
		}
	}
	return nil
}

const sealDecisionsPath = "/mutate-chorister-dev-v1alpha1-decisions"

// +kubebuilder:webhook:path=/mutate-chorister-dev-v1alpha1-decisions,mutating=true,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=chopromotionrequests/status,verbs=update,versions=v1alpha1,name=mdecisions-v1alpha1.kb.io,admissionReviewVersions=v1,reinvocationPolicy=IfNeeded

// decisionSealer puts the seal on approvals and rejections that the validator admits. The
// controller counts no others, so one that somebody writes while the webhooks are off is
// worth nothing.
type decisionSealer struct {
	validator *ChoPromotionRequestCustomValidator
	decoder   admission.Decoder
}

// Handle implements admission.Handler.
func (s *decisionSealer) Handle(ctx context.Context, req admission.Request) admission.Response {
	if byController(s.validator.ControllerUser, req.UserInfo) {
		return admission.Allowed("")
	}
	before, after := &choristerv1alpha1.ChoPromotionRequest{}, &choristerv1alpha1.ChoPromotionRequest{}
	if err := errors.Join(s.decoder.DecodeRaw(req.OldObject, before), s.decoder.DecodeRaw(req.Object, after)); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	if after.ResourceVersion != "" && after.ResourceVersion != before.ResourceVersion {
		// Somebody wrote to the request after this person read it. The API server refuses that as a
		// conflict, but only after this webhook. What differs isn't this person's doing.
		return admission.Allowed("")
	}
	ctx = admission.NewContextWithRequest(ctx, req)

	var patches []jsonpatch.JsonPatchOperation
	for i := len(before.Status.Approvals); i < len(after.Status.Approvals); i++ {
		a := &after.Status.Approvals[i]
		if err := approval.Seal(ctx, s.validator.Client, after, a); err != nil {
			return refuse(err)
		}
		a.Seal = sealFor(req, a.Seal)
		path := fmt.Sprintf("/status/approvals/%d/", i)
		patches = append(patches, jsonpatch.NewOperation("add", path+"applicationGeneration", a.ApplicationGeneration),
			jsonpatch.NewOperation("add", path+"remark", a.Remark),
			jsonpatch.NewOperation("add", path+"seal", a.Seal))
	}
	if after.Status.Rejection != nil && before.Status.Rejection == nil {
		approval.SealRejection(after)
		after.Status.Rejection.Seal = sealFor(req, after.Status.Rejection.Seal)
		patches = append(patches, jsonpatch.NewOperation("add", "/status/rejection/seal", after.Status.Rejection.Seal))
	}
	if len(patches) == 0 {
		return admission.Allowed("")
	}
	// The validator isn't asked by the API server while somebody has switched it off.
	if _, err := s.validator.ValidateUpdate(ctx, before, after); err != nil {
		return refuse(err)
	}
	return admission.Patched("", patches...)
}

// refuse is the answer that the validating webhook would give.
func refuse(err error) admission.Response {
	response := admission.Denied(err.Error())
	if status := apierrors.APIStatus(nil); errors.As(err, &status) {
		result := status.Status()
		response.Result = &result
	}
	return response
}

// ValidateDelete implements webhook.CustomValidator.
func (v *ChoPromotionRequestCustomValidator) ValidateDelete(_ context.Context, obj *choristerv1alpha1.ChoPromotionRequest) (admission.Warnings, error) {
	chopromotionrequestlog.Info("Validation for ChoPromotionRequest upon deletion", "name", obj.GetName())
	return nil, nil
}

func validateChoPromotionRequest(pr *choristerv1alpha1.ChoPromotionRequest) error {
	var allErrs field.ErrorList

	if pr.Spec.Application == "" {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "application"), "application is required"))
	}
	if pr.Spec.Domain == "" {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "domain"), "domain is required"))
	}
	if pr.Spec.Sandbox == "" {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "sandbox"), "sandbox is required"))
	}
	if pr.Spec.RequestedBy == "" {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "requestedBy"), "requestedBy is required"))
	}

	if len(allErrs) == 0 {
		return nil
	}

	return apierrors.NewInvalid(
		schema.GroupKind{Group: "chorister.dev", Kind: "ChoPromotionRequest"},
		pr.Name,
		allErrs,
	)
}
