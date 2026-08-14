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
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
)

// nolint:unused
var chopromotionrequestlog = logf.Log.WithName("chopromotionrequest-resource")

// SetupChoPromotionRequestWebhookWithManager registers the webhook for ChoPromotionRequest in the manager.
func SetupChoPromotionRequestWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &choristerv1alpha1.ChoPromotionRequest{}).
		WithValidator(&ChoPromotionRequestCustomValidator{Client: mgr.GetClient()}).
		Complete()
}

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-chopromotionrequest,mutating=false,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=chopromotionrequests;chopromotionrequests/status,verbs=create;update,versions=v1alpha1,name=vchopromotionrequest-v1alpha1.kb.io,admissionReviewVersions=v1

// ChoPromotionRequestCustomValidator validates ChoPromotionRequest resources.
// Approval writes on the status subresource are validated against the
// authenticated admission user: an approval can only be recorded by the
// identity it names, and only when that identity holds an active
// ChoDomainMembership granting the claimed role.
// +kubebuilder:object:generate=false
type ChoPromotionRequestCustomValidator struct {
	Client client.Client
}

// ValidateCreate implements webhook.CustomValidator.
func (v *ChoPromotionRequestCustomValidator) ValidateCreate(_ context.Context, obj *choristerv1alpha1.ChoPromotionRequest) (admission.Warnings, error) {
	chopromotionrequestlog.Info("Validation for ChoPromotionRequest upon creation", "name", obj.GetName())
	return nil, validateChoPromotionRequest(obj)
}

// ValidateUpdate implements webhook.CustomValidator.
func (v *ChoPromotionRequestCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *choristerv1alpha1.ChoPromotionRequest) (admission.Warnings, error) {
	chopromotionrequestlog.Info("Validation for ChoPromotionRequest upon update", "name", newObj.GetName())
	if err := validateChoPromotionRequest(newObj); err != nil {
		return nil, err
	}
	return nil, v.validateApprovalChanges(ctx, oldObj, newObj)
}

// validateApprovalChanges enforces the integrity of status.approvals:
// approvals are append-only, and every appended approval must (a) name the
// authenticated user performing the write, (b) not duplicate an existing
// approver, (c) not come from the requester, and (d) claim a role the
// approver actually holds via an active ChoDomainMembership.
func (v *ChoPromotionRequestCustomValidator) validateApprovalChanges(ctx context.Context, oldPR, newPR *choristerv1alpha1.ChoPromotionRequest) error {
	oldApprovals := oldPR.Status.Approvals
	newApprovals := newPR.Status.Approvals

	if len(newApprovals) < len(oldApprovals) {
		return apierrors.NewForbidden(
			schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
			newPR.Name, fmt.Errorf("approvals are append-only and cannot be removed"))
	}
	for i := range oldApprovals {
		if newApprovals[i].Approver != oldApprovals[i].Approver ||
			newApprovals[i].Role != oldApprovals[i].Role ||
			!newApprovals[i].ApprovedAt.Equal(&oldApprovals[i].ApprovedAt) {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, fmt.Errorf("existing approvals cannot be modified"))
		}
	}

	added := newApprovals[len(oldApprovals):]
	if len(added) == 0 {
		return nil
	}

	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return fmt.Errorf("approval writes require admission context: %w", err)
	}
	username := req.UserInfo.Username

	seen := map[string]bool{}
	for _, a := range added {
		if a.Approver != username {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, fmt.Errorf("approval names %q but the authenticated user is %q — approvals must be recorded by the approver themselves", a.Approver, username))
		}
		if seen[a.Approver] {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, fmt.Errorf("duplicate approval by %q in a single update", a.Approver))
		}
		seen[a.Approver] = true

		if err := approval.CanApprove(oldPR, a.Approver); err != nil {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, err)
		}

		roles, err := approval.MembershipRoles(ctx, v.Client, newPR.Namespace, newPR.Spec.Application, newPR.Spec.Domain, a.Approver, time.Now())
		if err != nil {
			return err
		}
		if !approval.HasRole(roles, a.Role) {
			return apierrors.NewForbidden(
				schema.GroupResource{Group: "chorister.dev", Resource: "chopromotionrequests"},
				newPR.Name, fmt.Errorf("role %q is not granted to %q by any active ChoDomainMembership for application %q domain %q", a.Role, a.Approver, newPR.Spec.Application, newPR.Spec.Domain))
		}
	}
	return nil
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
