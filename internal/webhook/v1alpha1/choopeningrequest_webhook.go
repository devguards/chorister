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
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/opening"
)

const sealOpeningsPath = "/mutate-chorister-dev-v1alpha1-opening-decisions"

// SetupChoOpeningRequestWebhookWithManager registers the webhooks for ChoOpeningRequest in the manager.
func SetupChoOpeningRequestWebhookWithManager(mgr ctrl.Manager) error {
	self, err := controllerUser(mgr)
	if err != nil {
		return err
	}
	validator := &ChoOpeningRequestValidator{Client: mgr.GetClient(), ControllerUser: self}
	mgr.GetWebhookServer().Register(sealOpeningsPath, &webhook.Admission{Handler: &openingSealer{
		validator: validator, decoder: admission.NewDecoder(mgr.GetScheme())}})
	return ctrl.NewWebhookManagedBy(mgr, &choristerv1alpha1.ChoOpeningRequest{}).WithValidator(validator).Complete()
}

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-choopeningrequest,mutating=false,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=choopeningrequests;choopeningrequests/status,verbs=create;update,versions=v1alpha1,name=vchoopeningrequest-v1alpha1.kb.io,admissionReviewVersions=v1

// ChoOpeningRequestValidator lets only chorister make opening requests and write their status.
// Others can add their own approval, or reject one in their own name.
// +kubebuilder:object:generate=false
type ChoOpeningRequestValidator struct {
	Client client.Client
	// ControllerUser is the username the controller itself acts as.
	ControllerUser string
}

func forbidOpening(req *choristerv1alpha1.ChoOpeningRequest, format string, args ...any) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "chorister.dev", Resource: "choopeningrequests"}, req.Name, fmt.Errorf(format, args...))
}

// ValidateCreate implements admission.Validator.
func (v *ChoOpeningRequestValidator) ValidateCreate(ctx context.Context, obj *choristerv1alpha1.ChoOpeningRequest) (admission.Warnings, error) {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("creating an opening request requires admission context: %w", err)
	}
	if !byController(v.ControllerUser, req.UserInfo) {
		return nil, forbidOpening(obj, "chorister makes these itself: declare in ChoApplication %q what should open, and it asks for approval", obj.Spec.Application)
	}
	return nil, nil
}

// ValidateUpdate implements admission.Validator. The kind itself keeps the spec as it is, and the
// webhook for the notes about edits keeps the finalizer and the owner.
func (v *ChoOpeningRequestValidator) ValidateUpdate(ctx context.Context, before, after *choristerv1alpha1.ChoOpeningRequest) (admission.Warnings, error) {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("changing an opening request requires admission context: %w", err)
	}
	old, added := before.Status.Approvals, after.Status.Approvals
	const stay = "approvals stay as they are, and new ones come after them"
	if byController(v.ControllerUser, req.UserInfo) {
		// It takes out what this webhook never let in, and puts what isn't on record at the end.
		missing := func(from []choristerv1alpha1.PromotionApproval) func(choristerv1alpha1.PromotionApproval) bool {
			return func(a choristerv1alpha1.PromotionApproval) bool {
				return !slices.ContainsFunc(from, func(b choristerv1alpha1.PromotionApproval) bool { return equality.Semantic.DeepEqual(a, b) })
			}
		}
		if slices.ContainsFunc(added, missing(old)) {
			return nil, forbidOpening(after, "the controller gives no approvals")
		}
		if slices.ContainsFunc(old, func(a choristerv1alpha1.PromotionApproval) bool {
			return approval.OpeningSealed(before, a) && missing(added)(a)
		}) {
			return nil, forbidOpening(after, stay)
		}
		return nil, nil
	}
	if len(added) < len(old) || !equality.Semantic.DeepEqual(old, added[:len(old)]) {
		return nil, forbidOpening(after, stay)
	}
	added = added[len(old):]
	username := req.UserInfo.Username
	allowed := before.Status.DeepCopy()
	switch rejection := after.Status.Rejection; {
	case len(added) == 1:
		a := added[0]
		if a.Approver != username {
			return nil, forbidOpening(after, "the approval names %q, but you are %q: everybody approves in their own name", a.Approver, username)
		}
		if err := validateTime("approvedAt", a.ApprovedAt); err != nil {
			return nil, forbidOpening(after, "%w", err)
		}
		if err := v.mayApprove(ctx, before, a); err != nil {
			return nil, forbidOpening(after, "%w", err)
		}
		if !approval.OpeningSealed(before, a) && !wouldHaveSeal(req, a.Seal) {
			return nil, forbidOpening(after, notSealed, "approval")
		}
		allowed.Approvals = append(allowed.Approvals, a)
	case before.Status.Rejection == nil && rejection != nil:
		if rejection.RejectedBy != username {
			return nil, forbidOpening(after, "the rejection names %q, but you are %q: everybody rejects in their own name", rejection.RejectedBy, username)
		}
		if err := validateTime("rejectedAt", rejection.RejectedAt); err != nil {
			return nil, forbidOpening(after, "%w", err)
		}
		app, err := v.application(ctx, before)
		if err != nil {
			return nil, err
		}
		if _, err := approval.MayDecide(ctx, v.Client, app, before, username, rejection.Role, false, time.Now()); err != nil {
			return nil, forbidOpening(after, "%w", err)
		}
		if !approval.OpeningRejectionSealed(after) && !wouldHaveSeal(req, rejection.Seal) {
			return nil, forbidOpening(after, notSealed, "rejection")
		}
		allowed.Phase, allowed.Rejection = choristerv1alpha1.OpeningRejected, rejection
	}
	if !equality.Semantic.DeepEqual(*allowed, after.Status) {
		return nil, forbidOpening(after, "%q may only add their own approval, or reject the request; the rest of the status belongs to the controller", username)
	}
	return nil, nil
}

func (v *ChoOpeningRequestValidator) application(ctx context.Context, req *choristerv1alpha1.ChoOpeningRequest) (*choristerv1alpha1.ChoApplication, error) {
	app := &choristerv1alpha1.ChoApplication{}
	if err := v.Client.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: req.Spec.Application}, app); err != nil {
		return nil, fmt.Errorf("get ChoApplication: %w", err)
	}
	return app, nil
}

// mayApprove says why a can't approve req. What the request says has to be what the application wants:
// it can be out of date, or made by somebody else while this webhook was off.
func (v *ChoOpeningRequestValidator) mayApprove(ctx context.Context, req *choristerv1alpha1.ChoOpeningRequest, a choristerv1alpha1.PromotionApproval) error {
	app, err := v.application(ctx, req)
	if err != nil {
		return err
	}
	if !equality.Semantic.DeepEqual(req.Spec, opening.Request(app)) {
		return fmt.Errorf("this request doesn't say what application %q wants now. chorister makes a new one if something of it waits: chorister requests --app %s", app.Name, app.Name)
	}
	if err := approval.NotAuthor(app, a.Approver); err != nil {
		return err
	}
	_, err = approval.MayDecide(ctx, v.Client, app, req, a.Approver, a.Role, true, time.Now())
	return err
}

// ValidateDelete implements admission.Validator. Who deletes a request is noted elsewhere, and
// chorister makes it again as long as something waits.
func (v *ChoOpeningRequestValidator) ValidateDelete(context.Context, *choristerv1alpha1.ChoOpeningRequest) (admission.Warnings, error) {
	return nil, nil
}

// +kubebuilder:webhook:path=/mutate-chorister-dev-v1alpha1-opening-decisions,mutating=true,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=choopeningrequests/status,verbs=update,versions=v1alpha1,name=mopeningdecisions-v1alpha1.kb.io,admissionReviewVersions=v1,reinvocationPolicy=IfNeeded

// openingSealer is the decisionSealer for opening requests.
type openingSealer struct {
	validator *ChoOpeningRequestValidator
	decoder   admission.Decoder
}

// Handle implements admission.Handler.
func (s *openingSealer) Handle(ctx context.Context, req admission.Request) admission.Response {
	if byController(s.validator.ControllerUser, req.UserInfo) {
		return admission.Allowed("")
	}
	before, after := &choristerv1alpha1.ChoOpeningRequest{}, &choristerv1alpha1.ChoOpeningRequest{}
	if err := errors.Join(s.decoder.DecodeRaw(req.OldObject, before), s.decoder.DecodeRaw(req.Object, after)); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	if after.ResourceVersion != "" && after.ResourceVersion != before.ResourceVersion {
		return admission.Allowed("") // The API server refuses it as a conflict, see decisionSealer.
	}
	app, err := s.validator.application(ctx, before)
	if err != nil {
		return refuse(err)
	}
	var patches []jsonpatch.JsonPatchOperation
	for i := len(before.Status.Approvals); i < len(after.Status.Approvals); i++ {
		a := &after.Status.Approvals[i]
		var err error
		if a.Remark, _, err = approval.RemarkOn(ctx, s.validator.Client, app, before, a.Approver); err != nil {
			return refuse(err)
		}
		approval.SealOpening(before, a)
		a.Seal = sealFor(req, a.Seal)
		patches = append(patches, jsonpatch.NewOperation("add", fmt.Sprintf("/status/approvals/%d/remark", i), a.Remark), jsonpatch.NewOperation("add", fmt.Sprintf("/status/approvals/%d/seal", i), a.Seal))
	}
	if after.Status.Rejection != nil && before.Status.Rejection == nil {
		approval.SealOpeningRejection(after)
		after.Status.Rejection.Seal = sealFor(req, after.Status.Rejection.Seal)
		patches = append(patches, jsonpatch.NewOperation("add", "/status/rejection/seal", after.Status.Rejection.Seal))
	}
	if len(patches) == 0 {
		return admission.Allowed("")
	}
	// The validator isn't asked by the API server while somebody has switched it off.
	if _, err := s.validator.ValidateUpdate(admission.NewContextWithRequest(ctx, req), before, after); err != nil {
		return refuse(err)
	}
	return admission.Patched("", patches...)
}
