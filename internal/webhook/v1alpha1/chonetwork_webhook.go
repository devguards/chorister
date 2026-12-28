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
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

// nolint:unused
// log is for logging in this package.
var chonetworklog = logf.Log.WithName("chonetwork-resource")

// SetupChoNetworkWebhookWithManager registers the webhook for ChoNetwork in the manager.
func SetupChoNetworkWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &choristerv1alpha1.ChoNetwork{}).
		// Not from a cache: who just allowed a path without a login can use it at once.
		WithValidator(componentsInPlace(mgr, &ChoNetworkCustomValidator{Reader: mgr.GetAPIReader()})).
		Complete()
}

// TODO(user): EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!

// TODO(user): change verbs to "verbs=create;update;delete" if you want to enable deletion validation.
// NOTE: If you want to customise the 'path', use the flags '--defaulting-path' or '--validation-path'.
// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-chonetwork,mutating=false,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=chonetworks,verbs=create;update,versions=v1alpha1,name=vchonetwork-v1alpha1.kb.io,admissionReviewVersions=v1

// ChoNetworkCustomValidator struct is responsible for validating the ChoNetwork resource
// when it is created, updated, or deleted.
//
// NOTE: The +kubebuilder:object:generate=false marker prevents controller-gen from generating DeepCopy methods,
// as this struct is used only for temporary operations and does not need to be deeply copied.
type ChoNetworkCustomValidator struct {
	Reader client.Reader
}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type ChoNetwork.
func (v *ChoNetworkCustomValidator) ValidateCreate(ctx context.Context, obj *choristerv1alpha1.ChoNetwork) (admission.Warnings, error) {
	chonetworklog.Info("Validation for ChoNetwork upon creation", "name", obj.GetName())
	return v.notAllowedYet(ctx, obj), v.validate(ctx, nil, obj)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type ChoNetwork.
func (v *ChoNetworkCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *choristerv1alpha1.ChoNetwork) (admission.Warnings, error) {
	chonetworklog.Info("Validation for ChoNetwork upon update", "name", newObj.GetName())
	return v.notAllowedYet(ctx, newObj), v.validate(ctx, oldObj, newObj)
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type ChoNetwork.
func (v *ChoNetworkCustomValidator) ValidateDelete(_ context.Context, obj *choristerv1alpha1.ChoNetwork) (admission.Warnings, error) {
	chonetworklog.Info("Validation for ChoNetwork upon deletion", "name", obj.GetName())
	return nil, nil
}

// notAllowedYet says which hosts the application doesn't allow. That refuses nothing: people can try
// everything else in their sandbox while an administrator decides about the host.
func (v *ChoNetworkCustomValidator) notAllowedYet(ctx context.Context, network *choristerv1alpha1.ChoNetwork) (warnings admission.Warnings) {
	if network.Spec.Egress == nil {
		return nil
	}
	app, err := ownership.ApplicationOf(ctx, v.Reader, network)
	if err != nil || app == nil {
		return nil // Its Ready says what is wrong there.
	}
	for _, problem := range validation.ValidateEgressAllowedDestinations(network, app.Spec.Policy) {
		warnings = append(warnings, problem+". Until an administrator allows it in the application, it stays closed and can't be promoted")
	}
	return warnings
}

// validate refuses a spec with problems. On an update, before is the object as it was, and
// only problems that the edit adds count. The application can forbid later what a ChoNetwork
// has. The controller closes that, and it must not get in the way of closing something else
// or of deleting the ChoNetwork.
func (v *ChoNetworkCustomValidator) validate(ctx context.Context, before, network *choristerv1alpha1.ChoNetwork) error {
	known := map[string]bool{}
	if before != nil {
		problems, err := v.problems(ctx, before)
		if err != nil {
			return err
		}
		for _, problem := range problems {
			known[problem.Error()] = true
		}
	}
	problems, err := v.problems(ctx, network)
	if err != nil {
		return err
	}
	problems = slices.DeleteFunc(problems, func(problem *field.Error) bool { return known[problem.Error()] })
	if len(problems) == 0 {
		return nil
	}
	return apierrors.NewInvalid(schema.GroupKind{Group: "chorister.dev", Kind: networkKind}, network.Name, problems)
}

// problems returns what is wrong with a spec. Its application decides about ingress.
func (v *ChoNetworkCustomValidator) problems(ctx context.Context, network *choristerv1alpha1.ChoNetwork) (field.ErrorList, error) {
	var allErrs field.ErrorList
	for _, e := range validation.ValidateEgressWildcard(network) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec", "egress", "allowlist"), nil, e))
	}
	if network.Spec.Ingress == nil {
		return allErrs, nil
	}
	path := field.NewPath("spec", "ingress")
	app, err := ownership.ApplicationOf(ctx, v.Reader, network)
	if ownership.IsRefused(err) {
		return append(allErrs, field.Invalid(path, nil, err.Error())), nil
	} else if err != nil {
		return nil, err
	}
	ingress, _ := validation.ValidateNetwork(network, app)
	for _, e := range ingress {
		allErrs = append(allErrs, field.Invalid(path, nil, e))
	}
	same, err := v.samePaths(ctx, network)
	for _, e := range same {
		allErrs = append(allErrs, field.Invalid(path.Child("routes"), nil, e))
	}
	return allErrs, err
}

// samePaths says which paths another ChoNetwork in the sandbox has too. Only chorister writes into production, where both can be for a
// moment while one takes the place of the other. The promotion looks there itself.
func (v *ChoNetworkCustomValidator) samePaths(ctx context.Context, network *choristerv1alpha1.ChoNetwork) (problems []string, err error) {
	if compiler.SandboxOf(network) == "" {
		return nil, nil
	}
	list := &choristerv1alpha1.ChoNetworkList{}
	if err := v.Reader.List(ctx, list, client.InNamespace(network.Namespace)); err != nil {
		return nil, err
	}
	for i := range list.Items {
		if other := &list.Items[i]; other.DeletionTimestamp.IsZero() {
			for _, shared := range compiler.SharedPaths(network, other) {
				problems = append(problems, redact.Sprintf("ChoNetwork %s declares %s too, and only one of them can answer there. Take it out of that one first", other.Name, redact.Item(shared)))
			}
		}
	}
	return problems, nil
}
