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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/validation"
)

// nolint:unused
var chodatabaselog = logf.Log.WithName("chodatabase-resource")

// SetupChoDatabaseWebhookWithManager registers the webhook for ChoDatabase in the manager.
func SetupChoDatabaseWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &choristerv1alpha1.ChoDatabase{}).
		WithValidator(componentsInPlace(mgr, &ChoDatabaseCustomValidator{Reader: mgr.GetAPIReader()})).
		Complete()
}

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-chodatabase,mutating=false,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=chodatabases,verbs=create;update;delete,versions=v1alpha1,name=vchodatabase-v1alpha1.kb.io,admissionReviewVersions=v1

type ChoDatabaseCustomValidator struct {
	Reader client.Reader // not from a cache
}

func (v *ChoDatabaseCustomValidator) ValidateCreate(_ context.Context, obj *choristerv1alpha1.ChoDatabase) (admission.Warnings, error) {
	chodatabaselog.Info("Validation for ChoDatabase upon creation", "name", obj.GetName())
	if err := validateChoDatabase(obj); err != nil || obj.Name == "" { // Not yet made from generateName.
		return nil, err
	}
	if err := validation.ValidateDatabaseName(compiler.StackGresName(obj)); err != nil {
		return nil, apierrors.NewInvalid(schema.GroupKind{Group: "chorister.dev", Kind: "ChoDatabase"}, obj.Name,
			field.ErrorList{field.Invalid(field.NewPath("metadata", "name"), obj.Name, err.Error())})
	}
	return nil, nil
}

func (v *ChoDatabaseCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *choristerv1alpha1.ChoDatabase) (admission.Warnings, error) {
	chodatabaselog.Info("Validation for ChoDatabase upon update", "name", newObj.GetName())
	if err := validateChoDatabase(newObj); err != nil || oldObj == nil || oldObj.Spec.Size == newObj.Spec.Size {
		return nil, err
	}
	problem, err := validation.DatabaseCantHave(ctx, v.Reader, newObj.Namespace, newObj)
	if problem == "" {
		return nil, err
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "chorister.dev", Kind: "ChoDatabase"}, newObj.Name,
		field.ErrorList{field.Forbidden(field.NewPath("spec", "size"), problem)})
}

func (v *ChoDatabaseCustomValidator) ValidateDelete(ctx context.Context, obj *choristerv1alpha1.ChoDatabase) (admission.Warnings, error) {
	chodatabaselog.Info("Validation for ChoDatabase upon deletion", "name", obj.GetName())
	return nil, lastbackup.Refusal(lastbackup.OfDatabase(ctx, v.Reader, obj, compiler.StackGresName(obj)))
}

func validateChoDatabase(db *choristerv1alpha1.ChoDatabase) error {
	var allErrs field.ErrorList

	if db.Spec.Application == "" {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "application"), "application is required"))
	}
	if db.Spec.Domain == "" {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "domain"), "domain is required"))
	}
	if db.Spec.Size == "" && db.Spec.Resources == nil {
		allErrs = append(allErrs, field.Required(field.NewPath("spec"), "either size or resources must be specified"))
	}
	if db.Spec.RestoreFrom != "" {
		if _, _, err := compiler.RestoreFolder(db); err != nil {
			allErrs = append(allErrs, field.Forbidden(field.NewPath("spec", "restoreFrom"), err.Error()))
		}
	}
	if problem := compiler.RestoreTimeProblem(db); problem != "" {
		allErrs = append(allErrs, field.Forbidden(field.NewPath("spec", "restoreTime"), problem))
	}

	if len(allErrs) == 0 {
		return nil
	}

	return apierrors.NewInvalid(
		schema.GroupKind{Group: "chorister.dev", Kind: "ChoDatabase"},
		db.Name,
		allErrs,
	)
}
