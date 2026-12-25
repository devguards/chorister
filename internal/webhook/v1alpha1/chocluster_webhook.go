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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/validation"
)

// nolint:unused
var choclusterlog = logf.Log.WithName("chocluster-resource")

// SetupChoClusterWebhookWithManager registers the webhook for ChoCluster in the manager.
func SetupChoClusterWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &choristerv1alpha1.ChoCluster{}).
		WithValidator(&ChoClusterCustomValidator{}).
		Complete()
}

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-chocluster,mutating=false,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=choclusters,verbs=create;update,versions=v1alpha1,name=vchocluster-v1alpha1.kb.io,admissionReviewVersions=v1

type ChoClusterCustomValidator struct{}

func (v *ChoClusterCustomValidator) ValidateCreate(_ context.Context, obj *choristerv1alpha1.ChoCluster) (admission.Warnings, error) {
	choclusterlog.Info("Validation for ChoCluster upon creation", "name", obj.GetName())
	return nil, validateChoCluster(obj)
}

func (v *ChoClusterCustomValidator) ValidateUpdate(_ context.Context, oldObj, newObj *choristerv1alpha1.ChoCluster) (admission.Warnings, error) {
	choclusterlog.Info("Validation for ChoCluster upon update", "name", newObj.GetName())
	if err := validateLogStays(oldObj, newObj); err != nil {
		return nil, err
	}
	return nil, validateChoCluster(newObj)
}

// validateLogStays refuses to run Loki where it wouldn't find the audit log. Loki doesn't move
// its data: the next events, also the one about this change, would go to an empty log, and
// nothing in the old one would say why it ends.
func validateLogStays(old, cluster *choristerv1alpha1.ChoCluster) error {
	if old.Status.Audited == nil {
		return nil // nothing is on record yet
	}
	const why = "the audit log is there and doesn't move along. To start another one, delete this ChoCluster, which the old one records, and create it anew with spec.withoutAuditLog"
	var allErrs field.ErrorList
	// The one there now can be one that nobody wrote. Whoever leaves that alone changes nothing, and
	// whoever puts back what was written before may.
	before, after := monitoringNamespace(old.Written()), monitoringNamespace(cluster.Spec)
	if after != before && after != monitoringNamespace(old.Spec) {
		allErrs = append(allErrs, field.Forbidden(field.NewPath("spec", "observability", "monitoringNamespace"),
			fmt.Sprintf("can't change from %s to %s: %s", before, after, why)))
	}
	// One that comes later is fine: a Loki that began on its disk stays there.
	if cp := old.Spec.CloudProvider; cp != nil && cp.Provider != "azure" && (cluster.Spec.CloudProvider == nil || cluster.Spec.CloudProvider.Provider != cp.Provider) {
		allErrs = append(allErrs, field.Forbidden(field.NewPath("spec", "cloudProvider", "provider"),
			fmt.Sprintf("can't change from %s: Loki may keep its data in a bucket there, %s", cp.Provider, why)))
	}
	if len(allErrs) == 0 {
		return nil
	}
	return apierrors.NewInvalid(schema.GroupKind{Group: "chorister.dev", Kind: "ChoCluster"}, cluster.Name, allErrs)
}

// monitoringNamespace returns where the monitoring stack of a cluster is, also if it is
// switched off.
func monitoringNamespace(spec choristerv1alpha1.ChoClusterSpec) string {
	cluster := &choristerv1alpha1.ChoCluster{Spec: *spec.DeepCopy()}
	if cluster.Spec.Observability != nil {
		cluster.Spec.Observability.Enabled = nil
	}
	return audit.MonitoringNamespace(cluster)
}

func (v *ChoClusterCustomValidator) ValidateDelete(_ context.Context, obj *choristerv1alpha1.ChoCluster) (admission.Warnings, error) {
	choclusterlog.Info("Validation for ChoCluster upon deletion", "name", obj.GetName())
	return nil, nil
}

func validateChoCluster(cluster *choristerv1alpha1.ChoCluster) error {
	var allErrs field.ErrorList

	if cluster.Spec.CloudProvider != nil {
		cp := cluster.Spec.CloudProvider
		if cp.Provider == "" {
			allErrs = append(allErrs, field.Required(field.NewPath("spec", "cloudProvider", "provider"), "cloud provider is required"))
		}
	}

	if b := cluster.Spec.DatabaseBackups; b != nil {
		if _, err := compiler.AddressOf(b.Endpoint); err != nil {
			allErrs = append(allErrs, field.Invalid(field.NewPath("spec", "databaseBackups", "endpoint"), b.Endpoint, err.Error()))
		}
	}

	if cluster.Spec.ExternalSecretBackend != nil {
		esb := cluster.Spec.ExternalSecretBackend
		if esb.Provider == "" {
			allErrs = append(allErrs, field.Required(field.NewPath("spec", "externalSecretBackend", "provider"), "provider is required"))
		}
		if esb.SecretStoreRef == "" {
			allErrs = append(allErrs, field.Required(field.NewPath("spec", "externalSecretBackend", "secretStoreRef"), "secretStoreRef is required"))
		}
	}

	if o := cluster.Spec.Observability; o != nil && o.Retention != nil {
		for _, r := range []struct{ name, period string }{{"metrics", o.Retention.Metrics}, {"logs", o.Retention.Logs}, {"traces", o.Retention.Traces}} {
			if r.period == "" {
				continue
			}
			if _, err := validation.ParseStackRetention(r.period); err != nil {
				allErrs = append(allErrs, field.Invalid(field.NewPath("spec", "observability", "retention", r.name), r.period, err.Error()))
			}
		}
	}

	if len(allErrs) == 0 {
		return nil
	}

	return apierrors.NewInvalid(
		schema.GroupKind{Group: "chorister.dev", Kind: "ChoCluster"},
		cluster.Name,
		allErrs,
	)
}
