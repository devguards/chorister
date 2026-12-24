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
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// finalizePromotion records that a promotion request was deleted and then lets it
// go. Without this, the log would end with the request, and nobody could tell a
// withdrawn promotion from one that still waits.
func (r *ChoPromotionRequestReconciler) finalizePromotion(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) error {
	if !controllerutil.ContainsFinalizer(pr, choristerv1alpha1.PromotionFinalizer) {
		return nil
	}
	// Approvals that came in just before are on record first.
	if err := auditPromotionDecisions(ctx, r.Client, r.AuditLogger, pr); err != nil {
		return err
	}
	if pr.Status.Phase == choristerv1alpha1.PromotionApproved || pr.Status.Phase == choristerv1alpha1.PromotionExecuting {
		if err := r.failWithApplication(ctx, pr); err != nil {
			return err
		}
	}
	details := contentDetails(pr, map[string]string{"sandbox": pr.Spec.Sandbox, "requestedBy": pr.Spec.RequestedBy, "phase": pr.Status.Phase})
	actor, err := endedBy(ctx, r.Client, pr, details)
	if err != nil {
		return err
	}
	if err := writeAudit(ctx, r.Client, r.AuditLogger, pr,
		newAuditEvent(pr, "PromotionDeleted", actor, auditResultSuccess, details)); err != nil {
		return err
	}
	controllerutil.RemoveFinalizer(pr, choristerv1alpha1.PromotionFinalizer)
	return r.Update(ctx, pr)
}

// failWithApplication ends a promotion that is being carried out while its application is
// deleted. Without this, the log would say to the end that it is under way.
func (r *ChoPromotionRequestReconciler) failWithApplication(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) error {
	app := &choristerv1alpha1.ChoApplication{}
	err := r.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app)
	if err != nil || app.DeletionTimestamp.IsZero() {
		return client.IgnoreNotFound(err)
	}
	return r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "ApplicationDeleted",
		fmt.Sprintf("Application %q was deleted while the promotion was carried out", app.Name))
}
