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
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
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

// errDomainIsolated stops a promotion between two resources.
var errDomainIsolated = errors.New("the domain is isolated")

// unlessIsolated returns what a promotion asks before each resource that it changes in production.
func (r *ChoPromotionRequestReconciler) unlessIsolated(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) func() error {
	return func() error {
		app := &choristerv1alpha1.ChoApplication{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); err != nil {
			return err
		}
		if app.IsIsolated(pr.Spec.Domain) {
			return errDomainIsolated
		}
		return nil
	}
}

func (r *ChoPromotionRequestReconciler) failIsolated(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) error {
	return r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, "DomainIsolated",
		fmt.Sprintf("Domain %q is isolated. Promote again after the isolation", pr.Spec.Domain))
}

// leaveHalfway says what a promotion that ends while it copies has done and what not. It
// looks at production, as an earlier attempt can have copied as well. What was copied goes on
// record in the application: a promotion put it there, though none was completed.
func (r *ChoPromotionRequestReconciler) leaveHalfway(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) (string, error) {
	content := pr.Status.Content
	if content == nil {
		return "Nothing was copied", nil
	}
	target, err := r.copiedInto(ctx, pr)
	if err != nil {
		return fmt.Sprintf("What was copied can't be said: %v", err), nil
	}
	// Live, because a cache may not have the last copy yet.
	production, err := readPromotionContent(ctx, liveReader{target}, pr.Spec.Application+"-"+pr.Spec.Domain)
	if err != nil {
		return fmt.Sprintf("What was copied can't be said: %v", err), nil
	}
	production = slices.DeleteFunc(production, func(r promotedResource) bool {
		l := lifecycleOf(r.object)
		return r.object.GetDeletionTimestamp() != nil || l != nil && l.archived()
	})
	there, err := production.summary()
	if err != nil {
		return "", err
	}

	var copied []choristerv1alpha1.PromotedResource
	var done, missing, stays, active []string
	for _, res := range content.Resources {
		if slices.Contains(there.Resources, res) {
			copied = append(copied, res)
			done = append(done, res.Kind+"/"+res.Name)
		} else {
			missing = append(missing, res.Kind+"/"+res.Name)
		}
	}
	for _, res := range content.Removes {
		if production.names(res.Kind)[res.Name] {
			stays = append(stays, res.Kind+"/"+res.Name)
		}
	}
	for _, res := range content.Archives {
		if production.names(res.Kind)[res.Name] {
			active = append(active, res.Kind+"/"+res.Name)
		}
	}
	var state []string
	for _, part := range []struct {
		what  string
		names []string
	}{
		{"In production as approved: ", done},
		{"Not copied: ", missing},
		{"Not removed: ", stays},
		{"Not archived: ", active},
	} {
		const most = 50 // A condition has room for 32 KB. The event lists all resources anyway.
		if more := len(part.names) - most; more > 0 {
			part.names = append(part.names[:most], fmt.Sprintf("and %d more", more))
		}
		if len(part.names) > 0 {
			state = append(state, part.what+strings.Join(part.names, ", "))
		}
	}
	return strings.Join(state, ". "), r.recordHalfway(ctx, pr, production, copied)
}

// copiedInto returns the client for the cluster that a promotion copies into. That stays the
// same when production moves to another one meanwhile.
func (r *ChoPromotionRequestReconciler) copiedInto(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) (client.Client, error) {
	if r.ClusterClients == nil {
		return r.Client, nil
	}
	cluster := pr.Status.TargetCluster
	c, err := r.ClusterClients.ClientFor(ctx, cluster)
	c, _, err = answering(ctx, r.Client, c, cluster, pr.Spec.Application+"-"+pr.Spec.Domain, err)
	return c, err
}

// recordHalfway adds what was copied to what earlier promotions left in production.
func (r *ChoPromotionRequestReconciler) recordHalfway(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, production promotionContent, copied []choristerv1alpha1.PromotedResource) error {
	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); err != nil {
		return client.IgnoreNotFound(err)
	}
	before := app.Status.Promoted[pr.Spec.Domain].Resources
	after := slices.DeleteFunc(slices.Clone(before), func(old choristerv1alpha1.PromotedResource) bool {
		return !production.names(old.Kind)[old.Name] || slices.ContainsFunc(copied, func(c choristerv1alpha1.PromotedResource) bool {
			return c.Kind == old.Kind && c.Name == old.Name
		})
	})
	if after = append(after, copied...); equality.Semantic.DeepEqual(before, after) {
		return nil
	}
	return recordPromoted(ctx, r.Client, app, pr, after)
}
