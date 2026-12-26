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

package query

import (
	"context"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
)

// OpeningInfo is what chorister asks somebody to approve because an application wants to open it.
type OpeningInfo struct {
	Name        string
	Application string
	Phase       string
	Opens       []string
	WaitsFor    string
	// Closed says what of Opens somebody took back after it was approved.
	Closed    string `json:",omitempty" yaml:",omitempty"`
	WrittenBy []string
	Remarks   string
	// Cant says who can't approve, for somebody who may read the application and the memberships.
	Cant      []string `json:",omitempty" yaml:",omitempty"`
	CreatedAt time.Time
}

// ListOpeningRequests returns the opening requests that filters let through.
func (q *Querier) ListOpeningRequests(ctx context.Context, filters PromotionFilter) ([]OpeningInfo, error) {
	var list choristerv1alpha1.ChoOpeningRequestList
	if err := q.listRequests(ctx, &list, filters); err != nil {
		return nil, wrapError("ChoOpeningRequest", "", "", err)
	}
	var result []OpeningInfo
	for i := range list.Items {
		req := &list.Items[i]
		info := OpeningInfo{Name: req.Name, Application: req.Spec.Application, Phase: req.Status.Phase, WaitsFor: req.Status.WaitsFor, Closed: req.Status.Closed,
			WrittenBy: req.Status.WrittenBy, Remarks: req.Status.Remarks, CreatedAt: req.CreationTimestamp.Time}
		if info.Phase == "" {
			info.Phase = choristerv1alpha1.OpeningPending
		}
		if filters.App != "" && info.Application != filters.App ||
			filters.Domain != "" && !slices.Contains(req.Spec.Domains(), filters.Domain) ||
			filters.Status != "" && filters.Status != "all" && !strings.EqualFold(info.Phase, filters.Status) {
			continue
		}
		if info.Phase == choristerv1alpha1.OpeningPending {
			app := &choristerv1alpha1.ChoApplication{}
			err := q.client.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: req.Spec.Application}, app)
			if err == nil {
				info.Cant, err = approval.WhoCant(ctx, q.client, app, req, time.Now())
			}
			if err != nil && !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) {
				return nil, wrapError("ChoApplication", req.Spec.Application, req.Namespace, err)
			}
		}
		for _, o := range req.Spec.Opens {
			info.Opens = append(info.Opens, o.Text)
		}
		result = append(result, info)
	}
	return result, nil
}

// WaitingInfo is an application whose latest change nobody can approve yet, because the audit log doesn't have it, or whose
// approvals don't count yet for that reason.
type WaitingInfo struct {
	Application string
	Namespace   string
	// Changed is true if the log doesn't have the latest change.
	Changed bool
	// ChangedBy are those whose changes the log doesn't have, as far as chorister's webhook noted them.
	ChangedBy []string `json:",omitempty" yaml:",omitempty"`
	// Opens is what the application declares and nobody approved yet.
	Opens []string `json:",omitempty" yaml:",omitempty"`
	// Why is what the controller said about it.
	Why string
}

// ListWaiting returns the applications that filters let through and that wait for the audit log. Members can't read
// applications, and get an error that is Forbidden.
func (q *Querier) ListWaiting(ctx context.Context, filters PromotionFilter) ([]WaitingInfo, error) {
	if filters.Status != "" && filters.Status != "all" && !strings.EqualFold(filters.Status, choristerv1alpha1.OpeningPending) {
		return nil, nil
	}
	var list choristerv1alpha1.ChoApplicationList
	if err := q.list(ctx, &list, client.InNamespace(filters.Namespace)); err != nil {
		return nil, wrapError("ChoApplication", filters.App, filters.Namespace, err)
	}
	var result []WaitingInfo
	for i := range list.Items {
		app := &list.Items[i]
		if filters.App != "" && app.Name != filters.App || !app.DeletionTimestamp.IsZero() ||
			filters.Domain != "" && !slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == filters.Domain }) {
			continue
		}
		info := WaitingInfo{Application: app.Name, Namespace: app.Namespace, Changed: !app.Status.Audited.Covers(app.Generation)}
		ready := meta.FindStatusCondition(app.Status.Conditions, "AuditReady")
		stuck := ready != nil && ready.Status == metav1.ConditionFalse &&
			(ready.Reason == choristerv1alpha1.ReasonAuditWriteFailed || ready.Reason == string(audit.StateUnavailable))
		if !info.Changed && !stuck {
			continue
		}
		if stuck {
			info.Why = ready.Message
		}
		if info.Changed {
			var recorded int64
			if app.Status.Audited != nil {
				recorded = app.Status.Audited.Edits
			}
			for _, edit := range edits.Of(app) {
				if edit.Seq > recorded && edit.What == edits.Spec && !slices.Contains(info.ChangedBy, edit.User) {
					info.ChangedBy = append(info.ChangedBy, edit.User)
				}
			}
			for _, o := range opening.MissingUnverified(app) {
				info.Opens = append(info.Opens, o.Text)
			}
		}
		result = append(result, info)
	}
	return result, nil
}
