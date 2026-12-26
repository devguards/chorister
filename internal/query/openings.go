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
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
)

// OpeningInfo is what chorister asks somebody to approve because an application wants to open it.
type OpeningInfo struct {
	Name        string
	Application string
	Phase       string
	Opens       []string
	WaitsFor    string
	WrittenBy   []string
	Remarks     string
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
		info := OpeningInfo{Name: req.Name, Application: req.Spec.Application, Phase: req.Status.Phase, WaitsFor: req.Status.WaitsFor,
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
