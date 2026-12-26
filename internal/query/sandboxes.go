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
	"errors"
	"fmt"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// SandboxInfo provides summary info about a sandbox.
type SandboxInfo struct {
	Name                 string
	Owner                string
	Domain               string
	Application          string
	Namespace            string
	Phase                string
	Age                  time.Time
	LastApplyTime        *metav1.Time
	EstimatedMonthlyCost string
	IdleWarning          bool // it is removed soon if nobody uses it
}

// SandboxDetail extends SandboxInfo with full resource details.
type SandboxDetail struct {
	SandboxInfo
	Resources  *DomainResources
	Conditions []metav1.Condition
}

// listSandboxes lists the sandboxes in a namespace, or all without one. A member may only read
// their own ones, by name. Those are where the application is.
func (q *Querier) listSandboxes(ctx context.Context, list *choristerv1alpha1.ChoSandboxList, namespace, app, domain string) error {
	err := q.list(ctx, list, client.InNamespace(namespace))
	if !apierrors.IsForbidden(err) {
		return err
	}
	if namespace == "" {
		home, homeErr := q.Home(ctx, app, domain)
		if homeErr != nil {
			return homeErr
		}
		namespace = home
	}
	names, reviewErr := approval.OwnNames(ctx, q.client, namespace, "chosandboxes")
	if reviewErr != nil || len(names) == 0 {
		return errors.Join(err, reviewErr)
	}
	for _, name := range names {
		var sandbox choristerv1alpha1.ChoSandbox
		if err := q.get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &sandbox); apierrors.IsNotFound(err) {
			continue
		} else if err != nil {
			return err
		}
		list.Items = append(list.Items, sandbox)
	}
	return nil
}

// FindSandbox returns the one sandbox with a name. Without an application or a domain it looks in all
// that the caller may read.
func (q *Querier) FindSandbox(ctx context.Context, app, domain, name string) (*choristerv1alpha1.ChoSandbox, error) {
	var list choristerv1alpha1.ChoSandboxList
	if err := q.listSandboxes(ctx, &list, "", app, domain); err != nil {
		return nil, wrapError("ChoSandbox", name, "", err)
	}
	var found *choristerv1alpha1.ChoSandbox
	for i := range list.Items {
		spec := &list.Items[i].Spec
		if spec.Name != name || app != "" && spec.Application != app || domain != "" && spec.Domain != domain {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("there are several sandboxes %q, one in domain %s of application %s and one in domain %s of application %s: say which with --app and --domain",
				name, found.Spec.Domain, found.Spec.Application, spec.Domain, spec.Application)
		}
		found = &list.Items[i]
	}
	if found == nil {
		return nil, fmt.Errorf("sandbox %q not found", name)
	}
	return found, nil
}

// ListSandboxesByDomain returns sandboxes for a given app + domain.
func (q *Querier) ListSandboxesByDomain(ctx context.Context, appName, domainName string) ([]SandboxInfo, error) {
	var list choristerv1alpha1.ChoSandboxList
	if err := q.listSandboxes(ctx, &list, "", appName, domainName); err != nil {
		return nil, wrapError("ChoSandbox", "", "", err)
	}

	var result []SandboxInfo
	for _, sb := range list.Items {
		if sb.Spec.Application != appName || sb.Spec.Domain != domainName {
			continue
		}
		result = append(result, sandboxInfoFromCR(&sb))
	}
	return result, nil
}

// ListAllSandboxes returns all sandboxes, optionally filtered by app.
func (q *Querier) ListAllSandboxes(ctx context.Context, appFilter string) ([]SandboxInfo, error) {
	var list choristerv1alpha1.ChoSandboxList
	if err := q.listSandboxes(ctx, &list, "", appFilter, ""); err != nil {
		return nil, wrapError("ChoSandbox", "", "", err)
	}

	var result []SandboxInfo
	for _, sb := range list.Items {
		if appFilter != "" && sb.Spec.Application != appFilter {
			continue
		}
		result = append(result, sandboxInfoFromCR(&sb))
	}
	return result, nil
}

// GetSandbox returns detailed sandbox info including resources.
func (q *Querier) GetSandbox(ctx context.Context, appName, domainName, sandboxName string) (*SandboxDetail, error) {
	var list choristerv1alpha1.ChoSandboxList
	if err := q.listSandboxes(ctx, &list, "", appName, domainName); err != nil {
		return nil, wrapError("ChoSandbox", sandboxName, "", err)
	}

	for _, sb := range list.Items {
		if sb.Spec.Application == appName && sb.Spec.Domain == domainName && sb.Spec.Name == sandboxName {
			info := sandboxInfoFromCR(&sb)
			detail := &SandboxDetail{
				SandboxInfo: info,
				Conditions:  sb.Status.Conditions,
			}

			if sb.Status.Namespace != "" {
				resources, err := q.ListDomainResources(ctx, sb.Status.Namespace)
				if err != nil {
					return nil, err
				}
				detail.Resources = resources
			} else {
				detail.Resources = &DomainResources{}
			}

			return detail, nil
		}
	}

	return nil, wrapError("ChoSandbox", sandboxName, "", fmt.Errorf("not found in app=%s domain=%s", appName, domainName))
}

func sandboxInfoFromCR(sb *choristerv1alpha1.ChoSandbox) SandboxInfo {
	info := SandboxInfo{
		Name:                 sb.Spec.Name,
		Owner:                sb.Spec.Owner,
		Domain:               sb.Spec.Domain,
		Application:          sb.Spec.Application,
		Namespace:            sb.Status.Namespace,
		Phase:                sb.Status.Phase,
		Age:                  sb.CreationTimestamp.Time,
		LastApplyTime:        sb.Status.LastApplyTime,
		EstimatedMonthlyCost: sb.Status.EstimatedMonthlyCost,
		IdleWarning:          meta.IsStatusConditionTrue(sb.Status.Conditions, "IdleWarning"),
	}

	if info.Phase == "" {
		info.Phase = "Pending"
	}

	return info
}
