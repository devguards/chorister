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
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
)

// overQuota says for CPU, memory and storage what production needs after the promotion of content, if the quota of app has no room for that.
// Kubernetes only refuses the pods and volumes that don't fit, one by one, after everybody has approved. This is the least that is needed:
// an update starts new pods before the old ones end, and a HorizontalPodAutoscaler can start more. What the promotion archives, and what is
// archived already, goes on running with its volumes.
func (content promotionContent) overQuota(app *choristerv1alpha1.ChoApplication, production promotionContent) (says []string, err error) {
	if app.Spec.Policy.Quotas == nil || app.Spec.Policy.Quotas.DefaultPerDomain == nil {
		return nil, nil
	}
	kept := content.orphans(production)
	for _, r := range production {
		if l := lifecycleOf(r.object); l != nil && l.archived() && !content.names(r.kind)[r.object.GetName()] {
			kept = append(kept, r)
		}
	}
	quota := app.Spec.Policy.Quotas.DefaultPerDomain
	for _, of := range []struct {
		name  corev1.ResourceName
		text  string
		quota resource.Quantity
	}{{corev1.ResourceCPU, "CPU", quota.CPU}, {corev1.ResourceMemory, "memory", quota.Memory}, {corev1.ResourceStorage, "storage", quota.Storage}} {
		if of.quota.IsZero() {
			continue
		}
		type part struct {
			amount resource.Quantity
			text   string
		}
		var parts []part
		var sum resource.Quantity
		add := func(r promotedResource, after string) error {
			one, count, err := countedByQuota(r.object, quota)
			amount := one[of.name]
			if err != nil || count <= 0 || amount.Sign() <= 0 {
				return err
			}
			amount = amount.DeepCopy()
			amount.Mul(int64(count))
			sum.Add(amount)
			parts = append(parts, part{amount, redact.Sprintf("%s %s %s%s", r.kind, r.object.GetName(), amount.String(), after)})
			return nil
		}
		for _, r := range content {
			if err := add(r, ""); err != nil {
				return nil, err
			}
		}
		for _, r := range kept {
			if err := add(r, " (archived)"); err != nil {
				return nil, err
			}
		}
		if sum.Cmp(of.quota) <= 0 {
			continue
		}
		slices.SortStableFunc(parts, func(a, b part) int { return b.amount.Cmp(a.amount) })
		texts := make([]string, 0, len(parts))
		for _, one := range parts {
			texts = append(texts, one.text)
		}
		says = append(says, redact.Sprintf("the quota of the domain has %s of %s, and all of this together needs at least %s: %s. Kubernetes refuses what doesn't fit, so "+
			"something won't run. Declare less, or have an administrator raise the quota of the application (spec.policy.quotas)",
			of.quota.String(), of.text, sum.String(), opening.Some(texts, ", ")))
	}
	return says, nil
}

// countedByQuota is what one instance of a component takes from the quota, and how many instances there are. It goes by the limits,
// which are never less than what is requested. A container without one gets a quarter of the quota, see ensureLimitRange.
func countedByQuota(obj client.Object, quota *choristerv1alpha1.DomainQuota) (one corev1.ResourceList, count int32, err error) {
	one, count, err = requestedBy(obj)
	if err != nil || count == 0 {
		return nil, 0, err
	}
	var limits corev1.ResourceList
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoCompute:
		limits = computeResources(o).Limits
	case *choristerv1alpha1.ChoQueue:
		limits = queueResources(o).Limits
	case *choristerv1alpha1.ChoCache:
		limits = cacheResources(o).Limits
	case *choristerv1alpha1.ChoDatabase: // One container has the size of the database, and the others what is said here.
		for _, most := range besideDatabase {
			for name, amount := range map[corev1.ResourceName]string{corev1.ResourceCPU: most.cpu, corev1.ResourceMemory: most.memory} {
				sum := one[name]
				sum.Add(resource.MustParse(amount))
				one[name] = sum
			}
		}
		return one, count, nil
	default: // It has no pods.
		return one, count, nil
	}
	quarter := corev1.ResourceList{
		corev1.ResourceCPU:    *resource.NewMilliQuantity(quota.CPU.MilliValue()/4, resource.DecimalSI),
		corev1.ResourceMemory: *resource.NewQuantity(quota.Memory.Value()/4, quota.Memory.Format),
	}
	for name, limit := range quarter {
		if declared, ok := limits[name]; ok {
			limit = declared
		}
		if asked := one[name]; asked.Cmp(limit) < 0 {
			one[name] = limit
		}
	}
	return one, count, nil
}
