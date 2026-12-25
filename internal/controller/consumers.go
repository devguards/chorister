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
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
)

// consumer is a domain that both sides declare as a user of the one that a promotion changes.
type consumer struct {
	who      string   // "domain web" or "domain web of application shop"
	by       string   // where it says so
	services []string // what it may use there
	computes []choristerv1alpha1.ChoCompute
}

// uses says how the consumer uses r. What it declares counts without a compute that does it:
// where that has the address from, a ConfigMap for example, can't always be seen.
func (c *consumer) uses(r promotedResource) []string {
	var uses []string
	name := r.object.GetName()
	if _, serves := servingDomain(r); serves && slices.Contains(c.services, name) {
		uses = append(uses, fmt.Sprintf("%s uses %s %s by its %s", c.who, r.kind, name, c.by))
	}
	for i := range c.computes {
		if where := refersFromOutside(&c.computes[i], r); where != "" {
			uses = append(uses, fmt.Sprintf("ChoCompute %s of %s uses %s %s in its %s", c.computes[i].Name, c.who, r.kind, name, where))
		}
	}
	return uses
}

// consumers returns the domains of this and of other applications that may use the domain
// of the promotion. A link that this application hasn't agreed to doesn't count: otherwise
// anybody could stop its promotions with one. An isolated consumer does, it comes back.
func (r *ChoPromotionRequestReconciler) consumers(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, target client.Client) ([]consumer, error) {
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list, client.InNamespace(pr.Namespace)); err != nil {
		return nil, err
	}
	at := slices.IndexFunc(list.Items, func(a choristerv1alpha1.ChoApplication) bool { return a.Name == pr.Spec.Application })
	if at < 0 {
		return nil, nil // The promotion fails for that later on.
	}
	app := &list.Items[at]
	var consumers []consumer
	add := func(application, domain string, c consumer) error {
		production, err := productionOf(ctx, target, pr.Namespace, application, domain)
		c.computes = production.computes()
		consumers = append(consumers, c)
		return err
	}
	paths, _ := compiler.ResolvePaths(app, compiler.Undiscovered)
	for _, path := range paths {
		if path.Supplier != pr.Spec.Domain || path.Consumer == pr.Spec.Domain {
			continue
		}
		if err := add(app.Name, path.Consumer, consumer{who: "domain " + path.Consumer, by: "consumes", services: path.Services}); err != nil {
			return nil, err
		}
	}
	at = slices.IndexFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == pr.Spec.Domain })
	if at < 0 || app.Spec.Domains[at].Supplies == nil {
		return consumers, nil
	}
	supplies := app.Spec.Domains[at].Supplies
	for i := range list.Items {
		other := &list.Items[i]
		if other.Name == app.Name || !other.DeletionTimestamp.IsZero() {
			continue
		}
		for _, link := range other.Spec.Links {
			if link.Target != app.Name || link.TargetDomain != pr.Spec.Domain {
				continue
			}
			for _, domain := range link.Consumers {
				if !agreed(app, pr.Spec.Domain, other.Name, domain) {
					continue
				}
				if err := add(other.Name, domain, consumer{who: fmt.Sprintf("domain %s of application %s", domain, other.Name),
					by: "link " + link.Name, services: supplies.Services}); err != nil {
					return nil, err
				}
			}
		}
	}
	return consumers, nil
}

// agreed says whether app supplies its domain to a domain of another application.
func agreed(app *choristerv1alpha1.ChoApplication, domain, consumer, consumingDomain string) bool {
	return slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool {
		return d.Name == domain && d.Supplies != nil &&
			slices.Contains(d.Supplies.Consumers, choristerv1alpha1.SupplyConsumer{Application: consumer, Domain: consumingDomain})
	})
}

// startsToUse says which of the computes in content use something archived in another domain
// that both sides declare a path to. Those in there, which is production now, that use it
// already don't count: that would stop every later promotion of this domain.
func (r *ChoPromotionRequestReconciler) startsToUse(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, target client.Client, content, there promotionContent) ([]string, error) {
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := r.List(ctx, list, client.InNamespace(pr.Namespace)); err != nil {
		return nil, err
	}
	find := func(name string) *choristerv1alpha1.ChoApplication {
		if at := slices.IndexFunc(list.Items, func(a choristerv1alpha1.ChoApplication) bool { return a.Name == name }); at >= 0 {
			return &list.Items[at]
		}
		return nil
	}
	app := find(pr.Spec.Application)
	if app == nil {
		return nil, nil // The promotion fails for that later on.
	}
	type place struct{ application, domain, words string }
	var suppliers []place
	paths, _ := compiler.ResolvePaths(app, compiler.Undiscovered)
	for _, path := range paths {
		if path.Consumer == pr.Spec.Domain && path.Supplier != pr.Spec.Domain {
			suppliers = append(suppliers, place{app.Name, path.Supplier, "domain " + path.Supplier})
		}
	}
	for _, link := range app.Spec.Links {
		if other := find(link.Target); other != nil && slices.Contains(link.Consumers, pr.Spec.Domain) && agreed(other, link.TargetDomain, app.Name, pr.Spec.Domain) {
			suppliers = append(suppliers, place{other.Name, link.TargetDomain, fmt.Sprintf("domain %s of application %s", link.TargetDomain, other.Name)})
		}
	}
	var uses []string
	for _, supplier := range suppliers {
		production, err := productionOf(ctx, target, pr.Namespace, supplier.application, supplier.domain)
		if err != nil {
			return nil, err
		}
		for _, r := range production {
			if l := lifecycleOf(r.object); l == nil || !l.archived() {
				continue
			}
			for _, compute := range content.computes() {
				where := refersFromOutside(&compute, r)
				if where == "" || slices.ContainsFunc(there.computes(), func(c choristerv1alpha1.ChoCompute) bool {
					return c.Name == compute.Name && refersFromOutside(&c, r) != ""
				}) {
					continue
				}
				uses = append(uses, fmt.Sprintf("ChoCompute %s uses %s %s of %s in its %s, and that is archived until a promotion of that domain brings it back",
					compute.Name, r.kind, r.object.GetName(), supplier.words, where))
			}
		}
	}
	slices.Sort(uses)
	return slices.Compact(uses), nil
}
