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
	"maps"
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
)

// consumer is a domain that both sides declare as a user of the one that a promotion changes.
type consumer struct {
	who      string   // "domain web" or "domain web of application shop"
	by       string   // where it says so
	services []string // what it may use there
	kind     string   // which stores its port leads to, or "" for none
	computes []choristerv1alpha1.ChoCompute
}

// uses says how the consumer uses r. What it declares counts without a compute that does it:
// where that has the address from, a ConfigMap for example, can't always be seen.
func (c *consumer) uses(r promotedResource) []string {
	var uses []string
	name := r.object.GetName()
	if r.kind == c.kind && slices.Contains(c.services, name) {
		uses = append(uses, redact.Sprintf("%s uses %s %s by its %s", c.who, r.kind, name, c.by))
	}
	for i := range c.computes {
		if where := refersFromOutside(&c.computes[i], r); where != "" {
			uses = append(uses, redact.Sprintf("ChoCompute %s of %s uses %s %s in its %s", c.computes[i].Name, c.who, r.kind, name, where))
		}
	}
	return uses
}

// consumers returns the domains of this and of other applications that may use the domain
// of the promotion, by what is in force. A link that nobody approved, or that was approved for another
// application of that name, doesn't count: otherwise anybody could stop its promotions with one. An isolated consumer does, it comes back. A store is
// used only by who comes on the port of its kind, and in a restricted domain by no other domain.
func (r *ChoPromotionRequestReconciler) consumers(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, target client.Client) ([]consumer, error) {
	app, neighbours, err := r.applicationOf(ctx, pr)
	if app == nil || err != nil {
		return nil, err
	}
	app = opening.InForce(app)
	var consumers []consumer
	add := func(application, domain string, c consumer) error {
		production, err := productionOf(ctx, target, pr.Namespace, application, domain)
		c.computes = production.computes()
		if compiler.IsRestricted(app, pr.Spec.Domain) {
			c.kind = ""
		}
		consumers = append(consumers, c)
		return err
	}
	paths, _ := compiler.ResolvePaths(app, compiler.Undiscovered)
	for _, path := range paths {
		if path.Supplier != pr.Spec.Domain || path.Consumer == pr.Spec.Domain {
			continue
		}
		if err := add(app.Name, path.Consumer, consumer{who: "domain " + path.Consumer, by: "consumes", services: path.Services, kind: path.Kind}); err != nil {
			return nil, err
		}
	}
	at := slices.IndexFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == pr.Spec.Domain })
	if at < 0 || app.Spec.Domains[at].Supplies == nil {
		return consumers, nil
	}
	for _, name := range slices.Sorted(maps.Keys(neighbours)) {
		other := neighbours[name]
		if !other.DeletionTimestamp.IsZero() {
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
				c := consumer{who: fmt.Sprintf("domain %s of application %s", domain, other.Name), by: "link " + link.Name}
				if paths, _ := compiler.LinkPaths(other, link, app, compiler.Undiscovered); len(paths) > 0 { // One for each program, to the same.
					c.services, c.kind = paths[0].Services, paths[0].Kind
				}
				if err := add(other.Name, domain, c); err != nil {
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

// removedNames says which computes the application names for a way into another domain and the
// promotion removes. The name would stay, for whatever gets it next.
func removedNames(app *choristerv1alpha1.ChoApplication, pr *choristerv1alpha1.ChoPromotionRequest) []string {
	var uses []string
	check := func(computes []string, where string) {
		for _, name := range computes {
			if pr.Status.Content.WillRemove("ChoCompute", name) {
				uses = append(uses, redact.Sprintf("%s of domain %s names ChoCompute %s, and this promotion removes that", where, pr.Spec.Domain, name))
			}
		}
	}
	for _, domain := range app.Spec.Domains {
		if domain.Name != pr.Spec.Domain {
			continue
		}
		for _, consume := range domain.Consumes {
			check(consume.Computes, fmt.Sprintf("consumes %q", consume.Domain))
		}
	}
	for _, link := range app.Spec.Links {
		if slices.Contains(link.Consumers, pr.Spec.Domain) {
			check(link.Computes, fmt.Sprintf("link %q", link.Name))
		}
	}
	return uses
}

// way is one service in another domain that a program of the domain of a promotion may use.
type way struct {
	path     compiler.Path
	supplier string
	service  string
}

func (w way) String() string {
	return redact.Sprintf("may reach %s in domain %s, port %d: %s", w.service, w.supplier, w.path.Port, w.path.Who(w.path.Consumer))
}

// shownIn tells whether what an approver saw covers the way: for the compute, or for its whole domain.
func (w way) shownIn(ways []string) bool {
	whole := w
	whole.path.Compute = ""
	return slices.Contains(ways, w.String()) || slices.Contains(ways, whole.String())
}

// applicationOf returns the application of a promotion as somebody wrote it, and the others in its namespace
// with what counts of them, by name. It returns nothing if it isn't there: the promotion fails for that later on.
func (r *ChoPromotionRequestReconciler) applicationOf(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) (*choristerv1alpha1.ChoApplication, map[string]*choristerv1alpha1.ChoApplication, error) {
	app := &choristerv1alpha1.ChoApplication{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); err != nil {
		return nil, nil, client.IgnoreNotFound(err)
	}
	neighbours, err := neighboursOf(ctx, r.Client, app)
	return app, neighbours, err
}

// ways returns what the programs of the domain of a promotion may reach in other domains, as
// far as both sides declare it. A link names no services, so what each one in production is decides
// on which port it can be reached.
func (r *ChoPromotionRequestReconciler) ways(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) ([]way, error) {
	app, neighbours, err := r.applicationOf(ctx, pr)
	if app == nil || err != nil {
		return nil, err
	}
	app = opening.InForce(app)
	databases, err := compiler.ReadDatabases(ctx, r.Client)
	if err != nil {
		return nil, err
	}
	databases = databases.WhatMayCome()
	var ways []way
	add := func(paths []compiler.Path, supplier string) {
		for _, path := range paths {
			for _, service := range path.Services {
				path.Consumer = pr.Spec.Domain
				ways = append(ways, way{path, supplier, service})
			}
		}
	}
	paths, _ := compiler.ResolvePaths(app, databases)
	for _, path := range paths {
		if path.Consumer == pr.Spec.Domain {
			add([]compiler.Path{path}, path.Supplier)
		}
	}
	for _, link := range app.Spec.Links {
		if target := neighbours[link.Target]; target != nil && slices.Contains(link.Consumers, pr.Spec.Domain) && agreed(target, link.TargetDomain, app.Name, pr.Spec.Domain) {
			paths, _ := compiler.LinkPaths(app, link, target, databases)
			add(paths, link.TargetDomain+" of application "+target.Name)
		}
	}
	return ways, nil
}

// startsToUse says which of the computes in content use something archived in another domain
// that has an open path to it. Those in there, which is production now, that use it
// already don't count: that would stop every later promotion of this domain. It also has what
// removedNames says.
func (r *ChoPromotionRequestReconciler) startsToUse(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, target client.Client, content, there promotionContent) ([]string, error) {
	app, neighbours, err := r.applicationOf(ctx, pr)
	if app == nil || err != nil {
		return nil, err
	}
	// A name that waits for approval stays in the spec too, so all that is declared counts for this.
	uses := removedNames(app, pr)
	app = opening.InForce(app)
	type place struct{ application, domain, words string }
	var suppliers []place
	paths, _ := compiler.ResolvePaths(app, compiler.Undiscovered)
	for _, path := range paths {
		if path.Consumer == pr.Spec.Domain && path.Supplier != pr.Spec.Domain {
			suppliers = append(suppliers, place{app.Name, path.Supplier, "domain " + path.Supplier})
		}
	}
	for _, link := range app.Spec.Links {
		if other := neighbours[link.Target]; other != nil && slices.Contains(link.Consumers, pr.Spec.Domain) && agreed(other, link.TargetDomain, app.Name, pr.Spec.Domain) {
			suppliers = append(suppliers, place{other.Name, link.TargetDomain, fmt.Sprintf("domain %s of application %s", link.TargetDomain, other.Name)})
		}
	}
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
				uses = append(uses, redact.Sprintf("ChoCompute %s uses %s %s of %s in its %s, and that is archived until a promotion of that domain brings it back",
					compute.Name, r.kind, r.object.GetName(), supplier.words, where))
			}
		}
	}
	slices.Sort(uses)
	return slices.Compact(uses), nil
}
