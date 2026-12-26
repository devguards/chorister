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

package compiler

import (
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"

	"github.com/chorister-dev/chorister/internal/redact"
)

// The kinds that hold data and that a domain can supply to others. They are stores here.
const (
	KindDatabase = "ChoDatabase"
	KindCache    = "ChoCache"
	KindQueue    = "ChoQueue"
)

// storePorts are the ports for clients, which consumers declare. The others of a store are never
// opened: 5433 goes past the pooler of a database, 6222 and 8222 are between the servers of a
// queue and for its monitoring.
var storePorts = map[int]string{5432: KindDatabase, 6379: KindCache, 4222: KindQueue}

// DatabasePodPort is where the pods of a database take what comes to port 5432 of its Service:
// the pooler listens there. Policies see the port of the pod. Port 5432 of the pod is
// PostgreSQL itself, which the Service offers as 5433.
const DatabasePodPort = 6432

// LabelCluster is where StackGres writes the name of the SGCluster on its pods.
const LabelCluster = "stackgres.io/cluster-name"

// Undiscovered stands for what there is where nobody looked. A store may then be what its port
// says. That is for the checks of a spec alone: a database can come later than the
// application that supplies it.
var Undiscovered = Databases{notRead: true}

// WhatMayCome is d for somebody who agrees to ways before everything is there: what is missing or
// archived counts, because it can come. What is there is what it is, so a cache isn't offered on the
// port of a compute.
func (d Databases) WhatMayCome() Databases {
	d.mayCome = true
	return d
}

// offer says what service, which domain supplies, is for somebody who asks for it on port: the
// kind of a store, or "" for anything else. A store always has the port of its kind, and what is
// in supplies.port is for the others: so a domain can supply an API and its database.
//
// problem explains what stays closed. It follows on the name of the domain. With otherPort, the
// service is supplied, but not on this port.
func (d Databases) offer(application string, domain *choristerv1alpha1.DomainSpec, service string, port int) (kind, problem string, otherPort bool) {
	wanted, supplied := storePorts[port], port == domain.Supplies.Port
	wrongPort := fmt.Sprintf("on port %d but %q supplies on port %d", port, domain.Name, domain.Supplies.Port)
	if d.notRead {
		if supplied || wanted != "" {
			return wanted, "", false
		}
		return "", wrongPort, true
	}
	namespace := application + "-" + domain.Name
	compute, other, ownPort := false, "", 0
	for i := range d.Computes {
		compute = compute || d.Computes[i].Namespace == namespace && d.Computes[i].Name == service
	}
	for _, store := range d.stores(namespace) {
		name := fmt.Sprintf("service %q, which is a %s", service, store.kind)
		switch {
		case store.name != service:
		case store.kind != wanted:
			other, ownPort = name, store.port
		case store.gone != "" && !d.mayCome:
			return wanted, fmt.Sprintf("%s that %s, so it stays closed", name, store.gone), false
		case domain.Sensitivity == "restricted":
			return wanted, name + " that stays closed: " + notHTTP, false
		default:
			return wanted, "", false
		}
	}
	switch {
	case supplied && (compute || other == "" && wanted == ""):
		return "", "", false
	case other != "" && !compute:
		return "", fmt.Sprintf("%s, on port %d: that kind is supplied on port %d only", other, port, ownPort), true
	case wanted != "" && !compute && d.mayCome && domain.Sensitivity != "restricted":
		return wanted, "", false
	case wanted != "" && !compute:
		return wanted, fmt.Sprintf("service %q on port %d, but domain %q has nothing of that name now", service, port, domain.Name), false
	}
	return "", wrongPort, true
}

// WrongPorts says which consumes of app can't open as they are, because what they name is there and has
// another port. ResolvePaths says that too, among what changes by itself once more is there.
func WrongPorts(app *choristerv1alpha1.ChoApplication, databases Databases) []string {
	var problems []string
	in, supplied, suppliers := databases.byNamespace(), suppliedBy(app), map[string]*choristerv1alpha1.DomainSpec{}
	for i := range app.Spec.Domains {
		if d := &app.Spec.Domains[i]; d.Supplies != nil && suppliers[d.Name] == nil {
			suppliers[d.Name] = d
		}
	}
	for _, domain := range app.Spec.Domains {
		for _, consume := range domain.Consumes {
			supplier := suppliers[consume.Domain]
			if supplier == nil {
				continue
			}
			there := in(app.Name + "-" + supplier.Name)
			for _, service := range consume.Services {
				if !supplied[place{supplier.Name, service}] {
					continue
				}
				if _, problem, otherPort := there.offer(app.Name, supplier, service, consume.Port); otherPort {
					problems = append(problems, fmt.Sprintf("domain %q consumes %q %s", domain.Name, consume.Domain, problem))
				}
			}
		}
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

// WrongSupplies says what app supplies on a port that it doesn't have. wrong are the computes that are there on
// another one: a way to them opens, and nothing answers. Of no use is a port for data alone, because that has its
// own: nobody gets it on that port, and consumers are told so.
func WrongSupplies(app *choristerv1alpha1.ChoApplication, databases Databases) (wrong, ofNoUse []string) {
	in := databases.byNamespace()
	for _, domain := range app.Spec.Domains {
		if domain.Supplies == nil {
			continue
		}
		namespace, port := app.Name+"-"+domain.Name, domain.Supplies.Port
		databases := in(namespace)
		stores := databases.stores(namespace)
		var data []string
		services := suppliedServices(domain.Supplies)
		for _, service := range services {
			there, fits, on := false, false, "has none and so no Service"
			for i := range databases.Computes {
				compute := &databases.Computes[i]
				if compute.Namespace != namespace || compute.Name != service {
					continue
				}
				there = true
				if compute.Spec.Port != nil {
					fits = fits || int(*compute.Spec.Port) == port
					on = fmt.Sprintf("has port %d", *compute.Spec.Port)
				}
			}
			i := slices.IndexFunc(stores, func(s store) bool { return s.name == service })
			switch {
			case there && !fits:
				wrong = append(wrong, fmt.Sprintf("domain %q supplies %q on port %d (supplies.port), where nothing answers: this ChoCompute %s", domain.Name, service, port, on))
			case !there && i >= 0 && stores[i].port != port:
				data = append(data, fmt.Sprintf("%q is a %s, always on port %d", service, stores[i].kind, stores[i].port))
			}
		}
		if len(data) > 0 && len(data) == len(services) {
			ofNoUse = append(ofNoUse, fmt.Sprintf("domain %q supplies nothing on port %d (supplies.port): %s", domain.Name, port, redact.Join(data, ", ")))
		}
	}
	return wrong, ofNoUse
}

// WrongLinkPort says on which ports the domain that link of app leads to supplies what it has, if nothing of that is
// on the port of the link, or returns "". Whoever writes a link hears this at once, so it names nothing of target
// that doesn't name app as a consumer: anybody could ask what is in there.
func WrongLinkPort(app *choristerv1alpha1.ChoApplication, link choristerv1alpha1.LinkSpec, target *choristerv1alpha1.ChoApplication, databases Databases) string {
	i := slices.IndexFunc(target.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == link.TargetDomain && d.Supplies != nil })
	if i < 0 {
		return ""
	}
	domain := &target.Spec.Domains[i]
	databases = databases.byNamespace()(target.Name + "-" + domain.Name)
	stores := databases.stores(target.Name + "-" + domain.Name)
	var others []string
	for _, service := range suppliedServices(domain.Supplies) {
		if _, _, otherPort := databases.offer(target.Name, domain, service, link.Port); !otherPort {
			return ""
		}
		at := fmt.Sprintf("on port %d", domain.Supplies.Port)
		if j := slices.IndexFunc(stores, func(s store) bool { return s.name == service }); j >= 0 {
			at = fmt.Sprintf("%s %q on port %d", stores[j].kind, service, stores[j].port)
		}
		if !slices.Contains(others, at) {
			others = append(others, at)
		}
	}
	switch {
	case len(others) == 0:
		return ""
	case !slices.ContainsFunc(domain.Supplies.Consumers, func(c choristerv1alpha1.SupplyConsumer) bool { return c.Application == app.Name }):
		return fmt.Sprintf("nothing answers there on port %d", link.Port)
	}
	return fmt.Sprintf("it uses port %d but %q supplies %s", link.Port, domain.Name, redact.Join(others, " and "))
}

// byNamespace returns a function that has what of d is in a namespace. Whoever asks for many services needs it: each
// question to d goes through all that is in the cluster.
func (d Databases) byNamespace() func(namespace string) Databases {
	if d.notRead {
		return func(string) Databases { return d }
	}
	none := d
	none.List, none.Caches, none.Queues, none.Computes = nil, nil, nil, nil
	by := map[string]*Databases{}
	in := func(object client.Object) *Databases {
		if by[object.GetNamespace()] == nil {
			one := none
			by[object.GetNamespace()] = &one
		}
		return by[object.GetNamespace()]
	}
	for i := range d.List {
		one := in(&d.List[i])
		one.List = append(one.List, d.List[i])
	}
	for i := range d.Caches {
		one := in(&d.Caches[i])
		one.Caches = append(one.Caches, d.Caches[i])
	}
	for i := range d.Queues {
		one := in(&d.Queues[i])
		one.Queues = append(one.Queues, d.Queues[i])
	}
	for i := range d.Computes {
		one := in(&d.Computes[i])
		one.Computes = append(one.Computes, d.Computes[i])
	}
	return func(namespace string) Databases {
		if one := by[namespace]; one != nil {
			return *one
		}
		return none
	}
}

// WithSandboxes is d for somebody who asks what a name will be: what isn't in production of its domain, but in a
// sandbox of it, counts as if a promotion had brought it already.
func (d Databases) WithSandboxes() Databases {
	d.List, d.Caches = slices.Clone(d.List), slices.Clone(d.Caches)
	d.Queues, d.Computes = slices.Clone(d.Queues), slices.Clone(d.Computes)
	all := make([]client.Object, 0, len(d.List)+len(d.Caches)+len(d.Queues)+len(d.Computes))
	for i := range d.List {
		all = append(all, &d.List[i])
	}
	for i := range d.Caches {
		all = append(all, &d.Caches[i])
	}
	for i := range d.Queues {
		all = append(all, &d.Queues[i])
	}
	for i := range d.Computes {
		all = append(all, &d.Computes[i])
	}
	there := map[client.ObjectKey]bool{}
	for _, object := range all {
		there[client.ObjectKeyFromObject(object)] = true
	}
	for _, object := range all {
		production, _, sandbox := strings.Cut(object.GetNamespace(), "-sandbox-")
		if sandbox && !there[client.ObjectKey{Namespace: production, Name: object.GetName()}] {
			object.SetNamespace(production)
		}
	}
	return d
}

// UnreachableSupplies names the stores that a restricted domain supplies: nobody can reach them,
// whoever consumes them. It also names the databases that have an access, but aren't supplied.
func UnreachableSupplies(app *choristerv1alpha1.ChoApplication, databases Databases) []string {
	var problems []string
	for _, domain := range app.Spec.Domains {
		if domain.Supplies == nil {
			continue
		}
		for _, database := range domain.Supplies.Databases {
			if !slices.Contains(domain.Supplies.Services, database.Name) {
				problems = append(problems, fmt.Sprintf("domain %q says which access others have to database %q, but doesn't supply it: add it to supplies.services", domain.Name, database.Name))
			}
		}
		if domain.Sensitivity != "restricted" {
			continue
		}
		for _, store := range databases.stores(app.Name + "-" + domain.Name) {
			if slices.Contains(domain.Supplies.Services, store.name) {
				problems = append(problems, fmt.Sprintf("domain %q supplies %q, which is a %s that stays closed: %s", domain.Name, store.name, store.kind, notHTTP))
			}
		}
	}
	return problems
}

const notHTTP = "other domains can speak only HTTP to a restricted domain, and it doesn't speak that"

// store is a ChoDatabase, ChoCache or ChoQueue.
type store struct {
	kind, name string
	port       int
	// gone says why nobody may reach it any more.
	gone string
}

func (d Databases) stores(namespace string) []store {
	var stores []store
	add := func(port int, object client.Object, lifecycle string) {
		if object.GetNamespace() != namespace {
			return
		}
		s := store{kind: storePorts[port], name: object.GetName(), port: port}
		if !object.GetDeletionTimestamp().IsZero() {
			s.gone = "is being deleted"
		} else if lifecycle == "Archived" || lifecycle == "Deletable" {
			s.gone = "is archived"
		}
		stores = append(stores, s)
	}
	for i := range d.List {
		add(5432, &d.List[i], d.List[i].Status.Lifecycle)
	}
	for i := range d.Caches {
		add(6379, &d.Caches[i], d.Caches[i].Status.Lifecycle)
	}
	for i := range d.Queues {
		add(4222, &d.Queues[i], d.Queues[i].Status.Lifecycle)
	}
	// A list from the cache has no order.
	slices.SortStableFunc(stores, func(a, b store) int { return strings.Compare(a.name, b.name) })
	return stores
}

// policyName returns the name of a policy for the path. Those for stores begin with another word:
// a domain can supply a compute on the same port, and a name that ends in one could also belong to
// another domain. After the only "." comes the compute that the path is for, see WholeDomain.
func (p Path) policyName(name string) string {
	if p.Compute != "" {
		name += "." + p.Compute
	}
	if p.Kind == "" {
		return name
	}
	return strings.ToLower(strings.TrimPrefix(p.Kind, "Cho")) + "-" + name
}

// WholeDomain returns the name that a policy for one compute would have if it were for the whole
// domain, or "" if it isn't for one compute.
func WholeDomain(policy string) string {
	if name, _, one := strings.Cut(policy, "."); one {
		return name
	}
	return ""
}

// podPort is the port of the path on the pods.
func (p Path) podPort() int {
	if p.Kind == KindDatabase {
		return DatabasePodPort
	}
	return p.Port
}

// pods selects the pods of the path.
func (p Path) pods() *metav1.LabelSelector {
	if p.Kind != KindDatabase {
		return podsOf(p.Services)
	}
	clusters := make([]string, len(p.Services))
	for i, service := range p.Services {
		clusters[i] = p.Supplier + "-" + service // as StackGresName
	}
	// Without the first label it would be the pod that starts a backup too.
	return &metav1.LabelSelector{
		MatchLabels:      map[string]string{"app": DatabasePods[0]},
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: LabelCluster, Operator: metav1.LabelSelectorOpIn, Values: clusters}},
	}
}
