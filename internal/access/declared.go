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
package access

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

// declaration is traffic that a spec asks for. It is read from the spec and not from the
// policies that chorister makes of it, so that a mistake in those shows.
type declaration struct {
	from, to peer
	ports    []portRange // nil means everything
	only     []string    // the only requests, nil means any
	by       string
	// suspended says why the path has to be closed all the same.
	suspended string
	// waits says that chorister keeps the path closed until the database knows the login of the consumer.
	waits bool
	// unrecorded says that chorister keeps the path closed until the audit log has what declares it.
	unrecorded bool
}

func (d *declaration) matches(from, to *party) bool {
	return d.from.matches(from) == yes && d.to.matches(to) == yes
}

func pods(namespace string, services ...string) peer {
	s := &selector{}
	s.add(namespaceLabel, metav1.LabelSelectorOpIn, namespace)
	if len(services) > 0 {
		s.add("app", metav1.LabelSelectorOpIn, services...)
	}
	return peer{selector: s}
}

func port(protocol string, number int) portRange {
	return portRange{protocol: protocol, first: number, last: number}
}

// ownNamespaces returns the namespaces of the domains and sandboxes of the application,
// each with its domain, and what is missing.
func ownNamespaces(in *Input) (mine map[string]string, missing []string) {
	owners := owners(in)
	mine = map[string]string{}
	add := func(claim ownership.Claim, what, domain string) {
		if owners[claim.Namespace] == claim.Owner {
			mine[claim.Namespace] = domain
			return
		}
		missing = append(missing, fmt.Sprintf("%s has no namespace %s in this cluster that belongs to it", what, claim.Namespace))
	}
	for _, domain := range in.App.Spec.Domains {
		add(ownership.ForDomain(in.App, domain.Name), "domain "+domain.Name, domain.Name)
	}
	for name := range in.App.Status.DomainNamespaces {
		if claim := ownership.ForDomain(in.App, name); left(in.App, claim.Namespace, name) && owners[claim.Namespace] == claim.Owner {
			mine[claim.Namespace] = name
		}
	}
	for i := range in.Sandboxes {
		s := &in.Sandboxes[i]
		if s.Spec.Application == in.App.Name && s.Namespace == in.App.Namespace {
			add(ownership.ForSandbox(s), "sandbox "+s.Name, s.Spec.Domain)
		}
	}
	return mine, missing
}

// left says whether a namespace is that of a domain that was taken out of the application. It goes
// after a last backup of its databases. Until then what these need to run is declared, and so are the ways within
// the domain and the lookups of names, for which chorister leaves its policies there.
func left(app *choristerv1alpha1.ChoApplication, namespace, domain string) bool {
	return namespace == app.Name+"-"+domain && !slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain })
}

func owners(in *Input) ownership.Owners {
	owners := ownership.Owners{}
	for i := range in.Namespaces {
		if owner := in.Namespaces[i].Annotations[ownership.Annotation]; owner != "" {
			owners[in.Namespaces[i].Name] = owner
		}
	}
	return owners
}

// withoutIsolation returns what an application would declare if no domain were isolated.
func withoutIsolation(app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication {
	app = app.DeepCopy()
	for key := range app.Annotations {
		if strings.HasPrefix(key, choristerv1alpha1.IsolateAnnotationPrefix) {
			delete(app.Annotations, key)
		}
	}
	return app
}

func isolated(app *choristerv1alpha1.ChoApplication, domains ...string) string {
	for _, domain := range domains {
		if app.IsIsolated(domain) {
			return fmt.Sprintf("domain %s of application %s is isolated", domain, app.Name)
		}
	}
	return ""
}

func requests(app *choristerv1alpha1.ChoApplication, domain string) []string {
	if compiler.IsRestricted(app, domain) {
		return []string{anyRequest}
	}
	return nil
}

// offered returns the pods that a path leads to and their port, and what they are if they hold data.
func offered(app *choristerv1alpha1.ChoApplication, p compiler.Path) (to peer, number portRange, what string) {
	namespace := app.Name + "-" + p.Supplier
	if p.Kind != "" {
		what = fmt.Sprintf(": %s %s", p.Kind, redact.Join(p.Services, ", "))
	}
	if p.Kind != compiler.KindDatabase {
		return pods(namespace, p.Services...), port("TCP", p.Port), what
	}
	to = pods(namespace, compiler.DatabasePods[0])
	var clusters []string
	for _, service := range p.Services {
		clusters = append(clusters, p.Supplier+"-"+service)
	}
	to.selector.add(compiler.LabelCluster, metav1.LabelSelectorOpIn, clusters...)
	return to, port("TCP", compiler.DatabasePodPort), fmt.Sprintf("%s, port %d of its Service", what, p.Port)
}

// turn is a path, or the part of it that waits: chorister keeps that closed until the databases know the login.
type turn struct {
	compiler.Path
	waits bool
}

func inTurn(in *Input, p compiler.Path, supplier *choristerv1alpha1.ChoApplication, consumer compiler.Login) (turns []turn) {
	open, waits := in.Databases.Admitted(p, supplier, consumer)
	if len(waits) == 0 || len(open.Services) > 0 {
		turns = append(turns, turn{Path: open})
	}
	if p.Services = waits; len(waits) > 0 {
		turns = append(turns, turn{p, true})
	}
	return turns
}

// computesOf returns the one compute that a path is for, or none if it is for its whole domain.
func computesOf(p compiler.Path) []string {
	if p.Compute == "" {
		return nil
	}
	return []string{p.Compute}
}

// logins says as whom a consumer gets into the databases of a path, and what it may do there.
func logins(in *Input, supplier string, p compiler.Path, consumer compiler.Login) (says string) {
	if p.Kind != compiler.KindDatabase {
		return ""
	}
	for _, name := range p.Services {
		if login := in.Databases.LoginTo(supplier, name, consumer.User()); login != nil && login.Secret != "" {
			says += redact.Sprintf(", login %s to %s (%s)", login.User, name, login.Access)
		}
	}
	return says
}

// declarations returns everything that applies to the namespaces of the application, and
// what doesn't count because it isn't agreed or isn't valid.
func declarations(in *Input, mine map[string]string) (declared []declaration, notAgreed []string) {
	app := in.App
	production := func(domain string) bool { return mine[app.Name+"-"+domain] != "" }

	lookups := map[string][]string{}
	for _, name := range sortedKeys(mine) {
		what := "same domain"
		if strings.Contains(owners(in)[name], "ChoSandbox/") {
			what = "same sandbox"
		}
		declared = append(declared, declaration{from: pods(name), to: pods(name), by: what})
		lookups[name] = []string{lookupOf("*." + in.DNS.ClusterDomain)}
	}

	paths, problems := compiler.ResolvePaths(app, in.Databases)
	notAgreed = append(notAgreed, problems...)
	for _, p := range paths {
		if !production(p.Consumer) || !production(p.Supplier) {
			continue
		}
		login := compiler.Login{Application: app.Name, Domain: p.Consumer}
		for _, t := range inTurn(in, p, app, login) {
			p := t.Path
			to, number, what := offered(app, p)
			declared = append(declared, declaration{waits: t.waits,
				from: pods(app.Name+"-"+p.Consumer, computesOf(p)...), to: to,
				ports: []portRange{number}, only: requests(app, p.Supplier), suspended: isolated(app, p.Consumer, p.Supplier),
				by: redact.Sprintf("consumes of %s, supplies of domain %s%s%s", p.Who(p.Consumer), p.Supplier, what,
					logins(in, app.Name+"-"+p.Supplier, p, login)),
			})
		}
	}

	links, problems := declaredLinks(in)
	declared, notAgreed = append(declared, links...), append(notAgreed, problems...)

	for _, namespace := range sortedKeys(mine) { // Also of domains that were taken out, as long as a compute runs there.
		domain := mine[namespace]
		if namespace != app.Name+"-"+domain {
			continue
		}
		for _, compute := range in.Metrics.Of(app, domain) {
			metrics := compute.Spec.Metrics
			declared = append(declared, declaration{
				from: pods(in.Metrics.Collector, compiler.CollectorApp), to: pods(compute.Namespace, compute.Name),
				ports:     []portRange{port("TCP", int(metrics.Port))},
				only:      []string{anyRequest + " with " + describe("http", map[string]any{"method": "GET", "path": regexp.QuoteMeta(metrics.Path)})},
				suspended: isolated(app, domain),
				by:        fmt.Sprintf("metrics of ChoCompute %s/%s", compute.Namespace, compute.Name),
			})
		}
	}

	places := ownership.PlacesOf(in.Namespaces)
	for _, component := range in.Components {
		if mine[component.GetNamespace()] != "" && !places.Have(component) {
			notAgreed = append(notAgreed, fmt.Sprintf("%s %s/%s names another application or domain than that of its namespace, so chorister runs nothing because of it",
				reflect.TypeOf(component).Elem().Name(), component.GetNamespace(), component.GetName()))
		}
	}
	for i := range in.Networks {
		network := &in.Networks[i]
		name := fmt.Sprintf("ChoNetwork %s/%s", network.Namespace, network.Name)
		if mine[network.Namespace] == "" || left(app, network.Namespace, mine[network.Namespace]) {
			continue
		}
		if network.Spec.Application != app.Name || network.Spec.Domain != mine[network.Namespace] {
			notAgreed = append(notAgreed, name+" is in the namespace of another application or domain than it says")
			continue
		}
		app := app
		if in.wants != nil && network.Namespace != app.Name+"-"+network.Spec.Domain {
			app = in.wants
		}
		suspended := ""
		if compiler.SandboxOf(network) == "" { // An isolation closes nothing in a sandbox.
			suspended = isolated(app, network.Spec.Domain)
		}
		objects, problems := validation.CompileNetwork(network, withoutIsolation(app), in.DNS, in.Networks...)
		notAgreed = append(notAgreed, problems...)
		for _, object := range objects {
			if object.GetKind() == kindCiliumPolicy && network.Spec.Ingress != nil && object.GetName() == network.Name+"-ingress" {
				declared = append(declared, declaration{from: peer{entity: "ingress"}, to: pods(network.Namespace, network.Name),
					ports: []portRange{port("TCP", network.Spec.Ingress.Port)}, by: name + " ingress", suspended: suspended,
					unrecorded: waitsForLog(app, network, publishes(network, in.Networks)...)})
			}
		}
		if network.Spec.Egress == nil || app.Spec.Policy.Network == nil || app.Spec.Policy.Network.Egress == nil {
			continue
		}
		for _, target := range app.Spec.Policy.Network.Egress.Allowlist {
			if !slices.Contains(network.Spec.Egress.Allowlist, target.Host) {
				continue
			}
			from := pods(network.Namespace)
			from.selector.add(ownership.LabelApplication, metav1.LabelSelectorOpIn, app.Name)
			from.selector.add(ownership.LabelDomain, metav1.LabelSelectorOpIn, network.Spec.Domain)
			declared = append(declared, declaration{from: from, to: peer{host: target.Host}, ports: []portRange{port("TCP", target.Port)},
				by: name + " egress, allowlist of the application", suspended: suspended, unrecorded: waitsForLog(app, network, compiler.EgressPath(network, target))})
			lookups[network.Namespace] = addOnce(lookups[network.Namespace], lookupOf(target.Host))
		}
	}

	for _, name := range sortedKeys(mine) {
		suspended := ""
		if name == app.Name+"-"+mine[name] {
			suspended = isolated(app, mine[name])
		}
		for _, server := range in.DNS.Servers {
			to := pods(server.Namespace)
			for _, key := range sortedKeys(server.PodLabels) {
				to.selector.add(key, metav1.LabelSelectorOpIn, server.PodLabels[key])
			}
			declared = append(declared, declaration{from: pods(name), to: to, ports: []portRange{port("UDP", int(server.Port)), port("TCP", int(server.Port))},
				only: lookups[name], by: "dns", suspended: suspended})
		}
		if accounts := in.Databases.AccountsIn(name); len(accounts) > 0 {
			from := pods(name, compiler.DatabasePods...)
			from.selector.add(serviceAccountLabel, metav1.LabelSelectorOpIn, accounts...)
			declared = append(declared, declaration{from: from, to: peer{entity: "kube-apiserver"}, ports: []portRange{port("TCP", in.Databases.APIPort)},
				by: "ChoDatabase, which needs the API server to run", suspended: suspended})
			if bucket := in.Databases.Bucket; bucket != nil && name == app.Name+"-"+mine[name] {
				declared = append(declared, toBucket(in, name, accounts, bucket, lookups[name], suspended)...)
			}
		}
	}
	restored := map[string]bool{}
	for _, a := range append(slices.Clone(in.Applications), *app) {
		for _, domain := range a.Spec.Domains {
			if a.Namespace == app.Namespace && waitsToOpen(&a, domain.Name) {
				restored[a.Name+"-"+domain.Name] = true
			}
		}
	}
	for i := range declared {
		// An isolation closes nothing within the domain.
		if d := &declared[i]; d.from.namespace() != d.to.namespace() && (restored[d.from.namespace()] || restored[d.to.namespace()]) {
			d.unrecorded = true
		}
	}
	return declared, notAgreed
}

// namespace returns the only one that the pods can be in, or nothing.
func (p peer) namespace() string {
	if p.selector != nil {
		for _, r := range p.selector.terms {
			if r.key == namespaceLabel && r.operator == metav1.LabelSelectorOpIn && len(r.values) == 1 {
				return r.values[0]
			}
		}
	}
	return ""
}

func publishes(network *choristerv1alpha1.ChoNetwork, beside []choristerv1alpha1.ChoNetwork) (paths []string) {
	own, _ := compiler.OwnPaths(network, beside)
	for _, path := range compiler.PublicPaths(own.Spec.Ingress) {
		paths = append(paths, compiler.IngressPath(network, path))
	}
	return paths
}

// waitsForLog says that chorister itself keeps these paths of a ChoNetwork closed for now: it opens none before the audit
// log has it, and closes all when somebody deletes the object. One that was on record is open also while the log is away, whatever
// somebody edits next to it. And what changed although nobody edited it waits for a person and not for the log.
func waitsForLog(app *choristerv1alpha1.ChoApplication, network *choristerv1alpha1.ChoNetwork, paths ...string) bool {
	if !network.DeletionTimestamp.IsZero() {
		return true
	}
	audited := network.Status.Audited
	if audited != nil {
		if len(audited.Unedited) > 0 || slices.ContainsFunc(audited.Facts, func(fact string) bool {
			path, open := strings.CutPrefix(fact, compiler.OpenFact)
			return open && slices.Contains(paths, path)
		}) {
			return false
		}
	}
	if app.IsIsolated(network.Spec.Domain) && app.Status.Audited != nil && !slices.Contains(app.Status.Audited.Facts, network.Spec.Domain) {
		return true // The isolation itself isn't on record yet, and a sandbox opens nothing new before that.
	}
	return !audited.Covers(network.Generation) || waitsToOpen(app, network.Spec.Domain) ||
		(app.Status.Audited == nil || len(app.Status.Audited.Unedited) == 0) && !app.Status.Audited.Covers(app.Generation)
}

// waitsToOpen says that somebody ended the isolation of a domain, and that the audit log doesn't have that yet. chorister
// keeps the domain closed until then.
func waitsToOpen(app *choristerv1alpha1.ChoApplication, domain string) bool {
	audited := app.Status.Audited
	if audited == nil || app.IsIsolated(domain) {
		return false
	}
	return slices.Contains(audited.Facts, domain) || slices.ContainsFunc(edits.Of(app), func(e edits.Edit) bool {
		return e.Seq > audited.Edits && (e.What == edits.Isolated+domain || e.What == edits.Restored+domain)
	})
}

// toBucket returns the way of the databases in a domain to the bucket for their backups. If that is
// outside the cluster, they may also look up its name, next to what the domain may anyway.
func toBucket(in *Input, namespace string, accounts []string, bucket *compiler.BucketAddress, lookups []string, suspended string) []declaration {
	from := pods(namespace, compiler.DatabasePods[0])
	from.selector.add(serviceAccountLabel, metav1.LabelSelectorOpIn, accounts...)
	way := declaration{from: from, to: peer{host: bucket.Host}, ports: []portRange{port("TCP", bucket.Port)},
		by: "databaseBackups of the ChoCluster", suspended: suspended}
	if bucket.Service != "" {
		way.to = pods(bucket.Namespace)
		for _, key := range sortedKeys(bucket.Pods) {
			way.to.selector.add(key, metav1.LabelSelectorOpIn, bucket.Pods[key])
		}
		return []declaration{way}
	}
	ways := []declaration{way}
	for _, server := range in.DNS.Servers {
		to := pods(server.Namespace)
		for _, key := range sortedKeys(server.PodLabels) {
			to.selector.add(key, metav1.LabelSelectorOpIn, server.PodLabels[key])
		}
		ways = append(ways, declaration{from: from, to: to, ports: []portRange{port("UDP", int(server.Port)), port("TCP", int(server.Port))},
			only: append(slices.Clone(lookups), lookupOf(bucket.Host)), by: "dns", suspended: suspended})
	}
	return ways
}

// declaredLinks returns the links from and to the application that both sides agree to.
func declaredLinks(in *Input) (declared []declaration, notAgreed []string) {
	owners := owners(in)
	add := func(app, target *choristerv1alpha1.ChoApplication, link choristerv1alpha1.LinkSpec) {
		var open *choristerv1alpha1.ChoApplication
		if target != nil {
			open = withoutIsolation(target)
		}
		for _, consumer := range link.Consumers {
			if problem := compiler.LinkProblem(withoutIsolation(app), link, consumer, open, owners, in.Databases); problem != "" {
				notAgreed = append(notAgreed, redact.Sprintf("link %s of application %s, for domain %s: %s", link.Name, app.Name, consumer, problem))
				continue
			}
			suspended := isolated(app, consumer)
			if suspended == "" {
				suspended = isolated(target, link.TargetDomain)
			}
			paths, closed := compiler.LinkPaths(app, link, target, in.Databases)
			for _, problem := range closed {
				notAgreed = append(notAgreed, redact.Sprintf("link %s of application %s, for domain %s: %s", link.Name, app.Name, consumer, problem))
			}
			login := compiler.Login{Application: app.Name, Domain: consumer}
			for _, p := range paths {
				for _, t := range inTurn(in, p, target, login) {
					p := t.Path
					to, number, what := offered(target, p)
					declared = append(declared, declaration{waits: t.waits,
						from: pods(app.Name+"-"+consumer, computesOf(p)...), to: to,
						ports: []portRange{number}, only: requests(target, link.TargetDomain), suspended: suspended,
						by: redact.Sprintf("link %s of application %s for %s, supplies of domain %s of application %s%s%s", link.Name, app.Name, p.Who(consumer), link.TargetDomain, target.Name, what,
							logins(in, target.Name+"-"+link.TargetDomain, p, login)),
					})
				}
			}
		}
	}
	others := map[string]*choristerv1alpha1.ChoApplication{}
	for i := range in.Applications {
		if other := &in.Applications[i]; other.Namespace == in.App.Namespace && other.Name != in.App.Name {
			others[other.Name] = other
		}
	}
	for _, link := range in.App.Spec.Links {
		add(in.App, others[link.Target], link)
	}
	for _, name := range sortedKeys(others) {
		for _, link := range others[name].Spec.Links {
			if link.Target == in.App.Name {
				add(others[name], in.App, link)
			}
		}
	}
	return declared, notAgreed
}
