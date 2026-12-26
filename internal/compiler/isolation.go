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
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
)

// LabelNetpolType marks the policies that open a path, and says which kind.
const LabelNetpolType = "chorister.dev/netpol-type"

// Path is traffic between two domains of one application that both declared.
type Path struct {
	Consumer, Supplier string
	// Port is the one that both sides declare. For a store, the pods can have another one, see podPorts.
	Port int
	// Kind is ChoDatabase, ChoCache or ChoQueue if the services are that, and else empty.
	Kind string
	// Services are the names of what may be reached.
	Services []string
	// Compute is the one ChoCompute of the consumer that the path is for, or empty if it is for
	// everything in there. One path is for one, so that they don't get what only another one needs.
	Compute string
}

// Who names what the path is for, in the domain that consumes.
func (p Path) Who(domain string) string {
	if p.Compute == "" {
		return "all programs of domain " + domain
	}
	return fmt.Sprintf("ChoCompute %s of domain %s", p.Compute, domain)
}

// users returns the computes that a path is for: those of names that are in the domain, or one
// empty name for everything. problems has the others. The way of those stays closed: a pod gets
// in by its name alone, and nobody should get one ready that nothing has.
func (d Databases) users(application, domain string, names []string) (users, problems []string) {
	if len(names) == 0 {
		return []string{""}, nil
	}
	namespace := application + "-" + domain
	for _, name := range names {
		switch {
		case !validService(name):
			problems = append(problems, fmt.Sprintf("names ChoCompute %q, which is not a valid name", name))
		case !d.notRead && !d.mayCome && !slices.ContainsFunc(d.Computes, func(c choristerv1alpha1.ChoCompute) bool { return c.Namespace == namespace && c.Name == name }):
			problems = append(problems, fmt.Sprintf("names ChoCompute %q, which isn't in production of domain %q, so its way waits until a promotion brings it", name, domain))
		default:
			users = append(users, name)
		}
	}
	return users, problems
}

// ResolvePaths compares every consumes with the supplies it refers to. What both
// sides declare becomes a path. Everything else stays closed and is explained in
// problems, so one wrong line never closes the paths that are right. databases tells what
// the supplied names are, and whether it is there.
func ResolvePaths(app *choristerv1alpha1.ChoApplication, databases Databases) (paths []Path, problems []string) {
	type key struct {
		consumer, supplier string
		port               int
		kind, compute      string
	}
	places := map[key]int{}
	problems = resolve(app, databases, func(path Path, services []string) {
		at := key{path.Consumer, path.Supplier, path.Port, path.Kind, path.Compute}
		i, there := places[at]
		if !there {
			i, paths = len(paths), append(paths, path)
			places[at] = i
		}
		paths[i].Services = append(paths[i].Services, services...)
	})
	for i := range paths {
		slices.Sort(paths[i].Services)
		paths[i].Services = slices.Compact(paths[i].Services)
	}
	return paths, problems
}

// Problems returns only the problems of ResolvePaths. A webhook needs no more, and there is a path for each program that a
// consumes names, with all services: that can be a thousand times as much as the application says.
func Problems(app *choristerv1alpha1.ChoApplication, databases Databases) []string {
	return resolve(app, databases, nil)
}

// resolve calls open, if it isn't nil, for each path of each consumes. It takes about as long as the application is, and
// not the square of that: somebody who takes something back waits for it.
func resolve(app *choristerv1alpha1.ChoApplication, databases Databases, open func(path Path, services []string)) (problems []string) {
	in, supplied := databases.byNamespace(), suppliedBy(app)
	said := map[string]bool{}
	domains := make(map[string]*choristerv1alpha1.DomainSpec, len(app.Spec.Domains))
	for i := range app.Spec.Domains {
		name := app.Spec.Domains[i].Name
		if _, exists := domains[name]; exists {
			problems = append(problems, fmt.Sprintf("domain %q is declared more than once: merge the declarations into one", name))
			continue
		}
		domains[name] = &app.Spec.Domains[i]
	}

	for _, domain := range app.Spec.Domains {
		for _, consume := range domain.Consumes {
			prefix := fmt.Sprintf("domain %q consumes %q", domain.Name, consume.Domain)
			supplier, exists := domains[consume.Domain]
			switch {
			case !exists:
				problems = append(problems, fmt.Sprintf("%s but domain %q does not exist", prefix, consume.Domain))
				continue
			case supplier.Supplies == nil:
				problems = append(problems, fmt.Sprintf("%s but %q does not declare supplies", prefix, consume.Domain))
				continue
			case len(validation.IsValidPortNum(consume.Port)) > 0:
				problems = append(problems, fmt.Sprintf("%s on port %d, which is not between 1 and 65535", prefix, consume.Port))
				continue
			case len(consume.Services) == 0:
				problems = append(problems, fmt.Sprintf("%s without naming a service: add the services it needs to the consumes of %q", prefix, domain.Name))
				continue
			}

			users, unknown := in(app.Name+"-"+domain.Name).users(app.Name, domain.Name, consume.Computes)
			for _, problem := range unknown {
				problems = append(problems, fmt.Sprintf("%s on port %d and %s", prefix, consume.Port, problem))
			}
			there, services := in(app.Name+"-"+supplier.Name), map[string][]string{}
			var kinds []string
			for _, service := range consume.Services {
				switch kind, problem, _ := there.offer(app.Name, supplier, service, consume.Port); {
				case !validService(service):
					problems = append(problems, fmt.Sprintf("%s service %q, which is not a valid service name", prefix, service))
				case !supplied[place{supplier.Name, service}]:
					problems = append(problems, fmt.Sprintf("%s service %q, which %q does not supply: add %q to the supplies of %q or remove it from the consumes of %q",
						prefix, service, consume.Domain, service, consume.Domain, domain.Name))
				case problem != "":
					// Several services can have the same one.
					if problem = prefix + " " + problem; !said[problem] {
						said[problem], problems = true, append(problems, problem)
					}
				default:
					if services[kind] == nil {
						kinds = append(kinds, kind)
					}
					services[kind] = append(services[kind], service)
				}
			}
			for _, kind := range kinds {
				if open == nil {
					break
				}
				for _, user := range users {
					open(Path{Consumer: domain.Name, Supplier: consume.Domain, Port: consume.Port, Kind: kind, Compute: user}, services[kind])
				}
			}
		}
	}
	return problems
}

// place is a service of a domain.
type place struct{ domain, service string }

// suppliedBy returns what the domains of app supply. Of two with the same name, the first counts.
func suppliedBy(app *choristerv1alpha1.ChoApplication) map[place]bool {
	supplied, seen := map[place]bool{}, map[string]bool{}
	for _, domain := range app.Spec.Domains {
		if seen[domain.Name] || domain.Supplies == nil {
			seen[domain.Name] = true
			continue
		}
		seen[domain.Name] = true
		for _, service := range domain.Supplies.Services {
			supplied[place{domain.Name, service}] = true
		}
	}
	return supplied
}

// addService puts service into the one of paths that is like path, or adds that. Everything
// in one path shares one policy.
func addService(paths []Path, path Path, service string) []Path {
	i := slices.IndexFunc(paths, func(p Path) bool {
		return p.Consumer == path.Consumer && p.Supplier == path.Supplier && p.Port == path.Port && p.Kind == path.Kind && p.Compute == path.Compute
	})
	if i < 0 {
		paths = append(paths, path)
		i = len(paths) - 1
	}
	if at, found := slices.BinarySearch(paths[i].Services, service); !found {
		paths[i].Services = slices.Insert(paths[i].Services, at, service)
	}
	return paths
}

// OpenPaths returns the paths of ResolvePaths whose policies are written. One to a namespace that
// isn't the application's own (yet) stays closed, and so does one of an isolated domain.
func OpenPaths(app *choristerv1alpha1.ChoApplication, owners ownership.Owners, databases Databases) []Path {
	paths, _ := ResolvePaths(app, databases)
	return slices.DeleteFunc(paths, func(path Path) bool {
		return app.IsIsolated(path.Consumer) || app.IsIsolated(path.Supplier) ||
			!owners.HasDomain(app, path.Consumer) || !owners.HasDomain(app, path.Supplier)
	})
}

// CompileDomainPolicies returns every network policy the application puts in the
// namespace of one of its domains.
func CompileDomainPolicies(app *choristerv1alpha1.ChoApplication, domain string, owners ownership.Owners, dns choristerv1alpha1.DNSSpec, databases Databases) []client.Object {
	namespaceOf := func(domain string) string { return app.Name + "-" + domain }
	namespace := namespaceOf(domain)
	labels := func(kind string) map[string]string {
		return map[string]string{"chorister.dev/application": app.Name, LabelNetpolType: kind}
	}

	policies := []client.Object{
		CompileDefaultDeny(namespace, map[string]string{"chorister.dev/application": app.Name}),
		CompileAllowSameNamespace(namespace, map[string]string{"chorister.dev/application": app.Name}),
	}
	if app.IsIsolated(domain) {
		return append(policies, CompileIsolated(app, domain))
	}
	policies = append(policies, CompileAllowDNS(namespace, map[string]string{"chorister.dev/application": app.Name}, dns))
	policies = append(policies, CompileDatabaseAccess(namespace, map[string]string{"chorister.dev/application": app.Name}, databases, dns)...)
	for _, path := range OpenPaths(app, owners, databases) {
		if path.Consumer == domain {
			policies = append(policies, egressPolicy(namespace, fmt.Sprintf("allow-egress-to-%s-%d", path.Supplier, path.Port),
				labels("consumes-egress"), namespaceOf(path.Supplier), path))
		}
		if path.Supplier == domain {
			if path, _ = databases.Admitted(path, app, Login{Application: app.Name, Domain: path.Consumer}); len(path.Services) == 0 {
				continue
			}
			policies = append(policies, ingressPolicy(IsRestricted(app, domain), namespace, fmt.Sprintf("allow-ingress-from-%s-%d", path.Consumer, path.Port),
				labels("supplies-ingress"), namespaceOf(path.Consumer), path))
		}
	}
	return policies
}

// orWaits is for what target doesn't say as far as LinkProblem knows: it gets what is in force, and
// what somebody declared after that waits for approval.
func orWaits(target *choristerv1alpha1.ChoApplication) string {
	return fmt.Sprintf(". If it declares that already, somebody has to approve it: chorister requests --app %s", target.Name)
}

// LinkProblem tells why a link is closed for one of its consumers, or returns ""
// when both applications declare the same path. Both sides ask this function, each
// for the policy in its own namespace. target is nil when there is no such
// application. owners tells whether the namespaces are really theirs. A link that is open
// can still be closed to some of what is supplied, see LinkPaths.
func LinkProblem(app *choristerv1alpha1.ChoApplication, link choristerv1alpha1.LinkSpec, consumer string, target *choristerv1alpha1.ChoApplication, owners ownership.Owners, databases Databases) string {
	if !slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == consumer }) {
		return fmt.Sprintf("%q is not a domain of application %q", consumer, app.Name)
	}
	if link.Target == app.Name {
		return "the target is the application itself: use consumes for its own domains"
	}
	if len(link.Computes) > 0 && len(link.Consumers) != 1 {
		return "it names computes, but not one consumer that they are in: make a link for each consumer"
	}
	if link.Auth != nil {
		return "it declares auth, which chorister can't enforce yet: remove auth to open the link without it"
	}
	if target == nil {
		return fmt.Sprintf("there is no application %q in namespace %q", link.Target, app.Namespace)
	}
	if !app.DeletionTimestamp.IsZero() || !target.DeletionTimestamp.IsZero() {
		return "one of the applications is being deleted"
	}
	if app.IsIsolated(consumer) {
		return fmt.Sprintf("domain %q is isolated", consumer)
	}
	if target.IsIsolated(link.TargetDomain) {
		return fmt.Sprintf("domain %q of application %q is isolated", link.TargetDomain, target.Name)
	}
	i := slices.IndexFunc(target.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == link.TargetDomain })
	if i < 0 {
		return fmt.Sprintf("application %q has no domain %q", target.Name, link.TargetDomain)
	}
	supplies := target.Spec.Domains[i].Supplies
	switch {
	case supplies == nil:
		return fmt.Sprintf("domain %q of application %q does not declare supplies%s", link.TargetDomain, target.Name, orWaits(target))
	case !slices.Contains(supplies.Consumers, choristerv1alpha1.SupplyConsumer{Application: app.Name, Domain: consumer}):
		return fmt.Sprintf("application %q has not agreed: add {application: %s, domain: %s} to supplies.consumers of its domain %q%s",
			target.Name, app.Name, consumer, link.TargetDomain, orWaits(target))
	case len(validation.IsValidPortNum(link.Port)) > 0:
		return fmt.Sprintf("port %d is not between 1 and 65535", link.Port)
	case len(suppliedServices(supplies)) == 0:
		return fmt.Sprintf("domain %q of application %q supplies no service with a valid name", link.TargetDomain, target.Name)
	case !owners.HasDomain(app, consumer):
		return fmt.Sprintf("the namespace of domain %q does not belong to application %q", consumer, app.Name)
	case !owners.HasDomain(target, link.TargetDomain):
		return fmt.Sprintf("the namespace of domain %q does not belong to application %q", link.TargetDomain, target.Name)
	}
	switch paths, closed := LinkPaths(app, link, target, databases); {
	case len(paths) > 0:
		return ""
	case len(closed) > 0:
		return redact.Join(closed, ", ")
	}
	return cmp.Or(WrongLinkPort(app, link, target, databases), "nothing that is supplied there is on its port")
}

// LinkPaths returns what a link of app to a domain of target reaches on its port. A link names no
// services: it gets all that are supplied there. closed explains what can't be reached, and which
// computes can't reach it.
func LinkPaths(app *choristerv1alpha1.ChoApplication, link choristerv1alpha1.LinkSpec, target *choristerv1alpha1.ChoApplication, databases Databases) (paths []Path, closed []string) {
	domain, port := link.TargetDomain, link.Port
	i := slices.IndexFunc(target.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain })
	if i < 0 || target.Spec.Domains[i].Supplies == nil {
		return nil, nil
	}
	var users []string
	for _, consumer := range link.Consumers { // With names there is only one, see LinkProblem.
		users, closed = databases.users(app.Name, consumer, link.Computes)
	}
	for i, problem := range closed {
		closed[i] = "it " + problem
	}
	for _, service := range suppliedServices(target.Spec.Domains[i].Supplies) {
		switch kind, problem, otherPort := databases.offer(target.Name, &target.Spec.Domains[i], service, port); {
		case problem == "":
			for _, user := range users {
				paths = addService(paths, Path{Supplier: domain, Port: port, Kind: kind, Compute: user}, service)
			}
		case !otherPort:
			closed = append(closed, problem)
		}
	}
	return paths, closed
}

// CompileLinkPolicies returns the policies for links in the namespace of one
// domain: out to the applications it links to, in from those that link to it.
// others holds the other applications in the same namespace as app.
func CompileLinkPolicies(app *choristerv1alpha1.ChoApplication, domain string, others map[string]*choristerv1alpha1.ChoApplication, owners ownership.Owners, databases Databases) []client.Object {
	namespace := app.Name + "-" + domain
	labels := map[string]string{LabelNetpolType: "link"}
	var policies []client.Object
	for _, link := range app.Spec.Links {
		target := others[link.Target]
		if !slices.Contains(link.Consumers, domain) || LinkProblem(app, link, domain, target, owners, databases) != "" {
			continue
		}
		targetNamespace := target.Name + "-" + link.TargetDomain
		paths, _ := LinkPaths(app, link, target, databases)
		for _, path := range paths {
			policies = append(policies, egressPolicy(namespace, fmt.Sprintf("link-egress-to-%s-%d", targetNamespace, link.Port),
				maps.Clone(labels), targetNamespace, path))
		}
	}
	for _, other := range others {
		for _, link := range other.Spec.Links {
			if link.Target != app.Name || link.TargetDomain != domain {
				continue
			}
			for _, consumer := range link.Consumers {
				if LinkProblem(other, link, consumer, app, owners, databases) != "" {
					continue
				}
				source := other.Name + "-" + consumer
				paths, _ := LinkPaths(other, link, app, databases)
				for _, path := range paths {
					if path, _ = databases.Admitted(path, app, Login{Application: other.Name, Domain: consumer}); len(path.Services) == 0 {
						continue
					}
					policies = append(policies, ingressPolicy(IsRestricted(app, domain), namespace, fmt.Sprintf("link-ingress-from-%s-%d", source, link.Port),
						maps.Clone(labels), source, path))
				}
			}
		}
	}
	return policies
}

func suppliedServices(supplies *choristerv1alpha1.SupplySpec) []string {
	return slices.DeleteFunc(slices.Clone(supplies.Services), func(name string) bool { return !validService(name) })
}

// validService tells whether a name can be the value of a pod's "app" label. An
// empty value is allowed there, but it names nothing.
func validService(name string) bool {
	return name != "" && len(validation.IsValidLabelValue(name)) == 0
}

// from selects the pods that the path is for. In production only chorister gives a pod the label
// "app" of a component: the ValidatingAdmissionPolicy "components" refuses it to everybody else.
func (p Path) from() *metav1.LabelSelector {
	if p.Compute == "" {
		return nil
	}
	return &metav1.LabelSelector{MatchLabels: map[string]string{"app": p.Compute}}
}

// egressPolicy lets the pods in a namespace that a path is for reach its services in another.
func egressPolicy(namespace, name string, labels map[string]string, target string, path Path) *networkingv1.NetworkPolicy {
	pods := metav1.LabelSelector{}
	if from := path.from(); from != nil {
		pods = *from
	}
	return networkPolicy(namespace, path.policyName(name), labels, networkingv1.NetworkPolicySpec{
		PodSelector: pods,
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		Egress: []networkingv1.NetworkPolicyEgressRule{{
			// One peer with both selectors means "these pods in that namespace".
			// Two peers would mean "these pods here, or anything over there".
			To:    []networkingv1.NetworkPolicyPeer{{NamespaceSelector: ExactNamespace(target), PodSelector: path.pods()}},
			Ports: tcpPort(path.podPort()),
		}},
	})
}

// ingressPolicy lets the pods in another namespace that a path is for reach its services here.
// With httpOnly it lets HTTP requests through and nothing else on that port.
func ingressPolicy(httpOnly bool, namespace, name string, labels map[string]string, source string, path Path) client.Object {
	if httpOnly { // Never a store: offer refuses those.
		return httpIngressPolicy(namespace, labels, source, path, name)
	}
	return networkPolicy(namespace, path.policyName(name), labels, networkingv1.NetworkPolicySpec{
		PodSelector: *path.pods(),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: ExactNamespace(source), PodSelector: path.from()}},
			Ports: tcpPort(path.podPort()),
		}},
	})
}

// httpIngressPolicy is ingressPolicy for a restricted domain: Cilium reads the
// traffic and drops what isn't HTTP. It must be the only policy for this caller and
// port. Policies add up, so a plain one next to it lets everything through again.
//
// Every method and path is allowed, because the spec has no field to name them.
// A rule for GET alone would break the login of an auth service.
func httpIngressPolicy(namespace string, labels map[string]string, source string, path Path, name string) client.Object {
	values := make([]any, len(path.Services))
	for i, service := range path.Services {
		values[i] = service
	}
	from := map[string]any{"k8s:io.kubernetes.pod.namespace": source}
	if path.Compute != "" {
		from["k8s:app"] = path.Compute
	}
	policy := newUnstructured(ciliumNetworkPolicyGVK, namespace, path.policyName(name))
	policy.SetLabels(labels)
	policy.Object["spec"] = map[string]any{
		"endpointSelector": map[string]any{"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "In", "values": values},
		}},
		"ingress": []any{map[string]any{
			"fromEndpoints": []any{map[string]any{
				"matchLabels": from,
			}},
			"toPorts": []any{map[string]any{
				"ports": []any{map[string]any{"port": strconv.Itoa(path.Port), "protocol": "TCP"}},
				"rules": map[string]any{"http": []any{map[string]any{}}}, // One rule without conditions: any request.
			}},
		}},
	}
	return policy
}

// IsRestricted tells whether other domains may only speak HTTP to a domain.
func IsRestricted(app *choristerv1alpha1.ChoApplication, domain string) bool {
	return slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool {
		return d.Name == domain && d.Sensitivity == "restricted"
	})
}

// podsOf selects the pods of the named services. The pods that chorister creates carry
// the name of their ChoCompute, ChoCache or ChoQueue in the "app" label. The pods of a
// ChoDatabase don't: StackGres creates them and needs that label for itself, see Path.pods.
func podsOf(services []string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "app", Operator: metav1.LabelSelectorOpIn, Values: services},
	}}
}

func tcpPort(number int) []networkingv1.NetworkPolicyPort {
	tcp, port := corev1.ProtocolTCP, intstr.FromInt(number)
	return []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port}}
}

// ExactNamespace selects one namespace by the name label the API server sets
// itself. The chorister.dev labels are no good for this: sandboxes carry the
// application and domain labels of the production namespace they belong to.
func ExactNamespace(name string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: name}}
}

// CompileDefaultDeny closes a namespace in both directions.
func CompileDefaultDeny(namespace string, labels map[string]string) *networkingv1.NetworkPolicy {
	return networkPolicy(namespace, "default-deny", labels, networkingv1.NetworkPolicySpec{
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
	})
}

// IsolatedPolicy is the name of the policy that cuts off an isolated domain.
const IsolatedPolicy = "isolated"

// CompileIsolated refuses all traffic between a domain and anything outside its namespace.
//
// Leaving out the policies that open paths isn't enough: policies add up, so one that
// somebody else put there keeps its path open. A deny rule of Cilium wins over every
// allow rule. It also keeps the domain closed as a whole until this one policy goes.
//
// Kubernetes checks the health of a pod from its node ("host"), and restarts pods whose
// checks fail. That would destroy what an investigation needs, so the node still gets in.
func CompileIsolated(app *choristerv1alpha1.ChoApplication, domain string) client.Object {
	namespace := app.Name + "-" + domain
	const key = "k8s:io.kubernetes.pod.namespace"
	otherPods := []any{map[string]any{"matchExpressions": []any{
		// What isn't a pod has no namespace, and NotIn alone would match it: the node too.
		map[string]any{"key": key, "operator": "Exists"},
		map[string]any{"key": key, "operator": "NotIn", "values": []any{namespace}},
	}}}
	policy := newUnstructured(ciliumNetworkPolicyGVK, namespace, IsolatedPolicy)
	policy.SetLabels(map[string]string{"chorister.dev/application": app.Name})
	policy.Object["spec"] = map[string]any{
		"endpointSelector": map[string]any{},
		"ingressDeny": []any{
			map[string]any{"fromEntities": []any{"world", "ingress", "remote-node"}},
			map[string]any{"fromEndpoints": otherPods},
		},
		"egressDeny": []any{
			map[string]any{"toEntities": []any{"world", "ingress", "remote-node", "host", "kube-apiserver"}},
			map[string]any{"toEndpoints": otherPods},
		},
	}
	return policy
}

// DiskPort is where the pods of Loki and Mimir tell the controller how full their volume is.
const DiskPort = 3101

// LokiPolicy is the name of the policy that closes the audit log.
const LokiPolicy = "loki"

// CompileMonitoringPolicies closes the monitoring stack. None of its parts asks for a
// login but Grafana, and Loki holds the audit log: only the controller, which writes it,
// reaches that one. Grafana doesn't, because whoever may use it could read the log
// through it. The other parts are open to their own namespace.
//
// They select chorister's pods by name, because the namespace can hold others. The node
// a pod runs on always gets in, for health checks. kubectl port-forward isn't affected
// either: it connects from inside the pod.
func CompileMonitoringPolicies(namespace string, labels map[string]string) []*networkingv1.NetworkPolicy {
	ingress := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	controller := []networkingv1.NetworkPolicyPeer{{
		NamespaceSelector: ExactNamespace("cho-system"),
		PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"control-plane": "controller-manager"}},
	}}
	return []*networkingv1.NetworkPolicy{
		networkPolicy(namespace, LokiPolicy, labels, networkingv1.NetworkPolicySpec{
			PodSelector: *podsOf([]string{"loki"}),
			PolicyTypes: ingress,
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				Ports: append(tcpPort(3100), tcpPort(DiskPort)...),
				From:  controller,
			}},
		}),
		networkPolicy(namespace, "monitoring", labels, networkingv1.NetworkPolicySpec{
			PodSelector: *podsOf([]string{"alloy", "grafana", "mimir"}),
			PolicyTypes: ingress,
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}},
			}, {
				Ports: tcpPort(DiskPort),
				From:  controller,
			}},
		}),
	}
}

// CompileAllowDNS lets the pods of a namespace look up the names of the cluster.
//
// A NetworkPolicy can only open the port of the DNS server. That is a way out of the
// cluster: the server passes a question about any other name on to the internet, to
// whoever owns that name. Cilium reads the question. Policies add up, so there must be
// no plain rule for this port next to it.
func CompileAllowDNS(namespace string, labels map[string]string, dns choristerv1alpha1.DNSSpec) client.Object {
	// A * stands for one part of a name. The search list of a pod makes long ones: it
	// looks for api.example.com as api.example.com.<namespace>.svc.cluster.local first.
	var names []any
	for pattern := "*." + dns.ClusterDomain; len(names) < 10; pattern = "*." + pattern {
		names = append(names, map[string]any{"matchPattern": pattern})
	}
	policy := newUnstructured(ciliumNetworkPolicyGVK, namespace, "allow-dns")
	policy.SetLabels(labels)
	policy.Object["spec"] = map[string]any{
		"endpointSelector": map[string]any{},
		"egress":           dnsRules(names, dns.Servers),
	}
	return policy
}

// dnsRules allow questions about these names to the DNS servers of the cluster.
func dnsRules(names []any, servers []choristerv1alpha1.DNSServer) []any {
	rules := make([]any, 0, len(servers))
	for _, server := range servers {
		labels := map[string]any{"k8s:io.kubernetes.pod.namespace": server.Namespace}
		for key, value := range server.PodLabels {
			labels["k8s:"+key] = value
		}
		port := strconv.Itoa(int(server.Port))
		rules = append(rules, map[string]any{
			"toEndpoints": []any{map[string]any{"matchLabels": labels}},
			"toPorts": []any{map[string]any{
				"ports": []any{
					map[string]any{"port": port, "protocol": "UDP"},
					map[string]any{"port": port, "protocol": "TCP"},
				},
				"rules": map[string]any{"dns": names},
			}},
		})
	}
	return rules
}

// CompileAllowSameNamespace lets the pods of one namespace talk to each other: a
// domain is trusted within itself. A peer without a namespace selector means the
// namespace of the policy, so a sandbox opens itself and nothing else.
func CompileAllowSameNamespace(namespace string, labels map[string]string) *networkingv1.NetworkPolicy {
	here := []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}
	return networkPolicy(namespace, "allow-same-namespace", labels, networkingv1.NetworkPolicySpec{
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: here}},
		Egress:      []networkingv1.NetworkPolicyEgressRule{{To: here}},
	})
}

func networkPolicy(namespace, name string, labels map[string]string, spec networkingv1.NetworkPolicySpec) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels},
		Spec:       spec,
	}
}
