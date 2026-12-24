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

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// LabelNetpolType marks the policies that open a path, and says which kind.
const LabelNetpolType = "chorister.dev/netpol-type"

// Path is traffic between two domains of one application that both declared.
type Path struct {
	Consumer, Supplier string
	Port               int
	// Services are the values of the "app" label of the pods that may be reached.
	Services []string
}

// ResolvePaths compares every consumes with the supplies it refers to. What both
// sides declare becomes a path. Everything else stays closed and is explained in
// problems, so one wrong line never closes the paths that are right.
func ResolvePaths(app *choristerv1alpha1.ChoApplication) (paths []Path, problems []string) {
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
			case supplier.Supplies.Port != consume.Port:
				problems = append(problems, fmt.Sprintf("%s on port %d but %q supplies on port %d", prefix, consume.Port, consume.Domain, supplier.Supplies.Port))
				continue
			case len(validation.IsValidPortNum(consume.Port)) > 0:
				problems = append(problems, fmt.Sprintf("%s on port %d, which is not between 1 and 65535", prefix, consume.Port))
				continue
			case len(consume.Services) == 0:
				problems = append(problems, fmt.Sprintf("%s without naming a service: add the services it needs to the consumes of %q", prefix, domain.Name))
				continue
			}

			var services []string
			for _, service := range consume.Services {
				switch {
				case service == "" || len(validation.IsValidLabelValue(service)) > 0:
					problems = append(problems, fmt.Sprintf("%s service %q, which is not a valid service name", prefix, service))
				case !slices.Contains(supplier.Supplies.Services, service):
					problems = append(problems, fmt.Sprintf("%s service %q but %q supplies only [%s]: add %q to the supplies of %q or remove it from the consumes of %q",
						prefix, service, consume.Domain, strings.Join(supplier.Supplies.Services, ", "), service, consume.Domain, domain.Name))
				default:
					services = append(services, service)
				}
			}
			if len(services) == 0 {
				continue
			}

			// Two consumes of the same domain have the same port and share one policy.
			i := slices.IndexFunc(paths, func(p Path) bool { return p.Consumer == domain.Name && p.Supplier == consume.Domain })
			if i < 0 {
				paths = append(paths, Path{Consumer: domain.Name, Supplier: consume.Domain, Port: consume.Port})
				i = len(paths) - 1
			}
			services = append(services, paths[i].Services...)
			slices.Sort(services)
			paths[i].Services = slices.Compact(services)
		}
	}
	return paths, problems
}

// CompileDomainPolicies returns every NetworkPolicy the application puts in the
// namespace of one of its domains.
func CompileDomainPolicies(app *choristerv1alpha1.ChoApplication, domain string) []*networkingv1.NetworkPolicy {
	namespaceOf := func(domain string) string { return app.Name + "-" + domain }
	namespace := namespaceOf(domain)
	labels := func(kind string) map[string]string {
		return map[string]string{"chorister.dev/application": app.Name, LabelNetpolType: kind}
	}

	policies := []*networkingv1.NetworkPolicy{
		CompileDefaultDeny(namespace, map[string]string{"chorister.dev/application": app.Name}),
		CompileAllowSameNamespace(namespace, map[string]string{"chorister.dev/application": app.Name}),
	}
	paths, _ := ResolvePaths(app)
	for _, path := range paths {
		if path.Consumer == domain {
			policies = append(policies, egressPolicy(namespace, fmt.Sprintf("allow-egress-to-%s-%d", path.Supplier, path.Port),
				labels("consumes-egress"), namespaceOf(path.Supplier), path.Services, path.Port))
		}
		if path.Supplier == domain {
			policies = append(policies, ingressPolicy(namespace, fmt.Sprintf("allow-ingress-from-%s-%d", path.Consumer, path.Port),
				labels("supplies-ingress"), namespaceOf(path.Consumer), path.Services, path.Port))
		}
	}
	return policies
}

// egressPolicy lets every pod in a namespace reach the named services in another.
func egressPolicy(namespace, name string, labels map[string]string, target string, services []string, port int) *networkingv1.NetworkPolicy {
	return networkPolicy(namespace, name, labels, networkingv1.NetworkPolicySpec{
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		Egress: []networkingv1.NetworkPolicyEgressRule{{
			// One peer with both selectors means "these pods in that namespace".
			// Two peers would mean "these pods here, or anything over there".
			To:    []networkingv1.NetworkPolicyPeer{{NamespaceSelector: ExactNamespace(target), PodSelector: podsOf(services)}},
			Ports: tcpPort(port),
		}},
	})
}

// ingressPolicy lets every pod in another namespace reach the named services here.
func ingressPolicy(namespace, name string, labels map[string]string, source string, services []string, port int) *networkingv1.NetworkPolicy {
	return networkPolicy(namespace, name, labels, networkingv1.NetworkPolicySpec{
		PodSelector: *podsOf(services),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: ExactNamespace(source)}},
			Ports: tcpPort(port),
		}},
	})
}

// podsOf selects the pods of the named services. Every workload chorister creates
// carries its own name in the "app" label.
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

// CompileDefaultDeny closes a namespace in both directions, except for DNS.
func CompileDefaultDeny(namespace string, labels map[string]string) *networkingv1.NetworkPolicy {
	udp, tcp := corev1.ProtocolUDP, corev1.ProtocolTCP
	dns := intstr.FromInt32(53)
	return networkPolicy(namespace, "default-deny", labels, networkingv1.NetworkPolicySpec{
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		Egress: []networkingv1.NetworkPolicyEgressRule{{
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: &udp, Port: &dns}, {Protocol: &tcp, Port: &dns}},
		}},
	})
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
