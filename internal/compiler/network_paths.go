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

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// OpenFact begins a fact in the status.audited of a ChoNetwork: this path is in the audit log, so it may be open.
const OpenFact = "open="

// SandboxOf returns the name of the sandbox that the ChoNetwork is in, or nothing if it is in production.
func SandboxOf(network *choristerv1alpha1.ChoNetwork) string {
	name, ok := strings.CutPrefix(network.Namespace, ownership.SandboxNamespace(network.Spec.Application, network.Spec.Domain, ""))
	if !ok {
		return ""
	}
	return name
}

// EgressPath says in the audit log which way out a ChoNetwork opens.
func EgressPath(network *choristerv1alpha1.ChoNetwork, target choristerv1alpha1.EgressTarget) string {
	from := network.Spec.Application + "/" + network.Spec.Domain
	if sandbox := SandboxOf(network); sandbox != "" {
		from = "sandbox " + sandbox + " of " + from
	}
	return fmt.Sprintf("%s to %s:%d", from, target.Host, target.Port)
}

// IngressPath says in the audit log what a ChoNetwork publishes.
func IngressPath(network *choristerv1alpha1.ChoNetwork, urlPath string) string {
	if sandbox := SandboxOf(network); sandbox != "" {
		return fmt.Sprintf("route to sandbox %s of %s/%s:%d%s, which has no gateway: nothing reaches it from the internet",
			sandbox, network.Spec.Application, network.Spec.Domain, network.Spec.Ingress.Port, urlPath)
	}
	return fmt.Sprintf("internet to %s/%s:%d%s"+withoutLogin, network.Spec.Application, network.Spec.Domain, network.Spec.Ingress.Port, urlPath)
}

const withoutLogin = " without a login"

// StillOpen returns the paths among closed, which IngressPath made for network, that others go on publishing on the same host,
// each with the name of the ChoNetwork that does.
func StillOpen(network *choristerv1alpha1.ChoNetwork, others []choristerv1alpha1.ChoNetwork, closed []string) (open []string) {
	for _, said := range closed {
		rest, public := strings.CutPrefix(said, fmt.Sprintf("internet to %s/%s:", network.Spec.Application, network.Spec.Domain))
		_, path, _ := strings.Cut(strings.TrimSuffix(rest, withoutLogin), "/") // behind the port, which can be another one there
		for i := range others {
			if other := &others[i]; public && other.Name != network.Name && other.Namespace == network.Namespace && other.Spec.Ingress != nil && isOpen(other, "/"+path) {
				open = append(open, fmt.Sprintf("/%s through ChoNetwork %s", path, other.Name))
			}
		}
	}
	return open
}

// WrongPort says that network publishes a port that the program of its name doesn't have, or returns nothing. The route
// leads to the Service of that program, which has the port of the ChoCompute and no other. A gateway can call such a route fine.
func WrongPort(network *choristerv1alpha1.ChoNetwork, compute *choristerv1alpha1.ChoCompute) string {
	ingress := network.Spec.Ingress
	if ingress == nil || len(PublicPaths(ingress)) == 0 || compute.Spec.Port != nil && int(*compute.Spec.Port) == ingress.Port {
		return ""
	}
	has := "no port"
	if compute.Spec.Port != nil {
		has = fmt.Sprintf("port %d", *compute.Spec.Port)
	}
	return fmt.Sprintf("ingress.port of ChoNetwork %s is %d, but ChoCompute %s has %s, so nothing answers there", network.Name, ingress.Port, compute.Name, has)
}

// SharedPaths returns the paths that two ChoNetworks of one domain both declare, if at least one of them would publish them.
// They have the same host, so both would answer for such a path, and one that asks for a login there would be passed by.
// chorister publishes only exact paths: two different ones, such as /a and /a/b, never meet the same request.
func SharedPaths(a, b *choristerv1alpha1.ChoNetwork) (paths []string) {
	if a.Namespace != b.Namespace || a.Name == b.Name || a.Spec.Application != b.Spec.Application || a.Spec.Domain != b.Spec.Domain || a.Spec.Ingress == nil || b.Spec.Ingress == nil {
		return nil
	}
	published := append(PublicPaths(a.Spec.Ingress), PublicPaths(b.Spec.Ingress)...)
	for _, route := range a.Spec.Ingress.Routes {
		if slices.Contains(published, route.Path) && !slices.Contains(paths, route.Path) &&
			slices.ContainsFunc(b.Spec.Ingress.Routes, func(other choristerv1alpha1.NetworkRouteSpec) bool { return other.Path == route.Path }) {
			paths = append(paths, route.Path)
		}
	}
	return paths
}

// OwnPaths returns network without the paths that another one of all declares too and that this one leaves to it, and
// which ChoNetwork has each of those. A path belongs to the one that has it open already, or else to the older one.
func OwnPaths(network *choristerv1alpha1.ChoNetwork, all []choristerv1alpha1.ChoNetwork) (own *choristerv1alpha1.ChoNetwork, others map[string]string) {
	for i := range all {
		for _, path := range SharedPaths(network, &all[i]) {
			if comesFirst(&all[i], network, path) {
				if others == nil {
					others = map[string]string{}
				}
				others[path] = all[i].Name
			}
		}
	}
	if len(others) == 0 {
		return network, nil
	}
	own = network.DeepCopy()
	own.Spec.Ingress.Routes = slices.DeleteFunc(own.Spec.Ingress.Routes, func(route choristerv1alpha1.NetworkRouteSpec) bool { return others[route.Path] != "" })
	return own, others
}

func comesFirst(a, b *choristerv1alpha1.ChoNetwork, path string) bool {
	if open := isOpen(a, path); open != isOpen(b, path) {
		return open
	}
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Name < b.Name
}

// isOpen tells whether the audit log has that network opened this path.
func isOpen(network *choristerv1alpha1.ChoNetwork, path string) bool {
	return network.Status.Audited != nil && slices.Contains(network.Status.Audited.Facts, OpenFact+IngressPath(network, path))
}
