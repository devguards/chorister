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
	return fmt.Sprintf("internet to %s/%s:%d%s without a login", network.Spec.Application, network.Spec.Domain, network.Spec.Ingress.Port, urlPath)
}
