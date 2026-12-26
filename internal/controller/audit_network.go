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
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/redact"
)

// The audit log says of a ChoNetwork who changed its spec, and each path that opened or
// closed, whoever caused that. The facts in status.audited are the paths that are open. A
// path starts as "opening=", because its event is saved before the log has it, and becomes
// "open=" when no event waits any more. Only then does chorister open it. Closing goes
// ahead of the log, so a closed path is "closing=" until there is an event about that.
// Without this it would look open, and open again without waiting.
const (
	openFact    = "open="
	openingFact = "opening="
	closingFact = "closing="
)

// sandboxOf returns the name of the sandbox that the ChoNetwork is in, or nothing if it is in production.
func sandboxOf(network *choristerv1alpha1.ChoNetwork) string {
	name, ok := strings.CutPrefix(network.Namespace, SandboxNamespace(network.Spec.Application, network.Spec.Domain, ""))
	if !ok {
		return ""
	}
	return name
}

func egressPath(network *choristerv1alpha1.ChoNetwork, target choristerv1alpha1.EgressTarget) string {
	from := network.Spec.Application + "/" + network.Spec.Domain
	if sandbox := sandboxOf(network); sandbox != "" {
		from = "sandbox " + sandbox + " of " + from
	}
	return fmt.Sprintf("%s to %s:%d", from, target.Host, target.Port)
}

func ingressPath(network *choristerv1alpha1.ChoNetwork, urlPath string) string {
	if sandbox := sandboxOf(network); sandbox != "" {
		return fmt.Sprintf("route to sandbox %s of %s/%s:%d%s, which has no gateway: nothing reaches it from the internet",
			sandbox, network.Spec.Application, network.Spec.Domain, network.Spec.Ingress.Port, urlPath)
	}
	return fmt.Sprintf("internet to %s/%s:%d%s without a login", network.Spec.Application, network.Spec.Domain, network.Spec.Ingress.Port, urlPath)
}

// openedBy returns the paths that the rules of a ChoNetwork open.
func openedBy(network *choristerv1alpha1.ChoNetwork, app *choristerv1alpha1.ChoApplication, rules []*unstructured.Unstructured) []string {
	var paths []string
	for _, rule := range rules {
		switch {
		case rule.GetKind() == httpRouteKind.Kind:
			for _, public := range compiler.PublicPaths(network.Spec.Ingress) {
				paths = append(paths, ingressPath(network, public))
			}
		case rule.GetName() == network.Name+"-egress":
			for _, target := range app.Spec.Policy.Network.Egress.Allowlist {
				if slices.Contains(network.Spec.Egress.Allowlist, target.Host) {
					paths = append(paths, egressPath(network, target))
				}
			}
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// onlyPaths returns copies of a ChoNetwork and its application that declare no path but
// these.
func onlyPaths(network *choristerv1alpha1.ChoNetwork, app *choristerv1alpha1.ChoApplication, paths []string) (*choristerv1alpha1.ChoNetwork, *choristerv1alpha1.ChoApplication) {
	network = network.DeepCopy()
	if ingress := network.Spec.Ingress; ingress != nil {
		public := compiler.PublicPaths(ingress)
		ingress.Routes = slices.DeleteFunc(ingress.Routes, func(route choristerv1alpha1.NetworkRouteSpec) bool {
			return slices.Contains(public, route.Path) && !slices.Contains(paths, ingressPath(network, route.Path))
		})
	}
	if app != nil && app.Spec.Policy.Network != nil && app.Spec.Policy.Network.Egress != nil {
		app = app.DeepCopy()
		egress := app.Spec.Policy.Network.Egress
		egress.Allowlist = slices.DeleteFunc(egress.Allowlist, func(target choristerv1alpha1.EgressTarget) bool {
			return !slices.Contains(paths, egressPath(network, target))
		})
	}
	return network, app
}

// pathsOnRecord returns the paths that may be open because the log has them. It also notes
// in the status, for the next time it is saved, that they are.
func pathsOnRecord(network *choristerv1alpha1.ChoNetwork) []string {
	audited := network.Status.Audited
	var paths []string
	for i, fact := range auditedFacts(audited) {
		if path, ok := strings.CutPrefix(fact, openingFact); ok && len(audited.Pending) == 0 {
			fact = openFact + path
			audited.Facts[i] = fact
		}
		if path, ok := strings.CutPrefix(fact, openFact); ok {
			paths = append(paths, path)
		}
	}
	return paths
}

// closingPaths returns the paths that are closed, but not yet in an event.
func closingPaths(network *choristerv1alpha1.ChoNetwork) []string {
	var paths []string
	for _, fact := range auditedFacts(network.Status.Audited) {
		if path, ok := strings.CutPrefix(fact, closingFact); ok {
			paths = append(paths, path)
		}
	}
	return paths
}

// noteClosing notes in the status that all open paths but these are about to close, and
// tells whether there are any.
func noteClosing(network *choristerv1alpha1.ChoNetwork, paths []string) bool {
	changed := false
	for i, fact := range auditedFacts(network.Status.Audited) {
		if path, ok := strings.CutPrefix(fact, openFact); ok && !slices.Contains(paths, path) {
			network.Status.Audited.Facts[i], changed = closingFact+path, true
		}
	}
	return changed
}

// auditNetwork records who changed the spec of a ChoNetwork, and which paths open and
// close now that these are the ones that are left.
func auditNetwork(ctx context.Context, r *ChoNetworkReconciler, network *choristerv1alpha1.ChoNetwork, paths []string) error {
	if err := deliverAudit(ctx, r.Client, r.AuditLogger, network); err != nil {
		return err
	}
	known := pathsOnRecord(network) // all of them, as no event waits
	next := choristerv1alpha1.AuditedState{Generation: editedGeneration(network), Edits: edits.Last(edits.Of(network))}
	events, err := specEvents(network, network.Spec, &next)
	if err != nil {
		return err
	}
	if len(events) > 0 {
		last := events[len(events)-1]
		addPromotion(network, last.Actor, last.Details)
	}
	var opened []string
	closed := closingPaths(network)
	reopened := slices.ContainsFunc(closed, func(path string) bool { return slices.Contains(paths, path) })
	for _, path := range paths {
		if slices.Contains(known, path) {
			next.Facts = append(next.Facts, openFact+path)
		} else {
			next.Facts, opened = append(next.Facts, openingFact+path), append(opened, path)
		}
	}
	for _, path := range known {
		if !slices.Contains(paths, path) {
			closed = append(closed, path)
		}
	}
	if len(events) == 0 && next.SpecParts == nil && len(opened)+len(closed) == 0 {
		return nil
	}
	// Many paths take more than one event, so that people can read each of them.
	for part := 0; len(opened)+len(closed) > 0; part++ {
		if part > 0 || len(events) == 0 {
			events = append(events, newAuditEvent(network, "NetworkPathsChanged", auditActorController, auditResultSuccess, map[string]string{
				"reason": "The rules of this ChoNetwork follow its spec and its application. Who changed those is in the events about them",
			}, strconv.Itoa(part)))
		}
		event := &events[len(events)-1]
		if len(opened) > 0 {
			event.Result = auditResultStarted
			event.Details["opened"], opened = joinSome(opened)
		}
		if len(closed) > 0 {
			event.Details["closed"], closed = joinSome(closed)
		}
		if reopened {
			event.Details["order"] = "A path that is under closed and under opened was closed first"
		}
	}
	return recordChange(ctx, r.Client, r.AuditLogger, network, next, events...)
}

// joinSome joins as many texts as fit into one detail of an event, and returns the rest.
func joinSome(texts []string) (joined string, rest []string) {
	const separator = ", "
	texts = redact.Items(texts)
	size, n := 0, 0
	for n < len(texts) && (n == 0 || size+len(texts[n]) < maxPartLen-100) {
		size += len(texts[n]) + len(separator)
		n++
	}
	return strings.Join(texts[:n], separator), texts[n:]
}

// auditNetworkEnd records that a ChoNetwork goes. Its paths are closed already.
func auditNetworkEnd(ctx context.Context, r *ChoNetworkReconciler, network *choristerv1alpha1.ChoNetwork) error {
	if err := auditLastEdits(ctx, r.Client, r.AuditLogger, network); err != nil {
		return err
	}
	details := map[string]string{}
	if closed := append(pathsOnRecord(network), closingPaths(network)...); len(closed) > 0 {
		details["closed"] = redact.Join(closed, ", ")
	}
	who := deleter(network, map[string]string{})
	if err := noteNetworkEditors(ctx, r.Client, network, nil, map[string]time.Time{who: network.DeletionTimestamp.Time}); err != nil {
		return err
	}
	addPromotion(network, who, details)
	return auditEnd(ctx, r.Client, r.AuditLogger, network, "NetworkDeleted", details)
}
