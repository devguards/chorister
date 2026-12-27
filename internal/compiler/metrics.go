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
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// CollectorApp is the label "app" of the pods that collect metrics.
const CollectorApp = "alloy"

// LabelMonitoring and its value MonitoringComponent are on the namespace of the monitoring stack.
// The admission rules let only chorister write them, and only chorister runs pods there that are
// labelled like a part of the stack.
const (
	LabelMonitoring     = "chorister.dev/component"
	MonitoringComponent = "monitoring"
)

// GuestFact begins a fact in the status.audited of the ChoCluster: this is in the namespace of the monitoring stack, and not from chorister.
const GuestFact = "monitoringGuest="

// StackFact begins a fact there too: somebody changed this part of the monitoring stack, and it isn't right again.
const StackFact = "monitoringPart="

// KeyAndState splits what is after GuestFact or StackFact. A kind such as "Pods of Deployment" has spaces, and the state has none.
func KeyAndState(fact string) (key, state string) {
	at := strings.LastIndex(fact, " ")
	if at < 0 {
		return fact, ""
	}
	return fact[:at], fact[at+1:]
}

// MetricsService is the name of the Service that says where the pods of a component with metrics are.
func MetricsService(compute string) string { return compute + "--metrics" }

// Metrics are the components that say where their metrics are, and who may ask for them.
type Metrics struct {
	Computes []choristerv1alpha1.ChoCompute
	// Collector is the namespace of the collector, or "" if nobody collects anything.
	Collector string
}

// ReadMetrics returns the components with metrics in the namespaces that the options say.
func ReadMetrics(ctx context.Context, c client.Reader, opts ...client.ListOption) (Metrics, error) {
	list := &choristerv1alpha1.ChoComputeList{}
	if err := c.List(ctx, list, opts...); err != nil {
		return Metrics{}, fmt.Errorf("read which components have metrics: %w", err)
	}
	metrics := Metrics{Computes: slices.DeleteFunc(list.Items, func(compute choristerv1alpha1.ChoCompute) bool { return compute.Spec.Metrics == nil })}
	if len(metrics.Computes) == 0 {
		return metrics, nil
	}
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := c.List(ctx, clusters); err != nil {
		return Metrics{}, fmt.Errorf("read where metrics are collected: %w", err)
	}
	for i := range clusters.Items {
		name := audit.MonitoringNamespace(&clusters.Items[i])
		if name == "" {
			continue
		}
		namespace := &corev1.Namespace{}
		if err := c.Get(ctx, client.ObjectKey{Name: name}, namespace); client.IgnoreNotFound(err) != nil {
			return Metrics{}, fmt.Errorf("read where metrics are collected: %w", err)
		}
		// Before chorister has made it, it could be anybody's, with any pods.
		if IsMonitoring(namespace) {
			metrics.Collector = name
			break
		}
	}
	return metrics, nil
}

// IsMonitoring tells whether chorister runs its monitoring stack in a namespace.
func IsMonitoring(namespace client.Object) bool {
	return namespace.GetLabels()[LabelMonitoring] == MonitoringComponent && namespace.GetAnnotations()[ownership.Annotation] == ""
}

// Of returns the components of a domain in production that the collector may ask.
func (m Metrics) Of(app *choristerv1alpha1.ChoApplication, domain string) []choristerv1alpha1.ChoCompute {
	if m.Collector == "" {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(m.Computes), func(compute choristerv1alpha1.ChoCompute) bool {
		spec := &compute.Spec
		return compute.Namespace != app.Name+"-"+domain || spec.Application != app.Name || spec.Domain != domain ||
			spec.Metrics == nil || spec.Variant == "job" || spec.Variant == "cronjob" || !validService(compute.Name)
	})
}

// CompileMetricsAccess lets the collector of the monitoring stack ask the components of a domain for
// their metrics: one policy each, for GET requests for that path on that port. The port may be the
// one of the component itself, and a NetworkPolicy would open all of what listens there.
func CompileMetricsAccess(app *choristerv1alpha1.ChoApplication, domain string, metrics Metrics) []client.Object {
	if app.IsIsolated(domain) {
		return nil
	}
	computes := metrics.Of(app, domain)
	policies := make([]client.Object, 0, len(computes))
	for i := range computes {
		compute := &computes[i]
		policy := newUnstructured(ciliumNetworkPolicyGVK, compute.Namespace, compute.Name+"-metrics")
		policy.SetLabels(map[string]string{"chorister.dev/application": app.Name, LabelNetpolType: "metrics-ingress"})
		policy.Object["spec"] = map[string]any{
			"endpointSelector": map[string]any{"matchExpressions": []any{
				map[string]any{"key": "app", "operator": "In", "values": []any{compute.Name}},
			}},
			"ingress": []any{map[string]any{
				"fromEndpoints": []any{map[string]any{
					"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": metrics.Collector, "k8s:app": CollectorApp},
				}},
				"toPorts": []any{map[string]any{
					"ports": []any{map[string]any{"port": strconv.Itoa(int(compute.Spec.Metrics.Port)), "protocol": "TCP"}},
					"rules": map[string]any{"http": []any{map[string]any{ // Cilium reads the path as a regular expression.
						"method": "GET", "path": regexp.QuoteMeta(compute.Spec.Metrics.Path),
					}}},
				}},
			}},
		}
		policies = append(policies, policy)
	}
	return policies
}
