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

package report

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	kindCiliumPolicy        = "CiliumNetworkPolicy"
	kindCiliumClusterPolicy = "CiliumClusterwideNetworkPolicy"

	// The labels Cilium gives a pod to say which namespace it is in, and what
	// labels that namespace has.
	ciliumNamespace       = "io.kubernetes.pod.namespace"
	ciliumNamespaceLabels = "io.cilium.k8s.namespace.labels."
)

// listCilium lists Cilium's policies of one kind. Without Cilium the kind doesn't
// exist and there is nothing to read; installed is false then.
func listCilium(ctx context.Context, c client.Client, kind string, opts ...client.ListOption) (items []unstructured.Unstructured, installed bool, err error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kind + "List"})
	err = c.List(ctx, list, opts...)
	if meta.IsNoMatchError(err) || errors.IsNotFound(err) {
		return nil, false, nil
	}
	return list.Items, true, err
}

type declaredPolicy struct {
	spec     any
	internet string // what it opens to the internet, in words
}

// declaredPolicies returns the specs of the policies that chorister writes for a domain
// and its ChoNetworks, by kind and name. They are compiled anew from what is declared
// now: a label on a policy proves nothing, because whoever writes the policy also writes
// its labels.
func declaredPolicies(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, domain string, networks []choristerv1alpha1.ChoNetwork) (map[string]declaredPolicy, error) {
	app = opening.InForceUnverified(app) // Nobody approved the rest, so chorister writes nothing for it.
	owners, err := ownership.ListOwners(ctx, c)
	if err != nil {
		return nil, err
	}
	dns, err := compiler.ClusterDNS(ctx, c)
	if err != nil {
		return nil, err
	}
	databases, err := compiler.ReadDatabases(ctx, c) // Also those of the domains that this one consumes.
	if err != nil {
		return nil, err
	}
	metrics, err := compiler.ReadMetrics(ctx, c, client.InNamespace(app.Name+"-"+domain))
	if err != nil {
		return nil, err
	}
	apps := &choristerv1alpha1.ChoApplicationList{}
	if err := c.List(ctx, apps, client.InNamespace(app.Namespace)); err != nil {
		return nil, err
	}
	others := map[string]*choristerv1alpha1.ChoApplication{}
	for i := range apps.Items {
		if apps.Items[i].Name != app.Name {
			others[apps.Items[i].Name] = opening.InForceUnverified(&apps.Items[i])
		}
	}
	declared := map[string]declaredPolicy{}
	for i := range networks {
		network := &networks[i]
		if network.Spec.Application != app.Name || network.Spec.Domain != domain {
			continue // chorister refuses it
		}
		objects, _ := validation.CompileNetwork(network, app, dns, networks...)
		for _, object := range objects {
			if object.GetKind() != kindCiliumPolicy {
				continue
			}
			policy := declaredPolicy{spec: object.Object["spec"]}
			if network.Spec.Ingress != nil && object.GetName() == network.Name+"-ingress" {
				policy.internet = fmt.Sprintf("open to the internet through the gateway on TCP port %d, declared by ChoNetwork %s", network.Spec.Ingress.Port, network.Name)
			}
			declared[kindCiliumPolicy+"/"+object.GetName()] = policy
		}
	}
	for _, policy := range slices.Concat(compiler.CompileDomainPolicies(app, domain, owners, dns, databases),
		compiler.CompileLinkPolicies(app, domain, others, owners, databases), compiler.CompileMetricsAccess(app, domain, metrics)) {
		switch policy := policy.(type) {
		case *unstructured.Unstructured:
			declared[kindCiliumPolicy+"/"+policy.GetName()] = declaredPolicy{spec: policy.Object["spec"]}
		case *networkingv1.NetworkPolicy:
			declared["NetworkPolicy/"+policy.Name] = declaredPolicy{spec: policy.Spec}
		}
	}
	return declared, nil
}

// addUndeclared names the NetworkPolicies that allow something and aren't declared, also
// if they say who it is for. judgePolicies has looked at what they allow.
func (j *denyJudgement) addUndeclared(policies []networkingv1.NetworkPolicy, declared map[string]declaredPolicy) {
	for i := range policies {
		spec := policies[i].Spec
		if want, ok := declared["NetworkPolicy/"+policies[i].Name]; ok && equality.Semantic.DeepEqual(want.spec, spec) {
			continue
		}
		if len(spec.Ingress) > 0 {
			j.unclear = addOnce(j.unclear, "policy "+policies[i].Name+" allows some ingress that chorister didn't declare")
		}
		if len(spec.Egress) > 0 {
			j.unclear = addOnce(j.unclear, "policy "+policies[i].Name+" allows some egress that chorister didn't declare")
		}
	}
}

// addCilium judges the Cilium policies that can apply to the pods of a namespace.
// They add access like NetworkPolicies do. One that is open to anybody undoes the
// default deny. Of any other that allows something and isn't declared, the check
// doesn't say whether it is all right.
func (j *denyJudgement) addCilium(policies []unstructured.Unstructured, declared map[string]declaredPolicy, ns *corev1.Namespace) {
	for i := range policies {
		policy := &policies[i]
		clusterWide := policy.GetKind() == kindCiliumClusterPolicy
		specs, _ := policy.Object["specs"].([]any)
		spec := policy.Object["spec"]
		if want, ok := declared[kindCiliumPolicy+"/"+policy.GetName()]; spec != nil && (clusterWide || !ok || !equality.Semantic.DeepEqual(spec, want.spec)) {
			specs = append(slices.Clone(specs), spec)
		} else if spec != nil && want.internet != "" {
			j.declared = append(j.declared, want.internet)
		}
		name := "Cilium policy " + policy.GetName()
		if clusterWide {
			name = "cluster-wide " + name
		}
		for _, raw := range specs {
			spec, ok := raw.(map[string]any)
			if !ok {
				j.unclear = addOnce(j.unclear, name+" can't be read")
				continue
			}
			if clusterWide && !concernsNamespace(spec, ns) {
				continue
			}
			for _, d := range []struct{ direction, peers string }{{"ingress", "from"}, {"egress", "to"}} {
				rules, _ := spec[d.direction].([]any)
				ranges := make([]addressRange, 0, len(rules))
				for _, rule := range rules {
					content, _ := rule.(map[string]any)
					ranges = append(ranges, j.addCiliumRule(name, d.direction, d.peers, clusterWide, content)...)
				}
				j.addRanges(d.direction, ranges)
			}
		}
	}
}

// addCiliumRule judges one rule. It returns the address ranges in it, see addRule.
func (j *denyJudgement) addCiliumRule(policy, direction, peers string, clusterWide bool, rule map[string]any) []addressRange {
	list := func(key string) []any {
		items, _ := rule[key].([]any)
		return items
	}
	limited := len(list("toPorts")) > 0
	if len(rule) == 0 {
		return nil // Cilium takes a rule without content for "nothing".
	}

	named := false // Whether the rule says who it is for.
	for key := range rule {
		named = named || strings.HasPrefix(key, peers) && key != "toPorts"
	}
	open := !named && (limited || len(list("icmps")) > 0)
	for _, entity := range list(peers + "Entities") {
		name, _ := entity.(string)
		open = open || name == "all" || name == "cluster" || strings.HasPrefix(name, "world")
	}
	for _, selector := range list(peers + "Endpoints") {
		open = open || selectsAnyPod(selector, clusterWide)
	}
	var ranges []addressRange
	for _, item := range append(slices.Clone(list(peers+"CIDR")), list(peers+"CIDRSet")...) {
		if set, ok := item.(map[string]any); ok {
			item = set["cidr"]
		}
		cidr, _ := item.(string)
		if prefix, err := netip.ParsePrefix(cidr); err == nil {
			ranges = append(ranges, addressRange{prefix.Masked(), policy})
		}
	}

	switch {
	case open && limited:
		j.broken = addOnce(j.broken, policy+" allows "+direction+" with anybody, limited only by port")
	case open:
		j.broken = addOnce(j.broken, policy+" allows all "+direction)
	default:
		j.unclear = addOnce(j.unclear, policy+" allows some "+direction+" that chorister didn't declare")
	}
	return ranges
}

// readCiliumSelector reads a selector without the "k8s:" or "any:" that Cilium
// allows in front of a label to say where it comes from.
func readCiliumSelector(raw any) (*metav1.LabelSelector, error) {
	content, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("not a selector: %v", raw)
	}
	read := &metav1.LabelSelector{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(content, read); err != nil {
		return nil, err
	}
	plain := func(key string) string {
		return strings.TrimPrefix(strings.TrimPrefix(key, "k8s:"), "any:")
	}
	selector := &metav1.LabelSelector{MatchLabels: map[string]string{}}
	for key, value := range read.MatchLabels {
		selector.MatchLabels[plain(key)] = value
	}
	for _, r := range read.MatchExpressions {
		r.Key = plain(r.Key)
		selector.MatchExpressions = append(selector.MatchExpressions, r)
	}
	return selector, nil
}

// aboutNamespace returns the part of a selector that is about the pod's namespace.
func aboutNamespace(s *metav1.LabelSelector) *metav1.LabelSelector {
	about := func(key string) bool {
		return key == ciliumNamespace || strings.HasPrefix(key, ciliumNamespaceLabels)
	}
	part := &metav1.LabelSelector{MatchLabels: map[string]string{}}
	for key, value := range s.MatchLabels {
		if about(key) {
			part.MatchLabels[key] = value
		}
	}
	for _, r := range s.MatchExpressions {
		if about(r.Key) {
			part.MatchExpressions = append(part.MatchExpressions, r)
		}
	}
	return part
}

// selectsAnyPod tells whether a peer is every pod, also one without labels in a
// namespace nobody thought of. See judgeSelectors.
func selectsAnyPod(raw any, clusterWide bool) bool {
	selector, err := readCiliumSelector(raw)
	if err != nil || !clusterWide && selectsAll(aboutNamespace(selector)) {
		return false // Without a word about namespaces it means the policy's own.
	}
	parsed, err := metav1.LabelSelectorAsSelector(selector)
	return err == nil && parsed.Matches(labels.Set{
		ciliumNamespace: "a-namespace-nobody-declared",
		ciliumNamespaceLabels + corev1.LabelMetadataName: "a-namespace-nobody-declared",
	})
}

// concernsNamespace tells whether a cluster-wide policy can apply to pods in a
// namespace. When in doubt it does.
func concernsNamespace(spec map[string]any, ns *corev1.Namespace) bool {
	if spec["endpointSelector"] == nil {
		return spec["nodeSelector"] == nil // One for nodes says nothing about pods.
	}
	selector, err := readCiliumSelector(spec["endpointSelector"])
	if err != nil {
		return true
	}
	parsed, err := metav1.LabelSelectorAsSelector(aboutNamespace(selector))
	if err != nil {
		return true
	}
	set := labels.Set{ciliumNamespace: ns.Name}
	for key, value := range ns.Labels {
		set[ciliumNamespaceLabels+key] = value
	}
	return parsed.Matches(set)
}

// OpensPaths tells whether a cluster-wide Cilium policy can allow traffic of the pods in
// a namespace. One that only denies opens nothing.
func OpensPaths(policy *unstructured.Unstructured, ns *corev1.Namespace) bool {
	specs, _ := policy.Object["specs"].([]any)
	for _, raw := range append(slices.Clone(specs), policy.Object["spec"]) {
		spec, ok := raw.(map[string]any)
		if !ok || !concernsNamespace(spec, ns) {
			continue
		}
		for _, direction := range []string{"ingress", "egress"} {
			rules, _ := spec[direction].([]any)
			if slices.ContainsFunc(rules, func(rule any) bool { content, _ := rule.(map[string]any); return len(content) > 0 }) {
				return true
			}
		}
	}
	return false
}

// ciliumLetsIn tells whether a Cilium policy opens one of the pods in a namespace to anybody,
// or that this can't be told.
func ciliumLetsIn(policy *unstructured.Unstructured, ns *corev1.Namespace, pods []corev1.Pod) (lets, unclear bool) {
	specs, _ := policy.Object["specs"].([]any)
	for _, raw := range append(slices.Clone(specs), policy.Object["spec"]) {
		spec, ok := raw.(map[string]any)
		if !ok {
			unclear = unclear || raw != nil
			continue
		}
		rules, _ := spec["ingress"].([]any)
		if !concernsNamespace(spec, ns) || !slices.ContainsFunc(rules, func(rule any) bool { content, _ := rule.(map[string]any); return len(content) > 0 }) {
			continue // Cilium takes a rule without content for "nothing".
		}
		selector, err := readCiliumSelector(spec["endpointSelector"])
		if err != nil {
			unclear = true
			continue
		}
		// concernsNamespace has judged what it says about the namespace. Cilium has more labels
		// than the pod, such as that of its service account.
		maybe := false
		drop := func(key string) bool {
			if key == ciliumNamespace || strings.HasPrefix(key, ciliumNamespaceLabels) {
				return true
			}
			more := strings.HasPrefix(key, "io.cilium.") || strings.Contains(key, ":")
			maybe = maybe || more
			return more
		}
		maps.DeleteFunc(selector.MatchLabels, func(key, _ string) bool { return drop(key) })
		selector.MatchExpressions = slices.DeleteFunc(selector.MatchExpressions, func(r metav1.LabelSelectorRequirement) bool { return drop(r.Key) })
		parsed, err := metav1.LabelSelectorAsSelector(selector)
		switch {
		case err != nil || maybe && matchesAny(parsed, pods):
			unclear = true
		case matchesAny(parsed, pods):
			lets = true
		}
	}
	return lets, unclear
}
