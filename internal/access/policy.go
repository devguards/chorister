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
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/chorister-dev/chorister/internal/redact"

	"github.com/chorister-dev/chorister/internal/compiler"
)

// This file reads the policies of a cluster into one form, the way Cilium does: it turns
// a NetworkPolicy into rules about the labels of pods, with the namespace among them.
// What it doesn't know is kept as a doubt, which later becomes "unknown".

const (
	kindNetworkPolicy       = "NetworkPolicy"
	kindCiliumPolicy        = "CiliumNetworkPolicy"
	kindCiliumClusterPolicy = "CiliumClusterwideNetworkPolicy"

	// Labels that Cilium gives a pod to say which namespace it is in, and what labels
	// that namespace has.
	namespaceLabel       = "io.kubernetes.pod.namespace"
	namespaceLabelPrefix = "io.cilium.k8s.namespace.labels."
	serviceAccountLabel  = compiler.LabelServiceAccount
	clusterLabel         = "io.cilium.k8s.policy.cluster"

	reserved = "reserved:"
)

// answer is what one rule, or a part of it, says about some traffic.
type answer int

const (
	no answer = iota
	maybe
	yes
)

type policy struct {
	name string // for people, like "NetworkPolicy shop-auth/default-deny"
	// subject selects the pods the policy is for.
	subject         selector
	ingress, egress rules
}

// rules are the rules of a policy for one direction.
type rules struct {
	// closes says that the pods accept only what some policy allows.
	closes bool
	list   []rule
}

type rule struct {
	deny bool
	// peers are the other ends. One has to match. With anyPeer all do.
	peers   []peer
	anyPeer bool
	// ports limit the rule. nil means everything, ICMP too.
	ports []portRange
	// doubt is what the rule says that isn't understood here. With anywhere, nobody can
	// tell from the rest for which traffic it counts.
	doubt    string
	anywhere bool
}

// peer is one of: selector, address range, host name, entity.
type peer struct {
	selector *selector
	cidr     netip.Prefix
	except   []netip.Prefix
	host     string // may have *
	entity   string
}

type portRange struct {
	protocol    string
	first, last int
	name        string // a named port, instead of first and last
	// limit names the only requests that get through. nil means no limit.
	limit []string
}

// protocols are the ones a policy can tell apart. A rule without ports opens them all.
var protocols = []string{"TCP", "UDP", "SCTP", "ICMP"}

const maxPort = 65535

// selector is a list of requirements that all have to hold.
type selector struct {
	terms []term
	doubt string
}

type term struct {
	key      string
	operator metav1.LabelSelectorOperator
	values   []string
}

func (s *selector) matches(labels map[string]string) answer {
	result := yes
	if s.doubt != "" {
		result = maybe
	}
	for _, t := range s.terms {
		value, exists := labels[t.key]
		var ok bool
		switch t.operator {
		case metav1.LabelSelectorOpIn:
			ok = exists && slices.Contains(t.values, value)
		case metav1.LabelSelectorOpNotIn:
			ok = !exists || !slices.Contains(t.values, value)
		case metav1.LabelSelectorOpExists:
			ok = exists
		case metav1.LabelSelectorOpDoesNotExist:
			ok = !exists
		default:
			result = maybe
			continue
		}
		if !ok {
			return no
		}
	}
	return result
}

func (s *selector) add(key string, operator metav1.LabelSelectorOperator, values ...string) {
	s.terms = append(s.terms, term{key, operator, values})
	if ignoredLabel.MatchString(key) && !strings.HasPrefix(key, namespaceLabelPrefix) && key != namespaceLabel {
		s.doubt = "Cilium ignores the label " + key + " unless it is set up otherwise"
	}
	if key == clusterLabel {
		s.doubt = "it names a cluster"
	}
}

// ignoredLabel matches the labels that Cilium by default leaves out of what it knows
// about a pod. A selector that asks for one doesn't do what it says.
var ignoredLabel = regexp.MustCompile(`^(io\.kubernetes|kubernetes\.io|statefulset\.kubernetes\.io/pod-name|apps\.kubernetes\.io/pod-index|` +
	`batch\.kubernetes\.io|.*beta\.kubernetes\.io|k8s\.io|pod-template-generation|pod-template-hash|controller-revision-hash|annotation|controller-uid|etcd_node)`)

func (s *selector) mentions(prefix string) bool {
	return slices.ContainsFunc(s.terms, func(t term) bool { return strings.HasPrefix(t.key, prefix) })
}

// read adds what a selector of Kubernetes asks for. prefix goes before its keys.
func (s *selector) read(from *metav1.LabelSelector, prefix string) {
	if from == nil {
		return
	}
	for _, key := range sortedKeys(from.MatchLabels) {
		s.add(plainKey(prefix+key), metav1.LabelSelectorOpIn, from.MatchLabels[key])
	}
	for _, r := range from.MatchExpressions {
		s.add(plainKey(prefix+r.Key), r.Operator, r.Values...)
	}
}

// plainKey takes away the "k8s:" or "any:" that Cilium allows in front of a label to say
// where it comes from.
func plainKey(key string) string {
	return strings.TrimPrefix(strings.TrimPrefix(key, "k8s:"), "any:")
}

func readNetworkPolicy(p *networkingv1.NetworkPolicy) policy {
	result := policy{name: kindNetworkPolicy + " " + p.Namespace + "/" + p.Name}
	result.subject.add(namespaceLabel, metav1.LabelSelectorOpIn, p.Namespace)
	result.subject.read(&p.Spec.PodSelector, "")

	types := p.Spec.PolicyTypes
	if len(types) == 0 { // The API server fills this in.
		types = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
		if len(p.Spec.Egress) > 0 {
			types = append(types, networkingv1.PolicyTypeEgress)
		}
	}
	if slices.Contains(types, networkingv1.PolicyTypeIngress) {
		result.ingress.closes = true
		for _, r := range p.Spec.Ingress {
			result.ingress.list = append(result.ingress.list, networkPolicyRule(p.Namespace, r.From, r.Ports))
		}
	}
	if slices.Contains(types, networkingv1.PolicyTypeEgress) {
		result.egress.closes = true
		for _, r := range p.Spec.Egress {
			result.egress.list = append(result.egress.list, networkPolicyRule(p.Namespace, r.To, r.Ports))
		}
	}
	return result
}

func networkPolicyRule(namespace string, peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) rule {
	r := rule{anyPeer: len(peers) == 0}
	for _, p := range peers {
		if p.IPBlock != nil {
			r.addRange(p.IPBlock.CIDR, p.IPBlock.Except)
			continue
		}
		s := &selector{}
		if p.NamespaceSelector == nil {
			s.add(namespaceLabel, metav1.LabelSelectorOpIn, namespace)
		} else {
			s.add(namespaceLabel, metav1.LabelSelectorOpExists)
			s.read(p.NamespaceSelector, namespaceLabelPrefix)
		}
		s.read(p.PodSelector, "")
		r.peers = append(r.peers, peer{selector: s})
	}
	for _, p := range ports {
		one := portRange{protocol: "TCP", first: 1, last: maxPort}
		if p.Protocol != nil {
			one.protocol = string(*p.Protocol)
		}
		if p.Port != nil {
			one.first = p.Port.IntValue()
			one.last = one.first
			if p.EndPort != nil {
				one.last = int(*p.EndPort)
			}
			if p.Port.StrVal != "" && one.first == 0 {
				one.name = p.Port.StrVal
			}
		}
		r.ports = append(r.ports, one)
	}
	return r
}

// lost notes that nobody can tell for which traffic the rule counts.
func (r *rule) lost(format string, args ...any) {
	r.doubt, r.anywhere = fmt.Sprintf(format, args...), true
}

func (r *rule) addRange(cidr string, except []string) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		if address, addrErr := netip.ParseAddr(cidr); addrErr == nil {
			prefix, err = address.Prefix(address.BitLen())
		}
	}
	if err != nil {
		r.lost("the address range %q can't be read", cidr)
		return
	}
	p := peer{cidr: prefix.Masked()}
	for _, text := range except {
		out, err := netip.ParsePrefix(text)
		if err != nil {
			r.lost("the address range %q can't be read", text)
			continue
		}
		p.except = append(p.except, out.Masked())
	}
	r.peers = append(r.peers, p)
}

// readCiliumPolicy reads a policy of Cilium, which can hold several.
func readCiliumPolicy(o *unstructured.Unstructured) []policy {
	name := o.GetKind() + " " + strings.TrimPrefix(o.GetNamespace()+"/"+o.GetName(), "/")
	specs := []any{}
	if list, found := o.Object["specs"]; found {
		items, ok := list.([]any)
		if !ok {
			items = []any{list}
		}
		specs = append(specs, items...)
	}
	if spec, found := o.Object["spec"]; found {
		specs = append(specs, spec)
	}
	var policies []policy
	for _, raw := range specs {
		if raw == nil {
			continue
		}
		p := policy{name: name}
		spec, ok := raw.(map[string]any)
		if !ok {
			lost := rules{list: []rule{{doubt: "it can't be read", anywhere: true}}}
			p.ingress, p.egress = lost, lost
			p.subject = readCiliumSelector(map[string]any{}, o.GetNamespace(), true)
			policies = append(policies, p)
			continue
		}
		if spec["endpointSelector"] == nil && spec["nodeSelector"] != nil {
			continue // It is for nodes, not for pods.
		}
		p.subject = readCiliumSelector(spec["endpointSelector"], o.GetNamespace(), true)
		p.ingress = readCiliumRules(spec, "ingress", "from", o.GetNamespace())
		p.egress = readCiliumRules(spec, "egress", "to", o.GetNamespace())
		policies = append(policies, p)
	}
	return policies
}

// readCiliumSelector reads who a policy is for, or a peer. In a policy with a namespace, a
// selector that doesn't name another one means that namespace.
func readCiliumSelector(raw any, namespace string, subject bool) selector {
	s := selector{}
	content, ok := raw.(map[string]any)
	read := &metav1.LabelSelector{}
	if ok {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(content, read); err != nil {
			ok = false
		}
	}
	for key := range content {
		ok = ok && (key == "matchLabels" || key == "matchExpressions")
	}
	if !ok {
		s.doubt = "a selector can't be read"
	}
	s.read(read, "")
	switch {
	case s.mentions(reserved):
	case namespace == "":
		if !s.mentions(namespaceLabel) && !subject {
			s.add(namespaceLabel, metav1.LabelSelectorOpExists)
		}
	case subject:
		s.add(namespaceLabel, metav1.LabelSelectorOpIn, namespace)
	case !s.mentions(namespaceLabel) && !s.mentions(namespaceLabelPrefix):
		s.add(namespaceLabel, metav1.LabelSelectorOpIn, namespace)
	}
	return s
}

func readCiliumRules(spec map[string]any, direction, peers, namespace string) rules {
	result := rules{}
	for _, deny := range []bool{false, true} {
		key := direction
		if deny {
			key += "Deny"
		}
		list, ok := spec[key].([]any)
		if spec[key] != nil && !ok {
			result.list = append(result.list, rule{deny: deny, doubt: key + " can't be read", anywhere: true})
		}
		result.closes = result.closes || len(list) > 0
		for _, raw := range list {
			result.list = append(result.list, readCiliumRule(raw, deny, peers, namespace)...)
		}
	}
	if explicit, found, _ := unstructured.NestedBool(spec, "enableDefaultDeny", direction); found {
		result.closes = explicit
	}
	return result
}

func readCiliumRule(raw any, deny bool, peers, namespace string) []rule {
	content, ok := raw.(map[string]any)
	if !ok {
		return []rule{{deny: deny, doubt: "a rule can't be read", anywhere: true}}
	}
	if len(content) == 0 {
		return nil // Cilium takes a rule without content for "nothing".
	}
	r := rule{deny: deny, anyPeer: true}
	for _, key := range sortedKeys(content) {
		if key == "toPorts" || key == "icmps" {
			continue
		}
		items, isList := content[key].([]any)
		if !strings.HasPrefix(key, peers) {
			r.doubt = "it uses " + key // authentication, for example.
			continue
		}
		if isList && items == nil {
			continue
		}
		r.anyPeer = false
		for _, item := range items {
			switch strings.TrimPrefix(key, peers) {
			case "Endpoints":
				s := readCiliumSelector(item, namespace, false)
				r.peers = append(r.peers, peer{selector: &s})
			case "Entities":
				name, _ := item.(string)
				if !slices.Contains(knownEntities, name) {
					r.lost("it names the entity %q", name)
				}
				r.peers = append(r.peers, peer{entity: name})
			case "CIDR":
				cidr, _ := item.(string)
				r.addRange(cidr, nil)
			case "CIDRSet":
				set, _ := item.(map[string]any)
				cidr, _ := set["cidr"].(string)
				except, _, _ := unstructured.NestedStringSlice(set, "except")
				if cidr == "" {
					r.lost("it names a group of address ranges")
					continue
				}
				r.addRange(cidr, except)
			case "FQDNs":
				set, _ := item.(map[string]any)
				name, _ := set["matchName"].(string)
				pattern, _ := set["matchPattern"].(string)
				if name == "" && pattern == "" {
					r.lost("it names a host that can't be read")
				}
				for _, host := range []string{name, pattern} {
					if host != "" {
						r.peers = append(r.peers, peer{host: strings.ToLower(strings.TrimSuffix(host, "."))})
					}
				}
			default:
				r.lost("it uses %s", key) // toServices, fromGroups, fromNodes, fromRequires
			}
		}
	}
	r.readPorts(content)
	return []rule{r}
}

func (r *rule) readPorts(content map[string]any) {
	list, _ := content["toPorts"].([]any)
	for _, raw := range list {
		item, ok := raw.(map[string]any)
		limit := r.readLimit(item)
		ports, _ := item["ports"].([]any)
		if !ok || len(ports) == 0 {
			// Cilium's documentation doesn't say what a list of no ports opens.
			r.lost("it limits ports in a way that can't be read")
		}
		for _, raw := range ports {
			port, _ := raw.(map[string]any)
			text, last := fmt.Sprint(port["port"]), 0
			if port["port"] == nil {
				text = "0"
			}
			if end, ok := port["endPort"]; ok {
				last, _ = strconv.Atoi(fmt.Sprint(end))
			}
			protocol, _ := port["protocol"].(string)
			which := []string{strings.ToUpper(protocol)}
			if protocol == "" || which[0] == "ANY" {
				which = protocols[:3]
			}
			for _, protocol := range which {
				one := portRange{protocol: protocol, limit: limit}
				number, err := strconv.Atoi(text)
				switch {
				case err != nil:
					one.name = text
				case number == 0:
					one.first, one.last = 1, maxPort
				default:
					one.first, one.last = number, max(number, last)
				}
				if !slices.Contains(protocols, protocol) {
					r.lost("it names the protocol %s", protocol)
					continue
				}
				r.ports = append(r.ports, one)
			}
		}
	}
	if icmps, _ := content["icmps"].([]any); len(icmps) > 0 {
		r.ports = append(r.ports, portRange{protocol: "ICMP", first: 1, last: maxPort})
	}
}

// anyRequest is the limit "HTTP requests, but all of those".
const anyRequest = "HTTP requests"

// readLimit reads which requests a rule lets through on its ports.
func (r *rule) readLimit(ports map[string]any) []string {
	for _, key := range sortedKeys(ports) {
		switch key {
		case "ports", "rules":
		case "serverNames":
			names, _, _ := unstructured.NestedStringSlice(ports, key)
			limit := make([]string, 0, len(names))
			for _, name := range names {
				limit = append(limit, "TLS to "+name)
			}
			return limit
		default:
			r.doubt = "it uses " + key // listener, terminatingTLS, originatingTLS
		}
	}
	rules, _ := ports["rules"].(map[string]any)
	var limit []string
	for _, kind := range sortedKeys(rules) {
		items, _ := rules[kind].([]any)
		for _, raw := range items {
			item, _ := raw.(map[string]any)
			name, _ := item["matchName"].(string)
			pattern, _ := item["matchPattern"].(string)
			switch {
			case kind == "http" && len(item) == 0:
				limit = addOnce(limit, anyRequest)
			case kind == "http":
				limit = addOnce(limit, anyRequest+" with "+describe(kind, item))
			case kind == "dns" && name+pattern != "":
				limit = addOnce(limit, lookupOf(name+pattern))
			default:
				limit = addOnce(limit, kind+" with "+describe(kind, item))
			}
		}
	}
	if len(rules) > 0 && limit == nil {
		r.doubt = "it limits requests in a way that can't be read"
	}
	return limit
}

var namesIn = regexp.MustCompile(`^(\*\.)+([^*]+)$`)

// lookupOf names the limit to DNS questions about a host. A * stands for one part of a
// name, so chorister has to list the names in the cluster by their length: that is one limit.
func lookupOf(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if parts := namesIn.FindStringSubmatch(name); parts != nil {
		return "lookups of names in " + parts[2]
	}
	return "lookups of " + name
}

// describe says what a limit asks for, without the values of headers: those can be secret.
func describe(kind string, item map[string]any) string {
	item = redact.Fields(map[string]any{kind: []any{item}}).(map[string]any)[kind].([]any)[0].(map[string]any)
	parts := make([]string, 0, len(item))
	for _, key := range sortedKeys(item) {
		parts = append(parts, key+" "+plain(item[key]))
	}
	return strings.Join(parts, " and ")
}

// plain writes a value for people, not the way Go does.
func plain(v any) string {
	var parts []string
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			parts = append(parts, plain(item))
		}
	case map[string]any:
		if name, ok := v["name"].(string); ok && v["value"] != nil && len(v) == 2 {
			return name + ": " + plain(v["value"])
		}
		for _, key := range sortedKeys(v) {
			parts = append(parts, key+" "+plain(v[key]))
		}
	default:
		return fmt.Sprint(v)
	}
	return strings.Join(parts, ", ")
}

func addOnce(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
