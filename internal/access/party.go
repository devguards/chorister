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
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

// party is one end of a path: pods that no policy tells apart, or something outside.
type party struct {
	namespace string // of pods
	labels    map[string]string
	ports     map[string][]portRange // named ports of pods

	entity string
	cidr   netip.Prefix
	except []netip.Prefix
	host   string

	name string
	// place is the namespace in words.
	place string
	// running are the pods that are in it now. Without any it stands for pods that
	// somebody could start.
	running []string
}

func (p *party) isPod() bool { return p.namespace != "" }

const entityWorld = "world"

// knownEntities are Cilium's names for what isn't a pod, and for groups of things.
var knownEntities = []string{"all", "cluster", entityWorld, "world-ipv4", "world-ipv6", "host", "remote-node", "ingress", "kube-apiserver",
	"health", "init", "unmanaged", "none"}

// entityNames are the ends that aren't pods, in words.
var entityNames = map[string]string{
	entityWorld:      "the internet (any address outside the cluster)",
	"host":           "the node a pod runs on",
	"remote-node":    "the other nodes",
	"ingress":        "the internet through the gateway",
	"kube-apiserver": "the Kubernetes API server",
	"health":         "Cilium's health checks",
	"init":           "pods that are just starting",
	"unmanaged":      "pods that Cilium doesn't manage",
}

func entityParty(entity string) *party {
	return &party{entity: entity, name: entityNames[entity], labels: map[string]string{reserved + entity: ""}}
}

// matches tells whether a peer in a rule means this party.
func (p *peer) matches(other *party) answer {
	switch {
	case p.selector != nil:
		if other.cidr.IsValid() || other.host != "" {
			return no
		}
		return p.selector.matches(other.labels)
	case p.entity != "":
		return entityMatches(p.entity, other)
	case p.host != "":
		return is(other.host != "" && hostCovers(p.host, other.host))
	}
	return p.rangeMatches(other)
}

func entityMatches(entity string, other *party) answer {
	outside := other.entity == entityWorld || other.cidr.IsValid() || other.host != ""
	switch entity {
	case "all":
		return yes
	case "none":
		return no
	case entityWorld:
		return is(outside)
	case "world-ipv4", "world-ipv6":
		if other.cidr.IsValid() {
			return is(other.cidr.Addr().Is4() == (entity == "world-ipv4"))
		}
		return is(outside)
	case "cluster":
		return is(!outside)
	}
	if !slices.Contains(knownEntities, entity) {
		return maybe
	}
	return is(other.entity == entity)
}

func is(b bool) answer {
	if b {
		return yes
	}
	return no
}

// rangeMatches judges an address range. Cilium never applies one to pods.
func (p *peer) rangeMatches(other *party) answer {
	switch {
	case other.cidr.IsValid():
		inside := func(outer netip.Prefix) bool {
			return outer.Bits() <= other.cidr.Bits() && outer.Contains(other.cidr.Addr())
		}
		return is(inside(p.cidr) && !slices.ContainsFunc(p.except, inside))
	case other.entity == entityWorld || other.host != "":
		return is(p.cidr.Bits() == 0)
	case other.entity == "kube-apiserver" || other.entity == "host" || other.entity == "remote-node":
		return maybe // It depends on where the API server is and on how Cilium is set up.
	}
	return no
}

// hostCovers tells whether a host name, which may have *, includes all of another one.
func hostCovers(pattern, host string) bool {
	if pattern == host || pattern == "*" {
		return true
	}
	if strings.Contains(host, "*") {
		return false
	}
	expression := strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `[-a-z0-9_]*`)
	matched, err := regexp.MatchString("^"+expression+"$", host)
	return err == nil && matched
}

// namespaceNobodyDeclared stands for one that somebody makes tomorrow.
const namespaceNobodyDeclared = "a-namespace-nobody-declared"

// partition puts pods that no policy can tell apart into one party. mentioned holds the
// labels that policies ask for, with the values.
type partition struct {
	mentioned map[string]map[string]bool
	// presence holds the labels for which it matters whether a pod has them at all.
	presence   map[string]bool
	namedPorts map[string]bool
	parties    map[string]*party
	services   map[string]map[string]bool // by party: what its pods say they are
}

func (c *partition) mention(key string, values ...string) {
	if c.mentioned[key] == nil {
		c.mentioned[key] = map[string]bool{}
	}
	for _, value := range values {
		c.mentioned[key][value] = true
	}
}

func (c *partition) mentionSelector(s *selector) {
	if s == nil {
		return
	}
	for _, t := range s.terms {
		c.mention(t.key, t.values...)
		if t.operator != metav1.LabelSelectorOpIn && t.operator != metav1.LabelSelectorOpNotIn {
			c.presence[t.key] = true
		}
	}
}

func (c *partition) mentionRules(r rules) {
	for _, rule := range r.list {
		for _, p := range rule.peers {
			c.mentionSelector(p.selector)
		}
		for _, port := range rule.ports {
			if port.name != "" {
				c.namedPorts[port.name] = true
			}
		}
	}
}

// serviceLabels are where pods say what they are, in the order people look.
var serviceLabels = []string{"app", "app.kubernetes.io/name", "k8s-app"}

// add puts a pod into its party. running is its name, or "" for one that doesn't exist.
func (c *partition) add(namespace *corev1.Namespace, labels map[string]string, ports map[string][]portRange, account, running string) {
	all := podLabels(namespace, labels, account)
	var key strings.Builder
	for _, label := range sortedKeys(c.mentioned) {
		value, exists := all[label]
		switch {
		case !exists:
		case c.mentioned[label][value]:
			fmt.Fprintf(&key, "%s=%s\n", label, value)
		case c.presence[label]:
			fmt.Fprintf(&key, "%s\n", label)
		}
	}
	for _, name := range sortedKeys(c.namedPorts) {
		if running != "" {
			fmt.Fprintf(&key, "port %s=%v\n", name, ports[name])
		}
	}
	id := key.String()
	p := c.parties[id]
	if p == nil {
		p = &party{namespace: namespace.Name, labels: all, ports: ports}
		c.parties[id], c.services[id] = p, map[string]bool{}
	}
	if running != "" {
		p.running = append(p.running, namespace.Name+"/"+running)
	}
	service := ""
	if cluster := labels[compiler.LabelCluster]; c.mentioned[compiler.LabelCluster][cluster] && labels["app"] == compiler.DatabasePods[0] {
		service = cluster // All databases have the same label "app".
	}
	for _, label := range serviceLabels {
		if service == "" {
			service = labels[label]
		}
	}
	c.services[id][service] = true
}

func podLabels(namespace *corev1.Namespace, labels map[string]string, account string) map[string]string {
	all := map[string]string{namespaceLabel: namespace.Name, serviceAccountLabel: account}
	maps.Copy(all, labels)
	for key, value := range namespace.Labels {
		all[namespaceLabelPrefix+key] = value
	}
	all[namespaceLabelPrefix+corev1.LabelMetadataName] = namespace.Name
	return all
}

func aboutNamespace(key string) bool {
	return key == namespaceLabel || strings.HasPrefix(key, namespaceLabelPrefix)
}

// maxExamples limits the combinations of values that one selector can ask for.
const maxExamples = 200

// addExamples adds the pods in a namespace that a selector asks for, whether they run or
// not: a rule for pods that aren't there is a path for whoever starts one.
func (c *partition) addExamples(namespace *corev1.Namespace, s *selector) {
	examples := []map[string]string{{}}
	for _, t := range s.terms {
		values := t.values
		if t.operator == metav1.LabelSelectorOpExists {
			values = []string{"any"}
		}
		if aboutNamespace(t.key) || strings.HasPrefix(t.key, reserved) ||
			t.operator != metav1.LabelSelectorOpIn && t.operator != metav1.LabelSelectorOpExists {
			continue
		}
		var next []map[string]string
		for _, example := range examples {
			for _, value := range values {
				if len(next) >= maxExamples {
					break
				}
				one := maps.Clone(example)
				one[t.key] = value
				next = append(next, one)
			}
		}
		examples = next
	}
	for _, labels := range examples {
		account := labels[serviceAccountLabel]
		if account == "" {
			account = "default"
		}
		c.add(namespace, labels, nil, account, "")
	}
}

// exampleNamespace returns a namespace that a selector asks for, made up from its words.
func exampleNamespace(s *selector) *corev1.Namespace {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaceNobodyDeclared, Labels: map[string]string{}}}
	for _, t := range s.terms {
		value := "any"
		switch {
		case t.operator == metav1.LabelSelectorOpIn && len(t.values) > 0:
			value = t.values[0]
		case t.operator != metav1.LabelSelectorOpExists:
			continue
		}
		if label, ok := strings.CutPrefix(t.key, namespaceLabelPrefix); ok {
			ns.Labels[label] = value
			if label == corev1.LabelMetadataName {
				ns.Name = value
			}
		} else if t.key == namespaceLabel && t.operator == metav1.LabelSelectorOpIn {
			ns.Name = value
		}
	}
	return ns
}

// namespaceTerms is the part of a selector about the namespace of a pod.
func namespaceTerms(s *selector) *selector {
	part := &selector{}
	for _, t := range s.terms {
		if aboutNamespace(t.key) {
			part.terms = append(part.terms, t)
		}
	}
	return part
}

// findParties lists the ends of all paths that can start or end in the namespaces that
// are mine: the pods inside, and everything outside.
func findParties(in *Input, policies []policy, mine map[string]string, declared []declaration) (inside, outside []*party) {
	c := &partition{mentioned: map[string]map[string]bool{}, presence: map[string]bool{}, namedPorts: map[string]bool{},
		parties: map[string]*party{}, services: map[string]map[string]bool{}}
	for i := range policies {
		c.mentionSelector(&policies[i].subject)
		c.mentionRules(policies[i].ingress)
		c.mentionRules(policies[i].egress)
	}
	for i := range declared {
		c.mentionSelector(declared[i].from.selector)
		c.mentionSelector(declared[i].to.selector)
	}
	known := map[string]*corev1.Namespace{}
	for i := range in.Namespaces {
		known[in.Namespaces[i].Name] = &in.Namespaces[i]
		if mine[in.Namespaces[i].Name] != "" {
			c.mention(namespaceLabel, in.Namespaces[i].Name)
		}
	}
	nobody := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaceNobodyDeclared}}
	names, own := sortedKeys(known), sortedKeys(mine)
	labels := map[string]map[string]string{} // Made once: there are many policies to try them on.
	for _, name := range names {
		labels[name] = podLabels(known[name], nil, "")
	}
	c.add(nobody, nil, nil, "default", "")
	for _, name := range names {
		c.add(known[name], nil, nil, "default", "")
	}

	// A selector is tried on the namespaces there are, on one nobody declared, and if it
	// asks for another one, on that.
	example := func(s *selector) {
		if s == nil || s.mentions(reserved) {
			return
		}
		where, found := namespaceTerms(s), false
		for _, name := range names {
			if where.matches(labels[name]) != no {
				found = true
				c.addExamples(known[name], s)
			}
		}
		if where.matches(podLabels(nobody, nil, "")) != no {
			c.addExamples(nobody, s)
		} else if !found {
			c.addExamples(exampleNamespace(s), s)
		}
	}
	hosts := map[string]bool{}
	ranges := peersOf(policies, func(where *selector) bool {
		return slices.ContainsFunc(own, func(name string) bool { return where.matches(labels[name]) != no })
	}, example, hosts)
	for i := range declared {
		example(declared[i].from.selector)
		example(declared[i].to.selector)
		if host := declared[i].to.host; host != "" {
			hosts[host] = true
		}
	}
	for i := range in.Pods {
		pod := &in.Pods[i]
		if known[pod.Namespace] != nil && !pod.Spec.HostNetwork && !finished(pod) {
			c.add(known[pod.Namespace], pod.Labels, namedPorts(pod), pod.Spec.ServiceAccountName, pod.Name)
		}
	}

	c.nameAll(known)
	for _, id := range sortedKeys(c.parties) {
		if p := c.parties[id]; mine[p.namespace] != "" {
			inside = append(inside, p)
		} else {
			outside = append(outside, p)
		}
	}
	outside = append(outside, notPods(ranges, hosts)...)
	return inside, outside
}

// peersOf calls example for every selector in the policies that concern a namespace, adds the
// names of hosts to hosts, and returns the address ranges.
func peersOf(policies []policy, concerned func(where *selector) bool, example func(*selector), hosts map[string]bool) (ranges []peer) {
	for i := range policies {
		p := &policies[i]
		if !concerned(namespaceTerms(&p.subject)) {
			continue
		}
		example(&p.subject)
		for _, r := range slices.Concat(p.ingress.list, p.egress.list) {
			for _, other := range r.peers {
				example(other.selector)
				if other.host != "" {
					hosts[other.host] = true
				}
				if other.cidr.IsValid() && (other.cidr.Bits() > 0 || len(other.except) > 0) &&
					!slices.ContainsFunc(ranges, func(o peer) bool { return o.cidr == other.cidr && slices.Equal(o.except, other.except) }) {
					ranges = append(ranges, other)
				}
			}
		}
	}
	return ranges
}

// notPods lists the ends that aren't pods.
func notPods(ranges []peer, hosts map[string]bool) []*party {
	parties := make([]*party, 0, len(entityNames)+len(ranges)+len(hosts))
	for _, entity := range sortedKeys(entityNames) {
		parties = append(parties, entityParty(entity))
	}
	for _, r := range ranges {
		name := "addresses " + r.cidr.String()
		if len(r.except) > 0 {
			except := make([]string, 0, len(r.except))
			for _, prefix := range r.except {
				except = append(except, prefix.String())
			}
			name += " except " + redact.Join(except, " and ")
		}
		parties = append(parties, &party{cidr: r.cidr, except: r.except, name: name})
	}
	for _, host := range sortedKeys(hosts) {
		parties = append(parties, &party{host: host, name: host})
	}
	return parties
}

func finished(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed
}

func namedPorts(pod *corev1.Pod) map[string][]portRange {
	ports := map[string][]portRange{}
	for _, container := range pod.Spec.Containers {
		for _, port := range container.Ports {
			if port.Name == "" {
				continue
			}
			protocol := string(port.Protocol)
			if protocol == "" {
				protocol = "TCP"
			}
			number := int(port.ContainerPort)
			ports[port.Name] = append(ports[port.Name], portRange{protocol: protocol, first: number, last: number})
		}
	}
	return ports
}

// noneRuns follows a name that pods which do run have too.
const noneRuns = " (none runs now)"

// nameAll gives the parties names for people: the namespace, and the service if all pods
// in it have the same one.
func (c *partition) nameAll(known map[string]*corev1.Namespace) {
	const others = " (other pods)"
	count := map[string]int{}
	for id, p := range c.parties {
		p.place = p.namespace
		if !c.mentioned[namespaceLabel][p.namespace] && !c.mentioned[namespaceLabelPrefix+corev1.LabelMetadataName][p.namespace] {
			// No policy names this one, so it stands for all that are like it.
			p.place, p.namespace = "any other namespace", namespaceNobodyDeclared
			for _, key := range sortedKeys(p.labels) {
				label, ok := strings.CutPrefix(key, namespaceLabelPrefix)
				if ok && label != corev1.LabelMetadataName && c.mentioned[key][p.labels[key]] {
					p.place = "namespaces labelled " + label + "=" + p.labels[key]
				}
			}
		} else if known[p.namespace] == nil {
			p.place += " (a namespace that doesn't exist now)"
		}
		p.name = p.place + others
		if services := sortedKeys(c.services[id]); len(services) == 1 && services[0] != "" &&
			slices.ContainsFunc(append([]string{compiler.LabelCluster}, serviceLabels...), func(label string) bool { return c.mentioned[label][services[0]] }) {
			p.name = p.place + "/" + services[0]
		}
		count[p.name]++
	}
	places := map[string]int{}
	for _, p := range c.parties {
		places[p.place]++
	}
	for _, p := range c.parties {
		if places[p.place] == 1 && p.name == p.place+others {
			p.name = p.place + allPods
		}
	}
	shared := count
	count = map[string]int{}
	for _, p := range c.parties {
		if shared[p.name] > 1 && len(p.running) == 0 {
			if labelled := c.labelsOf(p); labelled != "" && strings.HasSuffix(p.name, others) {
				p.name = strings.TrimSuffix(p.name, others) + labelled
			} else {
				p.name += noneRuns
			}
		}
		count[p.name]++
	}
	for _, p := range c.parties {
		if count[p.name] == 1 {
			continue
		}
		if labelled := c.labelsOf(p); labelled != "" {
			p.name = strings.TrimSuffix(p.name, others) + labelled
		}
	}
}

// labelsOf names the labels of a party that some policy asks for, except those that say
// in which namespace it is.
func (c *partition) labelsOf(p *party) string {
	var labels []string
	for _, key := range sortedKeys(p.labels) {
		switch value := p.labels[key]; {
		case aboutNamespace(key):
		case c.mentioned[key][value]:
			labels = append(labels, key+"="+value)
		case c.presence[key]:
			labels = append(labels, key)
		}
	}
	if len(labels) == 0 {
		return ""
	}
	return " (pods labelled " + redact.Join(labels, ", ") + ")"
}
