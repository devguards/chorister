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
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// denyJudgement says what the NetworkPolicies of one namespace leave open.
type denyJudgement struct {
	broken   []string // undoes the default deny
	unclear  []string // nobody can tell from the policy alone
	declared []string // open to everybody because a ChoNetwork says so
}

// judgePolicies tells whether a set of policies in one namespace denies by
// default. Policies only ever add access, so one that lets anybody in undoes the
// deny for the pods it selects, on whichever ports. An exception has to say who
// it is for.
func judgePolicies(policies []networkingv1.NetworkPolicy, networks []choristerv1alpha1.ChoNetwork) denyJudgement {
	var j denyJudgement
	denied := map[networkingv1.PolicyType]bool{}
	ranges := map[networkingv1.PolicyType][]addressRange{}
	for i := range policies {
		policy := &policies[i]
		for _, t := range policy.Spec.PolicyTypes {
			denied[t] = denied[t] || selectsAll(&policy.Spec.PodSelector)
		}
		for _, rule := range policy.Spec.Ingress {
			if network := declaringNetwork(policy.Name, rule, networks); network != nil {
				j.declared = append(j.declared, fmt.Sprintf("open to the internet on TCP port %d, declared by ChoNetwork %s",
					network.Spec.Ingress.Port, network.Name))
				continue
			}
			ranges[networkingv1.PolicyTypeIngress] = append(ranges[networkingv1.PolicyTypeIngress],
				j.addRule(policy.Name, "ingress", rule.From, len(rule.Ports) > 0)...)
		}
		for _, rule := range policy.Spec.Egress {
			// The default-deny policy of chorister itself lets DNS go anywhere.
			if onlyPort(rule.Ports, 53, corev1.ProtocolUDP, corev1.ProtocolTCP) {
				continue
			}
			ranges[networkingv1.PolicyTypeEgress] = append(ranges[networkingv1.PolicyTypeEgress],
				j.addRule(policy.Name, "egress", rule.To, len(rule.Ports) > 0)...)
		}
	}
	for _, t := range []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress} {
		j.addRanges(strings.ToLower(string(t)), ranges[t])
		if !denied[t] {
			j.broken = append(j.broken, "no policy denies "+strings.ToLower(string(t))+" for all pods")
		}
	}
	return j
}

// addRule judges the peers of one rule. It returns the address ranges among
// them: those can only be judged together, as two halves make a whole.
func (j *denyJudgement) addRule(policy, direction string, peers []networkingv1.NetworkPolicyPeer, limitedPorts bool) []addressRange {
	anybody := "allows all " + direction
	if limitedPorts {
		anybody = "allows " + direction + " with anybody, limited only by port"
	}
	if len(peers) == 0 {
		j.broken = addOnce(j.broken, "policy "+policy+" "+anybody)
	}
	var ranges []addressRange
	for _, peer := range peers {
		if peer.IPBlock != nil {
			prefix, err := netip.ParsePrefix(peer.IPBlock.CIDR)
			if err != nil {
				j.unclear = addOnce(j.unclear, fmt.Sprintf("policy %s has an address range that can't be read: %q", policy, peer.IPBlock.CIDR))
			} else if !prefix.IsSingleIP() {
				ranges = append(ranges, addressRange{prefix.Masked(), policy})
			}
			continue
		}
		open, doubt := judgeSelectors(peer)
		if open {
			j.broken = addOnce(j.broken, "policy "+policy+" "+anybody)
		}
		if doubt != "" {
			j.unclear = addOnce(j.unclear, fmt.Sprintf("policy %s allows %s with %s", policy, direction, doubt))
		}
	}
	return ranges
}

// judgeSelectors tells whether a peer is open to anybody or, if that can't be
// told, what the doubt is. Both are zero for a peer that says who it is.
func judgeSelectors(peer networkingv1.NetworkPolicyPeer) (open bool, doubt string) {
	if peer.NamespaceSelector == nil {
		if peer.PodSelector == nil {
			return false, "a peer it doesn't describe"
		}
		return false, "" // Pods of the same namespace.
	}
	namespaces, err := metav1.LabelSelectorAsSelector(peer.NamespaceSelector)
	if err != nil {
		return false, "namespaces that can't be told: " + err.Error()
	}
	pods := labels.Everything()
	if peer.PodSelector != nil {
		if pods, err = metav1.LabelSelectorAsSelector(peer.PodSelector); err != nil {
			return false, "pods that can't be told: " + err.Error()
		}
	}
	// A namespace nobody thought of has only the label Kubernetes gives it, and
	// a pod may have none. What selects those selects anybody.
	if namespaces.Matches(labels.Set{corev1.LabelMetadataName: "a-namespace-nobody-declared"}) {
		if pods.Matches(labels.Set{}) {
			return true, ""
		}
		return false, "pods of any namespace that carry certain labels"
	}
	if _, named := peer.NamespaceSelector.MatchLabels[corev1.LabelMetadataName]; named {
		return false, ""
	}
	if slices.ContainsFunc(peer.NamespaceSelector.MatchExpressions, func(r metav1.LabelSelectorRequirement) bool {
		return r.Key == corev1.LabelMetadataName && r.Operator == metav1.LabelSelectorOpIn
	}) {
		return false, ""
	}
	return false, "namespaces chosen by labels that any namespace can carry"
}

type addressRange struct {
	netip.Prefix
	policy string
}

// addRanges judges all address ranges of one direction. Together more than one
// /8 network is open to the world. Of a smaller range nobody can tell whether
// it is a partner's network or the one all pods of the cluster are in.
// Exceptions within a range are not subtracted.
func (j *denyJudgement) addRanges(direction string, ranges []addressRange) {
	if len(ranges) == 0 {
		return
	}
	slices.SortStableFunc(ranges, func(a, b addressRange) int { return cmp.Compare(a.Bits(), b.Bits()) })
	var counted []addressRange
	var policies []string
	share := map[bool]float64{} // of all addresses, for IPv4 and for IPv6
	for _, r := range ranges {
		policies = addOnce(policies, r.policy)
		if slices.ContainsFunc(counted, func(c addressRange) bool { return c.Overlaps(r.Prefix) }) {
			continue
		}
		counted = append(counted, r)
		share[r.Addr().Is4()] += math.Pow(2, -float64(r.Bits()))
	}
	text := fmt.Sprintf("policy %s allows %s with %d address range(s), the widest %s",
		strings.Join(policies, " and "), direction, len(counted), counted[0].Prefix)
	if max(share[true], share[false]) > 1.0/256 {
		j.broken = append(j.broken, text)
	} else {
		j.unclear = append(j.unclear, text)
	}
}

// declaringNetwork returns the ChoNetwork that asked for a rule which lets in
// everybody, if the rule opens no more than was declared and chorister accepted.
func declaringNetwork(policy string, rule networkingv1.NetworkPolicyIngressRule, networks []choristerv1alpha1.ChoNetwork) *choristerv1alpha1.ChoNetwork {
	for i := range networks {
		n := &networks[i]
		// The name the ChoNetwork controller gives the policy.
		if policy == n.Name+"-ingress" && len(rule.From) == 0 && n.Status.Ready &&
			n.Spec.Ingress != nil && n.Spec.Ingress.From == "internet" &&
			onlyPort(rule.Ports, n.Spec.Ingress.Port, corev1.ProtocolTCP) {
			return n
		}
	}
	return nil
}

// onlyPort tells whether a rule is limited to one port of the given protocols.
func onlyPort(ports []networkingv1.NetworkPolicyPort, number int, protocols ...corev1.Protocol) bool {
	for _, p := range ports {
		protocol := corev1.ProtocolTCP
		if p.Protocol != nil {
			protocol = *p.Protocol
		}
		if p.Port == nil || p.Port.Type != intstr.Int || p.Port.IntValue() != number || p.EndPort != nil ||
			!slices.Contains(protocols, protocol) {
			return false
		}
	}
	return len(ports) > 0
}

func selectsAll(s *metav1.LabelSelector) bool {
	return len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0
}

func addOnce(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}
