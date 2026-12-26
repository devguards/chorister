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
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/chorister-dev/chorister/internal/redact"
)

// OpensNothing is what Opens says of a policy that opens no way.
const OpensNothing = "opens nothing"

// Opens says in words what one policy opens, like "lets in namespace outside, any port".
// It is for policies that are gone, which Compare can't look at any more. An empty text
// means that nobody can tell, not that it opens nothing.
func Opens(o *unstructured.Unstructured) string {
	var policies []policy
	if o.GetKind() == kindNetworkPolicy {
		p := networkingv1.NetworkPolicy{}
		if o.Object["spec"] == nil || runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &p) != nil {
			return ""
		}
		policies = []policy{readNetworkPolicy(&p)}
	} else {
		policies = readCiliumPolicy(o)
	}
	if len(policies) == 0 {
		return ""
	}
	var words []string
	for i := range policies {
		for _, side := range []struct {
			verb  string
			rules rules
		}{{"lets in", policies[i].ingress}, {"lets out to", policies[i].egress}} {
			for j := range side.rules.list {
				r := &side.rules.list[j]
				if r.deny {
					continue
				}
				if r.anywhere {
					return ""
				}
				words = addOnce(words, fmt.Sprintf("%s %s, %s", side.verb, r.peerWords(), r.portWords()))
			}
		}
	}
	if len(words) == 0 {
		return OpensNothing
	}
	return redact.Join(words, "; ")
}

func (r *rule) peerWords() string {
	if r.anyPeer {
		return "everybody"
	}
	var words []string
	for i := range r.peers {
		p := &r.peers[i]
		except := ""
		if len(p.except) > 0 {
			except = " with exceptions"
		}
		switch {
		case p.selector != nil:
			words = addOnce(words, p.selector.words())
		case p.host != "":
			words = addOnce(words, p.host)
		case p.entity == "all":
			words = addOnce(words, "everybody")
		case p.entity == "cluster":
			words = addOnce(words, "everything in the cluster")
		case p.entity != "":
			name := entityNames[p.entity]
			if name == "" {
				name = p.entity
			}
			words = addOnce(words, name)
		case p.cidr.Bits() == 0:
			words = addOnce(words, "the internet"+except)
		default:
			words = addOnce(words, "the addresses "+p.cidr.String()+except)
		}
	}
	return redact.Join(words, " and ")
}

func (r *rule) portWords() string {
	if r.ports == nil {
		return "any port"
	}
	var words []string
	for _, p := range r.ports {
		word := p.protocol
		switch {
		case p.protocol == "ICMP":
		case p.name != "":
			word += " " + p.name
		case p.first == 1 && p.last == maxPort:
			word += " all"
		case p.first == p.last:
			word += fmt.Sprintf(" %d", p.first)
		default:
			word += fmt.Sprintf(" %d-%d", p.first, p.last)
		}
		if len(p.limit) > 0 {
			word += " (only some requests)"
		}
		words = addOnce(words, word)
	}
	return redact.Join(words, ", ")
}

// words names the pods that a selector is about.
func (s *selector) words() string {
	place, labels := "every namespace", []string{}
	for _, t := range s.terms {
		key, ofNamespace := strings.CutPrefix(t.key, namespaceLabelPrefix)
		named := t.operator == metav1.LabelSelectorOpIn && (t.key == namespaceLabel || ofNamespace && key == corev1.LabelMetadataName)
		text := key + "=" + redact.Join(t.values, " or ")
		switch t.operator {
		case metav1.LabelSelectorOpNotIn:
			text = key + " not " + redact.Join(t.values, " or ")
		case metav1.LabelSelectorOpExists:
			text = key
		case metav1.LabelSelectorOpDoesNotExist:
			text = "no " + key
		}
		switch {
		case named:
			place = "namespace " + redact.Join(t.values, " or ")
		case ofNamespace:
			place = "namespaces labelled " + text
		case t.key == namespaceLabel && t.operator == metav1.LabelSelectorOpExists:
		default:
			labels = append(labels, text)
		}
	}
	if len(labels) > 0 {
		return "the pods labelled " + redact.Join(slices.Compact(labels), ", ") + " in " + place
	}
	return place
}
