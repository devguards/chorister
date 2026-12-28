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
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestTakenOver(t *testing.T) {
	open := func(path string) choristerv1alpha1.NetworkRouteSpec {
		return choristerv1alpha1.NetworkRouteSpec{Path: path, Auth: "none"}
	}
	network := func(name string, hosts []string, routes ...choristerv1alpha1.NetworkRouteSpec) choristerv1alpha1.ChoNetwork {
		n := choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if len(routes) > 0 {
			n.Spec.Ingress = &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 8080, Routes: routes}
		}
		if len(hosts) > 0 {
			n.Spec.Egress = &choristerv1alpha1.NetworkEgressSpec{Allowlist: hosts}
		}
		return n
	}
	bank := []string{"bank.example.com"}
	for _, test := range []struct {
		name  string
		old   choristerv1alpha1.ChoNetwork
		comes []choristerv1alpha1.ChoNetwork
		by    []string
	}{
		{"nothing comes", network("web", nil, open("/a")), nil, nil},
		{"all of it", network("web", bank, open("/a")), []choristerv1alpha1.ChoNetwork{network("shop", bank, open("/a"), open("/b"))}, []string{"shop"}},
		{"by two", network("web", nil, open("/a"), open("/b")), []choristerv1alpha1.ChoNetwork{network("one", nil, open("/a")), network("two", nil, open("/b"))}, []string{"one", "two"}},
		{"a path closes", network("web", nil, open("/a"), open("/admin")), []choristerv1alpha1.ChoNetwork{network("shop", nil, open("/a"))}, nil},
		{"a path asks for a login from now on", network("web", nil, open("/a")), []choristerv1alpha1.ChoNetwork{network("shop", nil, choristerv1alpha1.NetworkRouteSpec{Path: "/a"})}, nil},
		{"an outside host closes", network("web", bank, open("/a")), []choristerv1alpha1.ChoNetwork{network("shop", nil, open("/a"))}, nil},
		{"only an outside host", network("web", bank), []choristerv1alpha1.ChoNetwork{network("shop", bank)}, nil},
		{"no open path", network("web", nil, choristerv1alpha1.NetworkRouteSpec{Path: "/a"}), []choristerv1alpha1.ChoNetwork{network("shop", nil, open("/a"))}, nil},
	} {
		// Every second one is changed.
		content := &choristerv1alpha1.PromotionContent{}
		for i, n := range test.comes {
			content.Resources = append(content.Resources, choristerv1alpha1.PromotedResource{Kind: "ChoCompute", Name: n.Name}, choristerv1alpha1.PromotedResource{Kind: "ChoNetwork", Name: n.Name})
			if i%2 == 0 {
				content.Changes = append(content.Changes, choristerv1alpha1.ComponentChange{Kind: "ChoCompute", Name: n.Name})
			}
		}
		changed, others := takenOver(&test.old, test.comes, content)
		by := make([]string, 0, len(changed)+len(others))
		for _, r := range slices.Concat(changed, others) {
			by = append(by, r.Name)
		}
		if !slices.Equal(by, test.by) || len(changed) != (len(by)+1)/2 {
			t.Errorf("%s: taken over by %q, of which %d are changed, want %q", test.name, by, len(changed), test.by)
		}
	}
}
