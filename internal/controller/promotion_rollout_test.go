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
		if by := takenOver(&test.old, test.comes); !slices.Equal(by, test.by) {
			t.Errorf("%s: taken over by %q, want %q", test.name, by, test.by)
		}
	}
}
