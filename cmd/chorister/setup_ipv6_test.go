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

package main

import (
	"bytes"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestSetupSaysThatIPv6WasNeverTried(t *testing.T) {
	pod := func(name string, onNode bool, addresses ...string) client.Object {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: name},
			Spec: corev1.PodSpec{HostNetwork: onNode}}
		for _, address := range addresses {
			p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: address})
		}
		return p
	}
	const four, six = "10.0.0.7", "fd00::7"
	for name, test := range map[string]struct {
		pods []client.Object
		says string // empty: nothing at all
	}{
		"IPv4": {pods: []client.Object{pod("dns", false, four)}},
		"IPv6": {pods: []client.Object{pod("dns", false, six)},
			says: "pods have only IPv6 addresses here. Nobody has tried"},
		"both": {pods: []client.Object{pod("dns", false, four, six)},
			says: "pods have IPv4 and IPv6 addresses here. Nobody has tried"},
		"both, since a while": {pods: []client.Object{pod("a", false, four), pod("b", false, four, six)},
			says: "pods have IPv4 and IPv6 addresses here. Nobody has tried"},
		"IPv6 only between nodes":    {pods: []client.Object{pod("dns", false, four), pod("proxy", true, four, six)}},
		"no pod":                     {says: "no pod has an address of its own yet, so setup can't tell"},
		"a pod that hasn't begun":    {pods: []client.Object{pod("dns", false)}, says: "so setup can't tell"},
		"only pods of nodes, so far": {pods: []client.Object{pod("proxy", true, four)}, says: "so setup can't tell"},
	} {
		t.Run(name, func(t *testing.T) {
			scheme, err := newCLIScheme()
			if err != nil {
				t.Fatal(err)
			}
			out := &bytes.Buffer{}
			i := &installer{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(test.pods...).Build(), out: out}
			if err := i.checkIPv6(t.Context()); err != nil {
				t.Fatal(err)
			}
			if test.says == "" && out.Len() > 0 || !strings.Contains(out.String(), test.says) {
				t.Errorf("want %q, got\n%s", test.says, out)
			}
		})
	}
}
