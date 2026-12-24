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
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

func TestSetupFindsTheDNSServers(t *testing.T) {
	scheme, err := newCLIScheme()
	if err != nil {
		t.Fatal(err)
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}}
	service := func(namespace, name, ip string, target intstr.IntOrString, labels map[string]string) client.Object {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: corev1.ServiceSpec{ClusterIPs: []string{ip}, Selector: labels,
				Ports: []corev1.ServicePort{{Name: "metrics", Port: 9154, Protocol: corev1.ProtocolTCP},
					{Name: "dns", Port: 53, Protocol: corev1.ProtocolUDP, TargetPort: target}}}}
	}
	kubeDNS := service("kube-system", "kube-dns", "10.96.0.10", intstr.FromInt(53),
		map[string]string{"k8s-app": "kube-dns"})
	openshift := []client.Object{node, service("shop-web", "web", "172.30.0.11", intstr.FromInt(1),
		map[string]string{"app": "web"}),
		service("openshift-dns", "dns-default", "172.30.0.10", intstr.FromString("dns"), map[string]string{"dns": "default"}),
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "openshift-dns", Name: "dns-default-x",
			Labels: map[string]string{discoveryv1.LabelServiceName: "dns-default"}},
			AddressType: discoveryv1.AddressTypeIPv4, Ports: []discoveryv1.EndpointPort{{Name: ptr.To("metrics"),
				Port: ptr.To(int32(9154))}, {Name: ptr.To("dns"), Port: ptr.To(int32(5353))}}}}
	cache := func(onNode bool) client.Object {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cache",
			Labels: map[string]string{"k8s-app": "node-local-dns"}}, Spec: corev1.PodSpec{HostNetwork: onNode}}
	}
	cluster := func(dns *choristerv1alpha1.DNSSpec) client.Object {
		return &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "main"},
			Spec: choristerv1alpha1.ChoClusterSpec{DNS: dns}}
	}
	answers := func(domain string, servers ...string) string {
		return fmt.Sprintf("DNS: names of the cluster end in %s, and %s answers\n", domain, strings.Join(servers, " or "))
	}
	const usual, own = "port 53 of the pods k8s-app=kube-dns in kube-system",
		"port 5353 of the pods dns=default in openshift-dns"

	for name, test := range map[string]struct {
		objects     []client.Object
		domain, ask string // what the node says; no domain means that it doesn't answer
		says        []string
		only        bool   // says is all it says
		creates     string // the setting of a new ChoCluster
	}{
		"as usual": {objects: []client.Object{node, kubeDNS}, domain: "cluster.local", ask: "10.96.0.10",
			says: []string{answers("cluster.local", usual)}, only: true},
		"another domain": {objects: []client.Object{node, kubeDNS}, domain: "corp.example.", ask: "10.96.0.10",
			says: []string{answers("corp.example", usual)}, only: true, creates: "corp.example kube-system:53"},
		"OpenShift": {objects: openshift, domain: "cluster.local", ask: "172.30.0.10",
			says: []string{answers("cluster.local", own)}, only: true, creates: "cluster.local openshift-dns:5353"},
		"a node that says nothing": {objects: openshift, says: []string{answers("cluster.local", own),
			"couldn't find out what names of the cluster end in, because node n1 doesn't tell its settings (forbidden). It " +
				"assumes cluster.local"}, creates: "cluster.local openshift-dns:5353"},
		"nothing to find": {says: []string{answers("cluster.local", usual), "the cluster has no nodes",
			"couldn't find the pods that answer"}},
		"a cache as pods": {objects: []client.Object{node, kubeDNS, cache(false)}, domain: "cluster.local", ask: "10.96.0.10",
			says: []string{answers("cluster.local", usual, "port 53 of the pods k8s-app=node-local-dns in kube-system")},
			only: true, creates: "cluster.local kube-system:53 kube-system:53"},
		"a cache on the node": {objects: []client.Object{node, kubeDNS, cache(true)}, domain: "cluster.local",
			ask: "169.254.20.10",
			says: []string{answers("cluster.local", usual),
				"there is a cache on the network of the nodes, at 169.254.20.10. Domains can't ask it"}},
		"a cache on the node at the address of the service": {objects: []client.Object{node, kubeDNS, cache(true)},
			domain: "cluster.local", ask: "10.96.0.10",
			says: []string{answers("cluster.local", usual),
				"there is a cache on the network of the nodes. Domains can't ask it"}},
		"a ChoCluster that says otherwise": {objects: append([]client.Object{cluster(nil)}, openshift...),
			domain: "cluster.local", ask: "172.30.0.10",
			says: []string{answers("cluster.local", own), "the ChoCluster main says something else: names of the cluster end " +
				"in cluster.local, and " + usual,
				`kubectl patch chocluster main --type merge -p '{"spec":{"dns":{"clusterDomain":"cluster.local",` +
					`"servers":[{"namespace":"openshift-dns","podLabels":{"dns":"default"},"port":5353}]}}}'`}},
		"a ChoCluster that says the same, and a node that says nothing": {
			objects: append([]client.Object{cluster(&choristerv1alpha1.DNSSpec{ClusterDomain: "corp.example",
				Servers: []choristerv1alpha1.DNSServer{{Namespace: "openshift-dns", PodLabels: map[string]string{"dns": "default"},
					Port: 5353}}})}, openshift...),
			says: []string{answers("corp.example", own) + "DNS: setup couldn't find out what names of the cluster end in, " +
				"because node n1 doesn't tell its settings (forbidden). It assumes corp.example\n"}, only: true},
	} {
		t.Run(name, func(t *testing.T) {
			out := &bytes.Buffer{}
			i := &installer{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(test.objects...).Build(), out: out,
				nodeConfig: func(context.Context, string) ([]byte, error) {
					if test.domain == "" {
						return nil, errors.New("forbidden")
					}
					return fmt.Appendf(nil, `{"kubeletconfig": {"clusterDomain": %q, "clusterDNS": [%q]}}`, test.domain, test.ask), nil
				}}
			if err := i.checkDNS(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, want := range test.says {
				if !strings.Contains(out.String(), want) {
					t.Errorf("%q isn't in\n%s", want, out)
				}
			}
			if test.only && out.String() != test.says[0] {
				t.Errorf("want nothing but %q, got\n%s", test.says[0], out)
			}
			creates := ""
			if i.dns != nil {
				creates = i.dns.ClusterDomain
				for _, s := range i.dns.Servers {
					creates += fmt.Sprintf(" %s:%d", s.Namespace, s.Port)
				}
			}
			if creates != test.creates {
				t.Errorf("a new ChoCluster gets %q, want %q", creates, test.creates)
			}
		})
	}
}
