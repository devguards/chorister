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
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// clusterOf is the cluster of an input, where chorister has on record what it wrote.
func clusterOf(in *Input) *Cluster {
	written := map[string]string{}
	for i := range in.NetworkPolicies {
		if p := &in.NetworkPolicies[i]; p.Name != "bad" {
			written[kindNetworkPolicy+"/"+p.Namespace+"/"+p.Name] = "x"
		}
	}
	for i := range in.CiliumPolicies {
		if p := &in.CiliumPolicies[i]; p.GetName() != "bad" {
			written[p.GetKind()+"/"+p.GetNamespace()+"/"+p.GetName()] = "x"
		}
	}
	for i := range in.Applications {
		if in.Applications[i].Name == in.App.Name {
			in.Applications[i].Status.Rules = &choristerv1alpha1.NetworkRules{Written: written}
		}
	}
	return &Cluster{shared: *in, counts: func(app *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication { return app }}
}

func TestCauses(t *testing.T) {
	const (
		meta  = "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: bad, namespace: "
		opens = "{fromEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': outside}}], toPorts: [{ports: [{port: '9090', protocol: TCP}]}]}"
	)
	hostNetwork := func(in *Input) {
		in.Pods = append(in.Pods, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: web}, Spec: corev1.PodSpec{HostNetwork: true, NodeName: "n1"}})
	}
	for _, c := range []struct {
		name   string
		change func(*Input)
		want   []string
	}{
		{name: "nothing wrong"},
		// The policy of chorister that lets the other end send isn't the reason.
		{"a policy of somebody else", func(in *Input) {
			bad(t, in, meta+"shop-auth}, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': shop-payments}}]}]}}")
			bad(t, in, meta+"shop-payments}, spec: {endpointSelector: {}, egress: [{toEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': shop-auth}}]}]}}")
		}, []string{"OPEN-BUT-NOT-DECLARED CiliumNetworkPolicy shop-auth/bad and CiliumNetworkPolicy shop-payments/bad [shop-payments (all pods) -> shop-auth (other pods), everything " +
			"shop-payments (all pods) -> shop-auth/api, TCP 1-8079, TCP 8081-65535, UDP all, SCTP all, ICMP]"}},
		{"a refusal", func(in *Input) {
			bad(t, in, meta+"shop-web}, spec: {endpointSelector: {}, egressDeny: [{toEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': bank-pricing}}]}]}}")
		}, []string{"declared-but-closed declared from shop-web by link pricing of application shop for all programs of domain web, supplies of domain pricing of application bank " +
			"[shop-web (all pods) -> bank-pricing/api, TCP 8080: on the way out CiliumNetworkPolicy shop-web/bad refuses it]"}},
		{"what can't be judged", func(in *Input) {
			bad(t, in, meta+"shop-web}, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': outside}}], authentication: {mode: required}}]}}")
			in.Unchecked = []string{uncheckedNodes + "n1, n2", "pod shop-web/a" + uncheckedPod, "pod shop-web/b" + uncheckedPod, "something else"}
		}, []string{
			"unknown CiliumNetworkPolicy shop-web/bad may allow it: it uses authentication [outside (all pods) -> shop-web (all pods), everything]",
			"unknown Not checked: whether every node enforces the network policies, because an agent of Cilium isn't ready [n1 n2]",
			"unknown Not checked: pods that Cilium doesn't know. They may have started before Cilium: start them again [shop-web/a shop-web/b]",
			"unknown Not checked: something else []"}},
		{"pods without policies", hostNetwork, []string{
			"OPEN-BUT-NOT-DECLARED shop-web/agent: the pod uses the network of its node, where no policy applies [shop-web/agent -> anywhere, everything]"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := shop(t, nil)
			if c.change != nil {
				c.change(in)
			}
			open, causes := clusterOf(in).Compare(in.App)
			if open == 0 {
				t.Error("the paths that are as declared should count")
			}
			got := make([]string, 0, len(causes))
			for _, cause := range causes {
				got = append(got, fmt.Sprint(cause.Verdict, " ", cause.Reason, " ", cause.Paths))
			}
			expect(t, "causes", got, c.want...)
		})
	}
}

// Somebody isolated the domain, so its paths are closed on purpose.
func TestAnIsolatedDomainIsNoDifference(t *testing.T) {
	in := shop(t, func(app *choristerv1alpha1.ChoApplication) {
		app.Annotations[choristerv1alpha1.IsolateAnnotationPrefix+"web"] = set
	})
	if n := Compare(in).Count().Closed; n == 0 {
		t.Fatal("no path of the isolated domain is closed")
	}
	if _, causes := clusterOf(in).Compare(in.App); len(causes) > 0 {
		t.Errorf("got %v", causes)
	}
}

// A policy elsewhere can change how the ends of a path are called, and nothing about the
// application changed by that.
func TestACauseDoesNotDependOnOtherPolicies(t *testing.T) {
	const everybody = "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: bad, namespace: shop-web}, spec: {podSelector: {}, policyTypes: [Ingress], ingress: [{}]}}"
	in := shop(t, nil)
	bad(t, in, everybody)
	_, before := clusterOf(in).Compare(in.App)
	bad(t, in, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: bad, namespace: outside}, spec: {podSelector: {matchLabels: {app: db}}, policyTypes: [Ingress]}}")
	_, after := clusterOf(in).Compare(in.App)
	if len(before) != 1 || len(after) != 1 || before[0].Reason != after[0].Reason {
		t.Errorf("before %v, after %v", before, after)
	}
	if want := []string{"elsewhere -> shop-web"}; !slices.Equal(before[0].Between, want) || !slices.Equal(after[0].Between, want) {
		t.Errorf("between %q, then %q", before[0].Between, after[0].Between)
	}
	if slices.Equal(before[0].Paths, after[0].Paths) {
		t.Error("the test needs a policy that changes the names")
	}
}

// A policy of chorister that something widened on its way into the cluster still counts as its own.
func TestCauseIsOnlyThePolicy(t *testing.T) {
	row := Row{Verdict: NotDeclared, AllowedBy: []string{"NetworkPolicy web/allow"}}
	if got := row.Cause(func(string) bool { return true }); got != "NetworkPolicy web/allow" {
		t.Errorf("cause %q", got)
	}
}
