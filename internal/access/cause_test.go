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
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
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

// After a restart of Loki, chorister opens nothing before the audit log has it. Nobody closed that, so it is no difference.
func TestWhatTheLogDoesNotHaveYetIsNoDifference(t *testing.T) {
	const hostClosed = "declared from shop-payments by ChoNetwork shop-payments/api egress, allowlist of the application"
	audited := func(facts ...string) *choristerv1alpha1.AuditedState {
		return &choristerv1alpha1.AuditedState{Generation: 1, Facts: facts}
	}
	both := []string{"open=shop/payments to api.example.com:443", "open=internet to shop/payments:8080/open without a login"}
	restored := func(in *Input) { // Its isolation is still on record, and in place.
		in.Networks[0].Status.Audited = audited(both...)
		in.App.Generation, in.App.Status.Audited = 1, audited("payments")
		in.CiliumPolicies = append(in.CiliumPolicies, *compiler.CompileIsolated(in.App, "payments").(*unstructured.Unstructured))
	}
	for _, c := range []struct {
		name   string
		change func(in *Input)
		named  bool
	}{
		{"nothing of it is on record", func(in *Input) {}, false},
		{"its event waits", func(in *Input) {
			in.Networks[0].Status.Audited = audited("opening=shop/payments to api.example.com:443")
			in.Networks[0].Status.Audited.Pending = []string{"{}"}
		}, false},
		{"it is on record", func(in *Input) { in.Networks[0].Status.Audited = audited(both...) }, true},
		{"it is on record, and somebody edited the ChoNetwork since", func(in *Input) {
			in.Networks[0].Status.Audited, in.Networks[0].Generation = audited(both...), 2
		}, true},
		{"the log has all, but not that it opened", func(in *Input) { in.Networks[0].Status.Audited = audited() }, true},
		{"it changed although nobody edited it", func(in *Input) {
			in.Networks[0].Status.Audited, in.Networks[0].Generation = audited(), 2
			in.Networks[0].Status.Audited.Unedited = map[string]string{"egress": "x"}
		}, true},
		{"the allowlist of the application is new", func(in *Input) {
			in.Networks[0].Status.Audited = audited()
			in.App.Generation, in.App.Status.Audited = 2, audited()
		}, false},
		{"somebody deletes the ChoNetwork", func(in *Input) {
			in.Networks[0].Status.Audited, in.Networks[0].DeletionTimestamp = audited(both...), &metav1.Time{Time: time.Now()}
		}, false},
		{"its domain is no longer isolated", restored, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := shop(t, nil)
			in.Networks[0].Generation = 1
			in.CiliumPolicies = slices.DeleteFunc(in.CiliumPolicies, func(p unstructured.Unstructured) bool { return p.GetName() == "api-egress" })
			if c.name != "nothing of it is on record" {
				in.App.Generation, in.App.Status.Audited = 1, audited()
			}
			c.change(in)
			_, causes := clusterOf(in).Compare(in.App)
			i := slices.IndexFunc(causes, func(cause Cause) bool { return cause.Reason == hostClosed })
			if i < 0 {
				t.Fatalf("the path is closed, and nothing says so: %v", causes)
			}
			if causes[i].Unrecorded == c.named {
				t.Errorf("Unrecorded is %t: %v", causes[i].Unrecorded, causes[i].Paths)
			}
		})
	}

	in := shop(t, nil)
	restored(in)
	_, causes := clusterOf(in).Compare(in.App)
	for _, cause := range causes {
		if !cause.Unrecorded {
			t.Errorf("chorister itself keeps the domain closed until the log has the end of its isolation: %v", cause)
		}
	}
	if len(causes) < 3 {
		t.Errorf("the isolation closes more than that: %v", causes)
	}
	in.NetworkPolicies = slices.DeleteFunc(in.NetworkPolicies, func(p networkingv1.NetworkPolicy) bool { return p.Name == "allow-same-namespace" })
	if _, causes = clusterOf(in).Compare(in.App); !slices.ContainsFunc(causes, func(c Cause) bool { return !c.Unrecorded && strings.Contains(c.Reason, "same domain") }) {
		t.Errorf("an isolation closes nothing within the domain: %v", causes)
	}
}
