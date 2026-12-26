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
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// approvedBySomebody says that a second person approved all that app declares. The seal is missing: only the
// controller checks it, see opening.InForceUnverified.
func approvedBySomebody(app *choristerv1alpha1.ChoApplication) {
	app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(app).Text(), Generation: app.Generation}
}

// ciliumFixture is a restricted domain "payments" with one declared consumer "shop"
// in the application, another one over a link, and the policies chorister writes.
func ciliumFixture(t *testing.T) (app *choristerv1alpha1.ChoApplication, objects []client.Object) {
	t.Helper()
	app = testReportApp("myproduct", "essential", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "restricted", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 8080,
			Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "partner", Domain: "web"}}}},
		{Name: "shop", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "payments", Services: []string{"api"}, Port: 8080}}},
	})
	partner := testReportApp("partner", "essential", []choristerv1alpha1.DomainSpec{{Name: "web"}})
	partner.Spec.Links = []choristerv1alpha1.LinkSpec{{Name: "l", Target: "myproduct", TargetDomain: "payments", Port: 8080, Consumers: []string{"web"}}}
	approvedBySomebody(app)
	approvedBySomebody(partner)
	objects = append(objects, app, partner)
	owners := ownership.Owners{}
	for namespace, owner := range map[string]*choristerv1alpha1.ChoApplication{"myproduct-payments": app, "myproduct-shop": app, "partner-web": partner} {
		owners[namespace] = ownership.ApplicationOwner(owner)
		objects = append(objects, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: map[string]string{"team": "a"},
			Annotations: map[string]string{ownership.Annotation: owners[namespace]}}})
	}
	others := map[string]*choristerv1alpha1.ChoApplication{"partner": partner}
	cilium := 0
	for _, domain := range []string{"payments", "shop"} {
		for _, policy := range append(compiler.CompileDomainPolicies(app, domain, owners, compiler.UsualDNS(), compiler.Databases{}), compiler.CompileLinkPolicies(app, domain, others, owners, compiler.Databases{})...) {
			objects = append(objects, policy)
			if _, ok := policy.(*unstructured.Unstructured); ok {
				cilium++
			}
		}
	}
	if cilium != 4 {
		t.Fatalf("want a Cilium policy for DNS in both domains, one for the consumer and one for the link, got %d", cilium)
	}
	return app, objects
}

func TestComplianceReport_CiliumPolicies(t *testing.T) {
	const (
		own = "allow-ingress-from-shop-8080" // The name of one chorister writes.
		// What chorister writes in it, and the same for a second service.
		ownSpec = `{"endpointSelector":{"matchExpressions":[{"key":"app","operator":"In","values":["api"]}]},
			"ingress":[{"fromEndpoints":[{"matchLabels":{"k8s:io.kubernetes.pod.namespace":"myproduct-shop"}}],
			"toPorts":[{"ports":[{"port":"8080","protocol":"TCP"}],"rules":{"http":[{}]}}]}]}`
		cluster = true
	)
	widened := strings.Replace(ownSpec, `["api"]`, `["api","db"]`, 1)
	in := func(rule string) string { return `{"endpointSelector":{},"ingress":[` + rule + `]}` }
	out := func(rule string) string { return `{"endpointSelector":{},"egress":[` + rule + `]}` }

	for _, tt := range []struct {
		name     string
		cluster  bool
		policy   string // name of the policy to add or overwrite, "" for "extra"
		spec     string // "" for no extra policy
		status   string
		evidence string
	}{
		{"what chorister writes", false, "", "", CheckPass, "ok: myproduct-payments; myproduct-shop"},
		{"the same written again", false, own, ownSpec, CheckPass, "ok"},
		{"nothing let in", false, "", `{"endpointSelector":{}}`, CheckPass, "ok"},
		{"a rule without content", false, "", in(`{}`), CheckPass, "ok"},
		{"only a deny", false, "", `{"endpointSelector":{},"ingressDeny":[{"fromEntities":["all"]}]}`, CheckPass, "ok"},
		{"DNS out", false, "", out(`{"toEndpoints":[{}],"toPorts":[{"ports":[{"port":"53","protocol":"ANY"}]}]}`), CheckUnknown, "allows some egress"},
		{"DNS to anybody", false, "", out(`{"toPorts":[{"ports":[{"port":"53","protocol":"UDP"}]}]}`), CheckFail, "limited only by port"},

		{"everybody", false, "", in(`{"fromEntities":["all"]}`), CheckFail, "Cilium policy extra allows all ingress"},
		{"the whole cluster", false, "", in(`{"fromEntities":["host","cluster"]}`), CheckFail, "allows all ingress"},
		{"the internet", false, "", in(`{"fromEntities":["world-ipv4"]}`), CheckFail, "allows all ingress"},
		{"only a port", false, "", in(`{"toPorts":[{"ports":[{"port":"9090","protocol":"TCP"}]}]}`), CheckFail, "allows ingress with anybody, limited only by port"},
		{"DNS in", false, "", in(`{"toPorts":[{"ports":[{"port":"53","protocol":"UDP"}]}]}`), CheckFail, "limited only by port"},
		{"DNS and up", false, "", out(`{"toPorts":[{"ports":[{"port":"53","endPort":65535,"protocol":"UDP"}]}]}`), CheckFail, "limited only by port"},
		{"every namespace", false, "", in(`{"fromEndpoints":[{"matchExpressions":[{"key":"k8s:io.kubernetes.pod.namespace","operator":"Exists"}]}]}`), CheckFail, "allows all ingress"},
		{"every namespace but one", false, "", in(`{"fromEndpoints":[{"matchExpressions":[{"key":"io.kubernetes.pod.namespace","operator":"NotIn","values":["x"]}]}]}`), CheckFail, "allows all ingress"},
		{"two halves of the internet", false, "", in(`{"fromCIDR":["0.0.0.0/1"]},{"fromCIDRSet":[{"cidr":"128.0.0.0/1"}]}`), CheckFail, "2 address range(s)"},
		{"out to the internet", false, "", out(`{"toEntities":["world"]}`), CheckFail, "allows all egress"},

		{"chorister's name with more in it", false, own, widened, CheckUnknown, own + " allows some ingress that chorister didn't declare"},
		{"another namespace", false, "", in(`{"fromEndpoints":[{"matchLabels":{"k8s:io.kubernetes.pod.namespace":"myproduct-shop"}}]}`), CheckUnknown, "didn't declare"},
		{"every pod of its own namespace", false, "", in(`{"fromEndpoints":[{}]}`), CheckUnknown, "didn't declare"},
		{"one address", false, "", in(`{"fromCIDR":["203.0.113.7/32"]}`), CheckUnknown, "didn't declare"},
		{"a field this version doesn't know", false, "", in(`{"fromMoon":[{}]}`), CheckUnknown, "didn't declare"},
		{"a selector that can't be read", false, "", in(`{"fromEndpoints":[{"matchLabels":{"reserved:host":""}}]}`), CheckUnknown, "didn't declare"},

		{"cluster-wide, every pod", cluster, "", in(`{"fromEndpoints":[{}]}`), CheckFail, "myproduct-payments (cluster-wide Cilium policy extra allows all ingress)"},
		{"cluster-wide, by namespace label", cluster, "", `{"endpointSelector":{"matchLabels":{"k8s:io.cilium.k8s.namespace.labels.team":"a","app":"api"}},"ingress":[{"fromEntities":["all"]}]}`, CheckFail, "allows all ingress"},
		{"cluster-wide under chorister's name", cluster, own, ownSpec, CheckUnknown, "myproduct-payments (cluster-wide Cilium policy " + own},
		{"cluster-wide for other namespaces", cluster, "", `{"endpointSelector":{"matchLabels":{"k8s:io.kubernetes.pod.namespace":"kube-system"}},"ingress":[{"fromEntities":["all"]}]}`, CheckPass, "ok"},
		{"cluster-wide for nodes", cluster, "", `{"nodeSelector":{},"ingress":[{"fromEntities":["all"]}]}`, CheckPass, "ok"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			app, objects := ciliumFixture(t)
			if tt.spec != "" {
				extra := &unstructured.Unstructured{Object: map[string]any{}}
				spec := map[string]any{}
				if err := json.Unmarshal([]byte(tt.spec), &spec); err != nil {
					t.Fatal(err)
				}
				extra.Object["spec"] = spec
				extra.SetName("extra")
				if tt.policy != "" {
					extra.SetName(tt.policy)
				}
				extra.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kindCiliumClusterPolicy})
				if !tt.cluster {
					extra.SetKind(kindCiliumPolicy)
					extra.SetNamespace("myproduct-payments")
				}
				// Anybody can write chorister's labels.
				extra.SetLabels(map[string]string{"chorister.dev/managed-by": "choapplication-controller", "chorister.dev/application": "myproduct"})
				for i, o := range objects {
					if o.GetName() == extra.GetName() && !tt.cluster {
						objects = append(objects[:i], objects[i+1:]...)
						break
					}
				}
				objects = append(objects, extra)
			}
			fc := testCluster(objects...).Build()
			got := findCheck(t, fc, app, "network-default-deny")
			if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
				t.Errorf("got %s %q, want %s with %q", got.Status, got.Evidence, tt.status, tt.evidence)
			}
		})
	}
}

// A way that waits for approval is no reason for a policy that opens it.
func TestComplianceReport_CiliumOpenWithoutApproval(t *testing.T) {
	app, objects := ciliumFixture(t)
	app.Status.InForce = nil // Nobody approved anything of it.
	got := findCheck(t, testCluster(objects...).Build(), app, "network-default-deny")
	if want := "allow-ingress-from-shop-8080 allows some ingress that chorister didn't declare"; got.Status != CheckUnknown || !strings.Contains(got.Evidence, want) {
		t.Errorf("got %s %q, want %s with %q", got.Status, got.Evidence, CheckUnknown, want)
	}
}

// A policy can hold a list of specs next to the one chorister wrote.
func TestComplianceReport_CiliumSpecs(t *testing.T) {
	app, objects := ciliumFixture(t)
	for _, object := range objects {
		if policy, ok := object.(*unstructured.Unstructured); ok {
			policy.Object["specs"] = []any{map[string]any{"ingress": []any{map[string]any{"fromEntities": []any{"all"}}}}}
		}
	}
	fc := testCluster(objects...).Build()
	if got := findCheck(t, fc, app, "network-default-deny"); got.Status != CheckFail {
		t.Errorf("got %s %q, want %s", got.Status, got.Evidence, CheckFail)
	}
}

// Without Cilium there is nothing to read. Without the right to read, nobody knows.
func TestComplianceReport_CiliumNotReadable(t *testing.T) {
	for _, tt := range []struct {
		name, kind string
		err        error
		status     string
		evidence   string
	}{
		{"not installed", "Cilium", &meta.NoKindMatchError{}, CheckUnknown, "chorister can't tell for other network plugins"},
		{"no right to read them", kindCiliumPolicy, errors.New("forbidden"), CheckUnknown, "Cilium policies: forbidden"},
		{"no right to read cluster-wide ones", kindCiliumClusterPolicy, errors.New("forbidden"), CheckUnknown, "cluster-wide Cilium policies (forbidden)"},
	} {
		fc := testCluster(testNamespace("restricted"),
			testPolicy("default-deny", networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}}),
		).WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if strings.HasPrefix(list.GetObjectKind().GroupVersionKind().Kind, tt.kind) {
					return tt.err
				}
				return c.List(ctx, list, opts...)
			},
		}).Build()
		got := complianceCheck(t, fc, "network-default-deny")
		if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", tt.name, got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}

// A ChoNetwork declares what may leave the domain and what comes in from the internet, and
// chorister writes that as Cilium policies. One it doesn't accept declares nothing.
func TestComplianceReport_CiliumDeclaredNetwork(t *testing.T) {
	const internet = "open to the internet through the gateway on TCP port 9090, declared by ChoNetwork public"
	for _, tt := range []struct {
		name             string
		change           func(*choristerv1alpha1.ChoNetwork)
		status, evidence string
	}{
		{"as declared", func(*choristerv1alpha1.ChoNetwork) {}, CheckPass, internet},
		{"no public path", func(n *choristerv1alpha1.ChoNetwork) { n.Spec.Ingress.Routes = nil }, CheckUnknown, "public-ingress allows some ingress"},
		{"another port", func(n *choristerv1alpha1.ChoNetwork) { n.Spec.Ingress.Port = 9091 }, CheckUnknown, "public-ingress allows some ingress"},
		{"another source", func(n *choristerv1alpha1.ChoNetwork) { n.Spec.Ingress.From = "billing" }, CheckUnknown, "public-ingress allows some ingress"},
		{"ingress only", func(n *choristerv1alpha1.ChoNetwork) { n.Spec.Egress = nil }, CheckUnknown, "public-egress allows some egress"},
		{"another domain", func(n *choristerv1alpha1.ChoNetwork) { n.Spec.Domain = "payments" }, CheckUnknown, "public-ingress allows some ingress"},
	} {
		app, objects := ciliumFixture(t)
		approved := []choristerv1alpha1.EgressTarget{{Host: "api.stripe.com", Port: 443}}
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{
			Egress: &choristerv1alpha1.EgressPolicy{Allowlist: approved}, Ingress: &choristerv1alpha1.IngressPolicy{AllowAnonymousRoutes: true, AllowedIdPs: []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}}}}
		approvedBySomebody(app)
		network := &choristerv1alpha1.ChoNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "public", Namespace: "myproduct-shop"}, // Nothing public comes into payments, which is restricted.
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: "myproduct", Domain: "shop",
				Ingress: &choristerv1alpha1.NetworkIngressSpec{From: "internet", Port: 9090, Auth: &choristerv1alpha1.NetworkAuthSpec{
					JWT: &choristerv1alpha1.JWTAuthSpec{JWKSUri: "https://idp.example/jwks", Issuer: "https://idp.example"}},
					Routes: []choristerv1alpha1.NetworkRouteSpec{{Path: "/healthz", Auth: "none"}, {Path: "/api/*"}}},
				Egress: &choristerv1alpha1.NetworkEgressSpec{Allowlist: []string{"api.stripe.com"}}},
		}
		objects = append(objects, network.DeepCopy(), compiler.CompileIngressCiliumPolicy(network), compiler.CompileEgressCiliumPolicy(network, approved, compiler.UsualDNS()))
		tt.change(objects[len(objects)-3].(*choristerv1alpha1.ChoNetwork))
		fc := testCluster(objects...).Build()
		if got := findCheck(t, fc, app, "network-default-deny"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", tt.name, got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}
