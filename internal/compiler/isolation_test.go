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

package compiler

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Any name of the cluster may be looked up, also one that the search list of a pod made
// longer, and no other. Only the cluster's own DNS server is asked.
func TestCompileAllowDNS(t *testing.T) {
	spec := getSpec(t, CompileAllowDNS("shop-pay", nil, UsualDNS()).(*unstructured.Unstructured))
	rules := spec["egress"].([]any)
	if len(rules) != 1 {
		t.Fatalf("want one rule, got %v", rules)
	}
	rule := rules[0].(map[string]any)
	server := []any{map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s:k8s-app": "kube-dns"}}}
	if !reflect.DeepEqual(rule["toEndpoints"], server) {
		t.Errorf("want only the DNS server of the cluster, got %v", rule["toEndpoints"])
	}
	allowed := func(name string) bool {
		for _, item := range rule["toPorts"].([]any)[0].(map[string]any)["rules"].(map[string]any)["dns"].([]any) {
			pattern := item.(map[string]any)["matchPattern"].(string)
			// As Cilium reads it: a * is any number of characters, but never a dot.
			if regexp.MustCompile("^" + strings.ReplaceAll(strings.ReplaceAll(pattern, ".", "[.]"), "*", "[-a-zA-Z0-9_]*") + "$").MatchString(name) {
				return true
			}
		}
		return false
	}
	for name, want := range map[string]bool{
		"kubernetes.default.svc.cluster.local":                  true,
		"_http._tcp.api.shop-pay.svc.cluster.local":             true,
		"api.eu.partner.example.com.shop-pay.svc.cluster.local": true,
		"example.com":                     false,
		"secret.example.com":              false,
		"cluster.local.example.com":       false,
		"x.svc.cluster.local.example.com": false,
	} {
		if allowed(name) != want {
			t.Errorf("%s: allowed is %v", name, !want)
		}
	}
}

func TestCompileAllowDNS_OtherServers(t *testing.T) {
	dns := DNSOrUsual(choristerv1alpha1.DNSSpec{ClusterDomain: "corp.example"})
	if !reflect.DeepEqual(dns.Servers, UsualDNS().Servers) {
		t.Errorf("want the usual servers if none are named, got %v", dns.Servers)
	}
	dns.Servers = append(dns.Servers, choristerv1alpha1.DNSServer{Namespace: "openshift-dns", PodLabels: map[string]string{"dns": "default"}, Port: 5353})
	rules := getSpec(t, CompileAllowDNS("shop-pay", nil, dns).(*unstructured.Unstructured))["egress"].([]any)
	if len(rules) != 2 {
		t.Fatalf("want a rule for each server, because their ports differ, got %v", rules)
	}
	text := fmt.Sprint(rules[1])
	for _, want := range []string{"k8s:dns:default", "k8s:io.kubernetes.pod.namespace:openshift-dns", "port:5353 protocol:UDP", "port:5353 protocol:TCP", "matchPattern:*.corp.example]"} {
		if !strings.Contains(text, want) {
			t.Errorf("%s isn't in %s", want, text)
		}
	}
	if strings.Contains(text, "cluster.local") || strings.Contains(text, "port:53 ") {
		t.Errorf("the usual setup is still in %s", text)
	}
}

func TestResolvePaths(t *testing.T) {
	type consumes = []choristerv1alpha1.ConsumeRef
	const badPort = 70000
	tests := []struct {
		name     string
		consumes consumes
		supplies *choristerv1alpha1.SupplySpec
		want     []string // services of the one path, nil for no path
		problem  string
	}{
		{"both agree", consumes{{Domain: "auth", Services: []string{"api"}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api", "db"}, Port: 80}, []string{"api"}, ""},
		{"two lines share a path", consumes{{Domain: "auth", Services: []string{"web", "api"}, Port: 80}, {Domain: "auth", Services: []string{"db", "api"}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api", "db", "web"}, Port: 80}, []string{"api", "db", "web"}, ""},
		{"one service too many", consumes{{Domain: "auth", Services: []string{"api", "db"}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 80}, []string{"api"}, `add "db" to the supplies of "auth"`},
		{"no service named", consumes{{Domain: "auth", Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: 80}, nil, "without naming a service"},
		{"name no pod can have", consumes{{Domain: "auth", Services: []string{"a b", ""}, Port: 80}},
			&choristerv1alpha1.SupplySpec{Services: []string{"a b", ""}, Port: 80}, nil, "not a valid service name"},
		{"port out of range", consumes{{Domain: "auth", Services: []string{"api"}, Port: badPort}},
			&choristerv1alpha1.SupplySpec{Services: []string{"api"}, Port: badPort}, nil, "not between 1 and 65535"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := &choristerv1alpha1.ChoApplication{Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
				{Name: "pay", Consumes: tt.consumes}, {Name: "auth", Supplies: tt.supplies},
			}}}
			paths, problems := ResolvePaths(app, Databases{})
			var want []Path
			if tt.want != nil {
				want = []Path{{Consumer: "pay", Supplier: "auth", Port: tt.supplies.Port, Services: tt.want}}
			}
			if !reflect.DeepEqual(paths, want) {
				t.Errorf("paths = %+v, want %+v", paths, want)
			}
			if got := strings.Join(problems, "; "); (tt.problem == "") != (got == "") || !strings.Contains(got, tt.problem) {
				t.Errorf("problems = %q, want %q", got, tt.problem)
			}
		})
	}
}

func TestLinkProblem(t *testing.T) {
	type (
		application = choristerv1alpha1.ChoApplication
		link        = choristerv1alpha1.LinkSpec
	)
	pricing := func(target *application) *choristerv1alpha1.SupplySpec { return target.Spec.Domains[0].Supplies }
	now := metav1.Now()
	tests := []struct {
		name   string
		change func(app, target *application, link *link, owners ownership.Owners)
		want   string // "" when the link is open
	}{
		{"both agree", func(_, _ *application, _ *link, _ ownership.Owners) {}, ""},
		{"limits don't close it", func(_, _ *application, l *link, _ ownership.Owners) { l.RateLimit = &choristerv1alpha1.LinkRateLimit{} }, ""},
		{"no consent", func(_, target *application, _ *link, _ ownership.Owners) { pricing(target).Consumers = nil }, "add {application: shop, domain: web}"},
		{"consent for another domain", func(_, target *application, _ *link, _ ownership.Owners) { pricing(target).Consumers[0].Domain = "pay" }, "somebody has to approve it: chorister requests --app "},
		{"consent for another application", func(_, target *application, _ *link, _ ownership.Owners) {
			pricing(target).Consumers[0].Application = "shop2"
		}, "has not agreed"},
		{"auth", func(_, _ *application, l *link, _ ownership.Owners) {
			l.Auth = &choristerv1alpha1.LinkAuth{Type: "jwt"}
		}, "can't enforce"},
		{"computes of one consumer", func(_, _ *application, l *link, _ ownership.Owners) { l.Computes = []string{"cart"} }, ""},
		{"computes of nobody", func(_, _ *application, l *link, _ ownership.Owners) { l.Computes = []string{"typo"} }, `names ChoCompute "typo"`},
		{"computes of two consumers", func(_, _ *application, l *link, _ ownership.Owners) {
			l.Computes, l.Consumers = []string{"cart"}, []string{"web", "web2"}
		}, "make a link for each"},
		{"other port", func(_, _ *application, l *link, _ ownership.Owners) { l.Port = 9090 }, "supplies on port 8080"},
		{"bad port", func(_, target *application, l *link, _ ownership.Owners) { l.Port, pricing(target).Port = 0, 0 }, "not between"},
		{"no such domain", func(_, _ *application, l *link, _ ownership.Owners) { l.TargetDomain = "risk" }, `has no domain "risk"`},
		{"supplies nothing", func(_, target *application, _ *link, _ ownership.Owners) { target.Spec.Domains[0].Supplies = nil }, "does not declare supplies"},
		{"no usable service", func(_, target *application, _ *link, _ ownership.Owners) { pricing(target).Services = []string{""} }, "no service with a valid name"},
		{"consumer isn't a domain", func(app, _ *application, _ *link, _ ownership.Owners) { app.Spec.Domains[0].Name = "www" }, "is not a domain of"},
		{"consumer goes away", func(app, _ *application, _ *link, _ ownership.Owners) { app.DeletionTimestamp = &now }, "being deleted"},
		{"target goes away", func(_, target *application, _ *link, _ ownership.Owners) { target.DeletionTimestamp = &now }, "being deleted"},
		{"somebody else has the target's namespace", func(_, _ *application, _ *link, o ownership.Owners) { o["bank-pricing"] = "ChoApplication/team/bank" }, `domain "pricing" does not belong to application "bank"`},
		{"somebody else has the consumer's namespace", func(_, _ *application, _ *link, o ownership.Owners) { o["shop-web"] = "ChoApplication/team/shop" }, `domain "web" does not belong to application "shop"`},
		{"namespace not there yet", func(_, _ *application, _ *link, o ownership.Owners) { delete(o, "bank-pricing") }, "does not belong to"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := &application{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "ns"}}
			app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "web"}}
			app.Spec.Links = []link{{Name: "p", Target: "bank", TargetDomain: "pricing", Port: 8080, Consumers: []string{"web"}}}
			target := &application{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "ns"}}
			target.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "pricing", Supplies: &choristerv1alpha1.SupplySpec{
				Services: []string{"api"}, Port: 8080, Consumers: []choristerv1alpha1.SupplyConsumer{{Application: "shop", Domain: "web"}},
			}}}
			owners := ownership.Owners{"shop-web": "ChoApplication/ns/shop", "bank-pricing": "ChoApplication/ns/bank"}
			tt.change(app, target, &app.Spec.Links[0], owners)

			databases := Databases{Computes: []choristerv1alpha1.ChoCompute{{ObjectMeta: metav1.ObjectMeta{Name: "cart", Namespace: "shop-web"}}}}
			got := LinkProblem(app, app.Spec.Links[0], "web", target, owners, databases)
			if (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
				t.Errorf("problem = %q, want %q", got, tt.want)
			}
			// Both sides must come to the same conclusion.
			out := CompileLinkPolicies(app, "web", map[string]*application{"bank": target}, owners, databases)
			in := CompileLinkPolicies(target, app.Spec.Links[0].TargetDomain, map[string]*application{"shop": app}, owners, databases)
			if open := tt.want == ""; (len(out) == 1) != open || (len(in) == 1) != open {
				t.Errorf("got %d policies out and %d in, link open: %v", len(out), len(in), open)
			}
		})
	}

	app := &application{ObjectMeta: metav1.ObjectMeta{Name: "shop"}, Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}}}}
	if got := LinkProblem(app, link{Target: "shop"}, "web", nil, nil, Databases{}); !strings.Contains(got, "use consumes") {
		t.Errorf("link to itself: %q", got)
	}
	if got := LinkProblem(app, link{Target: "bank"}, "web", nil, nil, Databases{}); !strings.Contains(got, "there is no application") {
		t.Errorf("link to nothing: %q", got)
	}
}

// Kubernetes restarts pods whose health it can't check, and it checks them from the node.
// A path to the internet that was open before, or that somebody opens by hand, ends too.
func TestCompileIsolatedRefusesTheInternet(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}
	spec := getSpec(t, CompileIsolated(app, "pay").(*unstructured.Unstructured))
	for direction, peers := range map[string]string{"ingressDeny": "fromEntities", "egressDeny": "toEntities"} {
		for _, entity := range []any{"world", "ingress"} { // Cilium's gateway stands between the internet and the pods.
			if !slices.ContainsFunc(spec[direction].([]any), func(rule any) bool {
				entities, _ := rule.(map[string]any)[peers].([]any)
				return slices.Contains(entities, entity)
			}) {
				t.Errorf("%s doesn't refuse %q: %v", direction, entity, spec[direction])
			}
		}
	}
}

func TestCompileIsolatedLetsTheNodeIn(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}
	spec := getSpec(t, CompileIsolated(app, "pay").(*unstructured.Unstructured))
	for _, item := range spec["ingressDeny"].([]any) {
		rule := item.(map[string]any)
		if entities, ok := rule["fromEntities"].([]any); ok && (slices.Contains(entities, any("host")) || slices.Contains(entities, any("cluster")) || slices.Contains(entities, any("all"))) {
			t.Errorf("refuses the node: %v", entities)
		}
		// NotIn alone also means everything that has no namespace, and the node is one of those.
		if endpoints, ok := rule["fromEndpoints"].([]any); ok && !strings.Contains(fmt.Sprint(endpoints), "operator:Exists") {
			t.Errorf("refuses what isn't a pod: %v", endpoints)
		}
	}
}

// Two programs of a domain each get what they name, and not what the other one names. Both sides
// say so, whatever kind of policy it is.
func TestPathForOneCompute(t *testing.T) {
	named := func(namespace string, names ...string) (computes []choristerv1alpha1.ChoCompute) {
		for _, name := range names {
			computes = append(computes, choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}})
		}
		return computes
	}
	consume := func(service string, port int, computes ...string) choristerv1alpha1.ConsumeRef {
		return choristerv1alpha1.ConsumeRef{Domain: "auth", Services: []string{service}, Port: port, Computes: computes}
	}
	databases := Databases{Computes: named("shop-web", "cart", "mail"),
		List: []choristerv1alpha1.ChoDatabase{{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "shop-auth"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "auth"},
			Status: choristerv1alpha1.ChoDatabaseStatus{Consumers: []choristerv1alpha1.DatabaseConsumer{{User: "shop.web", Admitted: true}}}}}}
	for _, sensitivity := range []string{"internal", "restricted"} {
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}, Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
			{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{consume("api", 80, "cart", "mail"), consume("login", 80, "mail"), consume("main", 5432, "cart", "typo")}},
			{Name: "auth", Sensitivity: sensitivity, Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api", "login", "main"}, Port: 80}},
		}}}
		owners := ownership.Owners{"shop-web": ownership.ApplicationOwner(app), "shop-auth": ownership.ApplicationOwner(app)}
		got := map[string]string{}
		for _, domain := range []string{"web", "auth"} {
			for _, object := range CompileDomainPolicies(app, domain, owners, UsualDNS(), databases) {
				if kind := object.GetLabels()[LabelNetpolType]; kind == "consumes-egress" || kind == "supplies-ingress" {
					text, err := json.Marshal(object)
					if err != nil {
						t.Fatal(err)
					}
					for _, name := range []string{"cart", "mail", "api", "login", "auth-main", "typo"} {
						if strings.Contains(string(text), `:"`+name+`"`) || strings.Contains(string(text), `["`+name) || strings.Contains(string(text), `,"`+name+`"`) {
							got[object.GetName()] += name + " "
						}
					}
				}
			}
		}
		want := map[string]string{
			"allow-egress-to-auth-80.cart": "cart api ", "allow-egress-to-auth-80.mail": "mail api login ",
			"allow-ingress-from-web-80.cart": "cart api ", "allow-ingress-from-web-80.mail": "mail api login ",
		}
		if sensitivity == "internal" {
			want["database-allow-egress-to-auth-5432.cart"], want["database-allow-ingress-from-web-5432.cart"] = "cart auth-main ", "cart auth-main "
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", sensitivity, got, want)
		}
		if _, problems := ResolvePaths(app, databases); !strings.Contains(strings.Join(problems, "; "), `names ChoCompute "typo", which isn't in production of domain "web"`) {
			t.Errorf("problems = %v", problems)
		}
	}
}
