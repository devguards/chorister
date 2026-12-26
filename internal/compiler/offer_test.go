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
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// offering returns an application whose domain web asks auth for service on port. auth supplies
// an API on port 8080 and, by name only, what it keeps its data in.
func offering(service string, port int) (*choristerv1alpha1.ChoApplication, Databases) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "ns"}}
	app.Spec.Domains = []choristerv1alpha1.DomainSpec{
		{Name: "web", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "auth", Services: []string{service}, Port: port}}},
		{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api", "main", "hot", "jobs"}, Port: 8080}},
	}
	at := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "shop-auth"} }
	return app, Databases{
		List: []choristerv1alpha1.ChoDatabase{{ObjectMeta: at("main")}, {ObjectMeta: at("other")},
			{ObjectMeta: metav1.ObjectMeta{Name: "hot", Namespace: "shop-auth-sandbox-dana"}}},
		Caches:   []choristerv1alpha1.ChoCache{{ObjectMeta: at("hot")}},
		Queues:   []choristerv1alpha1.ChoQueue{{ObjectMeta: at("jobs")}},
		Computes: []choristerv1alpha1.ChoCompute{{ObjectMeta: at("api")}},
	}
}

func TestResolvePaths_Stores(t *testing.T) {
	now := metav1.Now()
	type application = choristerv1alpha1.ChoApplication
	tests := []struct {
		name, service string
		port          int
		change        func(app *application, d *Databases)
		kind          string // of the open path
		problem       string // or why there is none
	}{
		{"database", "main", 5432, nil, KindDatabase, ""},
		{"cache", "hot", 6379, nil, KindCache, ""},
		{"queue", "jobs", 4222, nil, KindQueue, ""},
		{"the API next to them", "api", 8080, nil, "", ""},
		{"database past its pooler", "main", 5433, nil, "", "that kind is supplied on port 5432 only"},
		{"database on the port of the API", "main", 8080, nil, "", "that kind is supplied on port 5432 only"},
		{"queue on the port for its monitoring", "jobs", 8222, nil, "", "that kind is supplied on port 4222 only"},
		{"every port in supplies", "jobs", 8222, func(app *application, _ *Databases) { app.Spec.Domains[1].Supplies.Port = 8222 }, "", "on port 4222 only"},
		{"cache on the port of a database", "hot", 5432, nil, "", "that kind is supplied on port 6379 only"},
		{"the API on the port of a database", "api", 5432, nil, "", `on port 5432 but "auth" supplies on port 8080`},
		{"a database that isn't supplied", "other", 5432, nil, "", `which "auth" does not supply`},
		{"archived", "main", 5432, func(_ *application, d *Databases) { d.List[0].Status.Lifecycle = "Archived" }, "", "is archived, so it stays closed"},
		{"time of the archive is over", "hot", 6379, func(_ *application, d *Databases) { d.Caches[0].Status.Lifecycle = "Deletable" }, "", "is archived"},
		{"being deleted", "jobs", 4222, func(_ *application, d *Databases) { d.Queues[0].DeletionTimestamp = &now }, "", "is being deleted"},
		{"renamed", "main", 5432, func(_ *application, d *Databases) { d.List[0].Name = "main2" }, "", `domain "auth" has nothing of that name now`},
		{"gone, and supplies has its port", "main", 5432, func(app *application, d *Databases) { app.Spec.Domains[1].Supplies.Port, d.List = 5432, nil }, "", "nothing of that name"},
		{"restricted", "main", 5432, func(app *application, _ *Databases) { app.Spec.Domains[1].Sensitivity = "restricted" }, "", "can speak only HTTP"},
		{"a compute that is a database", "api", 5432, func(app *application, _ *Databases) { app.Spec.Domains[1].Supplies.Port = 5432 }, "", ""},
		{"nobody looked", "main", 5432, func(_ *application, d *Databases) { *d = Undiscovered }, KindDatabase, ""},
		{"nobody looked, but no store has that port", "main", 9090, func(_ *application, d *Databases) { *d = Undiscovered }, "", "supplies on port 8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, databases := offering(tt.service, tt.port)
			if tt.change != nil {
				tt.change(app, &databases)
			}
			paths, problems := ResolvePaths(app, databases)
			var want []Path
			if tt.problem == "" {
				want = []Path{{Consumer: "web", Supplier: "auth", Port: tt.port, Kind: tt.kind, Services: []string{tt.service}}}
			}
			if !reflect.DeepEqual(paths, want) {
				t.Errorf("paths = %+v, want %+v", paths, want)
			}
			if got := strings.Join(problems, "; "); (tt.problem == "") != (got == "") || !strings.Contains(got, tt.problem) {
				t.Errorf("problems = %q, want %q", got, tt.problem)
			}
			// The same over a link, which gets everything on its port.
			target := app.DeepCopy()
			target.Name = "bank"
			const namespace = "bank-auth"
			for i := range databases.List {
				databases.List[i].Namespace = strings.Replace(databases.List[i].Namespace, "shop-", "bank-", 1)
			}
			for i := range databases.Caches {
				databases.Caches[i].Namespace = namespace
				databases.Queues[i].Namespace, databases.Computes[i].Namespace = namespace, namespace
			}
			target.Spec.Domains[1].Supplies.Services = []string{tt.service}
			target.Spec.Domains[1].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: "shop", Domain: "web"}}
			owners := ownership.Owners{"shop-web": "ChoApplication/ns/shop", namespace: "ChoApplication/ns/bank"}
			link := choristerv1alpha1.LinkSpec{Name: "l", Target: "bank", TargetDomain: "auth", Port: tt.port, Consumers: []string{"web"}}
			if tt.name == "a database that isn't supplied" {
				return // A link can't name one.
			}
			if got := LinkProblem(app, link, "web", target, owners, databases); (got == "") != (tt.problem == "") {
				t.Errorf("problem of the link: %q", got)
			}
		})
	}
}

// What is there and has another port can never open like this. What isn't there yet may be anything.
func TestWrongPorts(t *testing.T) {
	for _, tt := range []struct {
		service        string
		port, supplies int
		want, link     string
	}{
		{"main", 5555, 5555, `domain "web" consumes "auth" service "main", which is a ChoDatabase, on port 5555: that kind is supplied on port 5432 only`,
			`it uses port 5555 but "auth" supplies ChoDatabase "main" on port 5432`},
		{"hot", 5432, 8080, `service "hot", which is a ChoCache, on port 5432: that kind is supplied on port 6379 only`, `supplies ChoCache "hot" on port 6379`},
		{"jobs", 8222, 8222, `service "jobs", which is a ChoQueue, on port 8222: that kind is supplied on port 4222 only`, `supplies ChoQueue "jobs" on port 4222`},
		{"api", 5432, 8080, `on port 5432 but "auth" supplies on port 8080`, `it uses port 5432 but "auth" supplies on port 8080`},
		{"tried", 5555, 5555, `service "tried", which is a ChoDatabase, on port 5555`, `supplies ChoDatabase "tried" on port 5432`}, // only in a sandbox
		{"both", 5555, 5555, "", ""}, // a ChoCompute in production, and a database in a sandbox
		{"main", 5432, 5555, "", ""},
		{"api", 8080, 8080, "", ""},
		{"later", 5555, 5555, "", ""},
		{"later", 5432, 8080, "", ""},
	} {
		app, databases := offering(tt.service, tt.port)
		app.Spec.Domains[1].Supplies.Services = []string{tt.service}
		app.Spec.Domains[1].Supplies.Port = tt.supplies
		for _, name := range []string{"tried", "both"} {
			databases.List = append(databases.List, choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop-auth-sandbox-dana"}})
		}
		databases.Computes = append(databases.Computes, choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "both", Namespace: "shop-auth"}})
		databases = databases.WithSandboxes()
		if got := strings.Join(WrongPorts(app, databases), "; "); (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
			t.Errorf("%s on port %d: %q, want %q", tt.service, tt.port, got, tt.want)
		}
		link := choristerv1alpha1.LinkSpec{Name: "l", Target: "shop", TargetDomain: "auth", Port: tt.port, Consumers: []string{"web"}}
		from := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank"}}
		app.Spec.Domains[1].Supplies.Consumers = []choristerv1alpha1.SupplyConsumer{{Application: "other", Domain: "web"}}
		if got := WrongLinkPort(from, link, app, databases); (got == "") != (tt.link == "") || got != "" && got != fmt.Sprintf("nothing answers there on port %d", tt.port) {
			t.Errorf("shop doesn't let bank in, and a link to %s on port %d tells it %q", tt.service, tt.port, got)
		}
		app.Spec.Domains[1].Supplies.Consumers[0].Application = "bank"
		if got := WrongLinkPort(from, link, app, databases); (got == "") != (tt.link == "") || !strings.Contains(got, tt.link) {
			t.Errorf("a link to %s on port %d: %q, want %q", tt.service, tt.port, got, tt.link)
		}
	}
}

// An approver reads this. A link has every supplied service on its port, and most of them can't be there.
func TestLinkPaths_WhatMayCome(t *testing.T) {
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}
	target := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank"}, Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{
		{Name: "auth", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"api", "main", "hot", "later"}, Port: 8080}}}}}
	at := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "bank-auth"} }
	databases := Databases{Computes: []choristerv1alpha1.ChoCompute{{ObjectMeta: at("api")}}, Caches: []choristerv1alpha1.ChoCache{{ObjectMeta: at("hot")}},
		List: []choristerv1alpha1.ChoDatabase{{ObjectMeta: at("main"), Status: choristerv1alpha1.ChoDatabaseStatus{Lifecycle: "Archived"}}}}
	reach := func() map[int]string {
		got := map[int]string{}
		for _, port := range []int{8080, 5432, 6379, 4222} {
			link := choristerv1alpha1.LinkSpec{Name: "l", Target: "bank", TargetDomain: "auth", Port: port, Consumers: []string{"web"}, Computes: []string{"cart"}}
			paths, _ := LinkPaths(app, link, target, databases.WhatMayCome())
			for _, path := range paths {
				got[port] += path.Compute + ":" + strings.Join(path.Services, " ")
			}
		}
		return got
	}
	// "later" can still become anything, and the archived database can come back.
	want := map[int]string{8080: "cart:api later", 5432: "cart:later main", 6379: "cart:hot later", 4222: "cart:later"}
	if got := reach(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	target.Spec.Domains[0].Sensitivity = "restricted"
	if got := reach(); !reflect.DeepEqual(got, map[int]string{8080: "cart:api later"}) {
		t.Errorf("got %v for a restricted domain, which only takes HTTP", got)
	}
}

// Policies see the port of the pod and its labels: a wrong one here closes the way, or opens PostgreSQL
// itself, which also takes replication.
func TestCompileDomainPolicies_Database(t *testing.T) {
	app, databases := offering("main", 5432)
	owners := ownership.Owners{"shop-web": "ChoApplication/ns/shop", "shop-auth": "ChoApplication/ns/shop"}
	for _, before := range []choristerv1alpha1.DatabaseConsumer{{}, {User: "shop.web", Works: true}, {User: "bank.web", Admitted: true}, {User: "shop.web", Admitted: true, Gone: true}} {
		databases.List[0].Status.Consumers = []choristerv1alpha1.DatabaseConsumer{before}
		for _, object := range CompileDomainPolicies(app, "auth", owners, UsualDNS(), databases) {
			if object.GetName() == "database-allow-ingress-from-web-5432" {
				t.Errorf("the way is open with %+v", before)
			}
		}
	}
	databases.List[0].Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{User: "shop.web", Admitted: true}} // Also while a new password isn't there yet.
	for domain, name := range map[string]string{"web": "database-allow-egress-to-auth-5432", "auth": "database-allow-ingress-from-web-5432"} {
		found := false
		for _, object := range CompileDomainPolicies(app, domain, owners, UsualDNS(), databases) {
			policy, ok := object.(*networkingv1.NetworkPolicy)
			if !ok || policy.Name != name {
				continue
			}
			found = true
			pods, ports := &policy.Spec.PodSelector, []networkingv1.NetworkPolicyPort(nil)
			if domain == "web" {
				pods, ports = policy.Spec.Egress[0].To[0].PodSelector, policy.Spec.Egress[0].Ports
			} else {
				ports = policy.Spec.Ingress[0].Ports
			}
			want := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "StackGresCluster"},
				MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "stackgres.io/cluster-name", Operator: "In", Values: []string{"auth-main"}}}}
			if !reflect.DeepEqual(pods, want) {
				t.Errorf("%s selects %v", name, pods)
			}
			if len(ports) != 1 || ports[0].Port.IntValue() != 6432 {
				t.Errorf("%s opens %v", name, ports)
			}
		}
		if !found {
			t.Errorf("%s isn't there", name)
		}
	}
}

// Whoever declares it hears it, before anybody uses it.
func TestWrongSupplies(t *testing.T) {
	compute := func(name, namespace string, port *int32) choristerv1alpha1.ChoCompute {
		return choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Spec: choristerv1alpha1.ChoComputeSpec{Port: port}}
	}
	for _, tt := range []struct {
		services       []string
		port           int
		wrong, ofNoUse string
	}{
		{[]string{"web"}, 8080, "", ""},
		{[]string{"web"}, 9090, `domain "auth" supplies "web" on port 9090 (supplies.port), where nothing answers: this ChoCompute has port 8080`, ""},
		{[]string{"worker"}, 9090, `this ChoCompute has none and so no Service`, ""},
		{[]string{"web", "main"}, 8080, "", ""}, // an API and its database
		{[]string{"web", "main"}, 5432, `supplies "web" on port 5432`, ""},
		{[]string{"main", "hot"}, 5432, "", ""},
		{[]string{"main", "hot"}, 8080, "", `domain "auth" supplies nothing on port 8080 (supplies.port): "main" is a ChoDatabase, always on port 5432, "hot" is a ChoCache, always on port 6379`},
		{[]string{"main", "later"}, 8080, "", ""},
		{[]string{"tried"}, 9090, "", ""}, // One of two sandboxes has that port.
		{[]string{"tried"}, 9091, `supplies "tried" on port 9091`, ""},
	} {
		app, databases := offering("main", 5432)
		app.Spec.Domains[1].Supplies = &choristerv1alpha1.SupplySpec{Services: tt.services, Port: tt.port}
		databases.Computes = []choristerv1alpha1.ChoCompute{compute("web", "shop-auth", ptr.To(int32(8080))), compute("worker", "shop-auth", nil),
			compute("web", "shop-auth-sandbox-dana", ptr.To(int32(9090))), compute("tried", "shop-auth-sandbox-dana", ptr.To(int32(8080))), compute("tried", "shop-auth-sandbox-eve", ptr.To(int32(9090)))}
		wrong, ofNoUse := WrongSupplies(app, databases.WithSandboxes())
		for _, got := range [][2]string{{strings.Join(wrong, "; "), tt.wrong}, {strings.Join(ofNoUse, "; "), tt.ofNoUse}} {
			if (got[0] == "") != (got[1] == "") || !strings.Contains(got[0], got[1]) {
				t.Errorf("%v on port %d: %q, want %q", tt.services, tt.port, got[0], got[1])
			}
		}
	}
}

func TestUnreachableSupplies_AccessWithoutTheDatabase(t *testing.T) {
	app, databases := offering("main", 5432)
	app.Spec.Domains[1].Supplies.Databases = []choristerv1alpha1.SuppliedDatabase{{Name: "main", Access: "write"}, {Name: "mian", Access: "write"}}
	if got := UnreachableSupplies(app, databases); len(got) != 1 || !strings.Contains(got[0], `database "mian", but doesn't supply it`) {
		t.Errorf("problems = %q", got)
	}
}

// The cache lists objects in any order, and another message each time wakes the controller again.
func TestUnreachableSupplies_OneOrder(t *testing.T) {
	app, databases := offering("main", 5432)
	app.Spec.Domains[1].Sensitivity = "restricted"
	app.Spec.Domains[1].Supplies.Services = []string{"main", "other"}
	one := UnreachableSupplies(app, databases)
	slices.Reverse(databases.List)
	if two := UnreachableSupplies(app, databases); len(one) != 2 || !slices.Equal(one, two) {
		t.Errorf("problems = %q, in another order %q", one, two)
	}
}
