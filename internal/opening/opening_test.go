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

package opening

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

const (
	write     = "write"
	essential = "essential"
)

func shop() *v1.ChoApplication {
	app := &v1.ChoApplication{}
	app.Name, app.Namespace, app.UID, app.Generation = "shop", "default", "1", 1
	app.Spec = v1.ChoApplicationSpec{
		Owners: []string{"a@example.com"},
		Policy: v1.ApplicationPolicy{Compliance: "standard",
			Promotion: v1.PromotionPolicy{RequiredApprovers: 2, AllowedRoles: []string{"org-admin", "domain-admin"}, RequireSecurityScan: true},
			Network: &v1.AppNetworkPolicy{Egress: &v1.EgressPolicy{Allowlist: []v1.EgressTarget{{Host: "a.example.com", Port: 443}}},
				Ingress: &v1.IngressPolicy{AllowedIdPs: []v1.IdPReference{{Issuer: "https://idp", JWKSUri: "https://idp/keys"}}}}},
		Domains: []v1.DomainSpec{
			{Name: "web", Consumes: []v1.ConsumeRef{{Domain: "db", Services: []string{"main"}, Port: 5432, Computes: []string{"api"}}}},
			{Name: "db", Sensitivity: "confidential", Supplies: &v1.SupplySpec{Services: []string{"main", "rest"}, Port: 8080,
				Databases: []v1.SuppliedDatabase{{Name: "main", Access: "read"}}, Consumers: []v1.SupplyConsumer{{Application: "bank", Domain: "x"}}}},
		},
		Links: []v1.LinkSpec{{Name: "pay", Target: "bank", TargetDomain: "api", Port: 443, Consumers: []string{"web"}, Computes: []string{"api"}}},
	}
	return app
}

// approve puts what app wants in force.
func approve(t *testing.T, app *v1.ChoApplication) {
	t.Helper()
	app.Status.InForce = &v1.InForce{Spec: AllOf(app).Text(), Generation: app.Generation}
	if err := Seal(app, app.Status.InForce); err != nil {
		t.Fatal(err)
	}
}

// Approvers and the evidence read what is asked for in the request, so one string in it must not hide the rest.
func TestARequestHasAllThatIsAskedFor(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := shop()
	app.Spec.Policy.Promotion.AllowedRoles = append(app.Spec.Policy.Promotion.AllowedRoles, "-----BEGIN PRIVATE KEY-----")
	wanted, err := Parse(Request(app).Wanted)
	if err != nil {
		t.Fatal(err)
	}
	if !equality.Semantic.DeepEqual(wanted.Links, app.Spec.Links) || wanted.Policy.Promotion.AllowedRoles[2] != "***" {
		t.Errorf("got %s", wanted.Text())
	}
}

// Every change that opens something has to be missing, and closed until it is approved.
func TestWhatOpensWaits(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for name, test := range map[string]struct {
		change func(*v1.ChoApplicationSpec)
		domain string
		says   string
	}{
		"link":             {func(s *v1.ChoApplicationSpec) { s.Links[0].Target = "evil" }, "web", "evil/api"},
		"link to domain":   {func(s *v1.ChoApplicationSpec) { s.Links[0].TargetDomain = "b" }, "web", "bank/b"},
		"link on port":     {func(s *v1.ChoApplicationSpec) { s.Links[0].Port = 80 }, "web", "port 80,"},
		"link for all":     {func(s *v1.ChoApplicationSpec) { s.Links[0].Computes = nil }, "web", "everything in shop/web may reach bank/api"},
		"link for one":     {func(s *v1.ChoApplicationSpec) { s.Links[0].Computes = []string{"api", "job"} }, "web", "job in shop/web"},
		"link consumer":    {func(s *v1.ChoApplicationSpec) { s.Links[0].Consumers = []string{"web", "db"} }, "db", "shop/db may reach"},
		"consumes":         {func(s *v1.ChoApplicationSpec) { s.Domains[0].Consumes[0].Services = []string{"main", "rest"} }, "web", "rest in shop/db"},
		"consumes on port": {func(s *v1.ChoApplicationSpec) { s.Domains[0].Consumes[0].Port = 8080 }, "web", "port 8080"},
		"consumes for all": {func(s *v1.ChoApplicationSpec) { s.Domains[0].Consumes[0].Computes = nil }, "web", "everything in"},
		"supplies": {func(s *v1.ChoApplicationSpec) {
			s.Domains[0].Supplies = &v1.SupplySpec{Services: []string{"x"}, Port: 1}
		}, "web", "x in shop/web"},
		"supplies on port": {func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Port = 22 }, "db", "port 22"},
		write:              {func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Databases[0].Access = write }, "db", "change what is in it"},
		"consumer": {func(s *v1.ChoApplicationSpec) {
			s.Domains[1].Supplies.Consumers = append(s.Domains[1].Supplies.Consumers, v1.SupplyConsumer{Application: "evil", Domain: "y"})
		}, "db", "evil/y"},
		"sensitivity": {func(s *v1.ChoApplicationSpec) { s.Domains[1].Sensitivity = "" }, "db", "from confidential to internal"},
		"compliance":  {func(s *v1.ChoApplicationSpec) { s.Policy.Compliance = essential }, "", "from standard to essential"},
		"approvers":   {func(s *v1.ChoApplicationSpec) { s.Policy.Promotion.RequiredApprovers = 1 }, "", "1 instead of 2"},
		"role": {func(s *v1.ChoApplicationSpec) {
			s.Policy.Promotion.AllowedRoles = append(s.Policy.Promotion.AllowedRoles, "viewer")
		}, "", "role viewer"},
		"other role": {func(s *v1.ChoApplicationSpec) { s.Policy.Promotion.AllowedRoles = []string{"viewer"} }, "", "role viewer"},
		"scan":       {func(s *v1.ChoApplicationSpec) { s.Policy.Promotion.RequireSecurityScan = false }, "", "scan"},
		"egress": {func(s *v1.ChoApplicationSpec) {
			s.Policy.Network.Egress.Allowlist = append(s.Policy.Network.Egress.Allowlist, v1.EgressTarget{Host: "b.example.com", Port: 443})
		}, "", "b.example.com"},
		"egress on port": {func(s *v1.ChoApplicationSpec) { s.Policy.Network.Egress.Allowlist[0].Port = 25 }, "", "port 25"},
		"login":          {func(s *v1.ChoApplicationSpec) { s.Policy.Network.Ingress.AllowedIdPs[0].JWKSUri = "https://evil" }, "", "https://evil"},
		"no login":       {func(s *v1.ChoApplicationSpec) { s.Policy.Network.Ingress.AllowAnonymousRoutes = true }, "", "without a login"},
	} {
		t.Run(name, func(t *testing.T) {
			app := shop()
			approve(t, app)
			test.change(&app.Spec)
			missing := Missing(app)
			if len(missing) != 1 || missing[0].Domain != test.domain || !strings.Contains(missing[0].Text, test.says) {
				t.Fatalf("missing %v, want one for %q with %q", missing, test.domain, test.says)
			}
			counts := InForce(app)
			counts.Status.InForce = app.Status.InForce
			if left := Missing(counts); len(left) != 0 {
				t.Errorf("what counts has more than what is approved: %v", left)
			}
			if equality.Semantic.DeepEqual(counts.Spec, app.Spec) {
				t.Error("it counts already")
			}
			approve(t, app)
			if counts := InForce(app); len(Missing(app)) != 0 || !equality.Semantic.DeepEqual(counts.Spec, app.Spec) {
				t.Errorf("it is approved and counts as %+v", counts.Spec)
			}
		})
	}
}

// Whatever closes or narrows counts at once, whatever is in force.
func TestWhatClosesDoesntWait(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for name, change := range map[string]func(*v1.ChoApplicationSpec){
		"no links":       func(s *v1.ChoApplicationSpec) { s.Links = nil },
		"no consumes":    func(s *v1.ChoApplicationSpec) { s.Domains[0].Consumes = nil },
		"no supplies":    func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies = nil },
		"no consumers":   func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Consumers = nil },
		"fewer services": func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Services = []string{"main"} },
		"no domain":      func(s *v1.ChoApplicationSpec) { s.Domains = s.Domains[:1] },
		"no network":     func(s *v1.ChoApplicationSpec) { s.Policy.Network = nil },
		"more approvers": func(s *v1.ChoApplicationSpec) { s.Policy.Promotion.RequiredApprovers = 3 },
		"fewer roles":    func(s *v1.ChoApplicationSpec) { s.Policy.Promotion.AllowedRoles = []string{"org-admin"} },
		"regulated":      func(s *v1.ChoApplicationSpec) { s.Policy.Compliance = "regulated" },
		"restricted":     func(s *v1.ChoApplicationSpec) { s.Domains[1].Sensitivity = "restricted" },
		"new domain":     func(s *v1.ChoApplicationSpec) { s.Domains = append(s.Domains, v1.DomainSpec{Name: "new"}) },
	} {
		t.Run(name, func(t *testing.T) {
			app := shop()
			approve(t, app)
			change(&app.Spec)
			if missing := Missing(app); len(missing) != 0 || !equality.Semantic.DeepEqual(InForce(app).Spec, app.Spec) {
				t.Errorf("missing %v, counts %+v", missing, InForce(app).Spec)
			}
		})
	}
}

func TestChangedStatusOpensNothing(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	closed := func(t *testing.T, app *v1.ChoApplication) {
		t.Helper()
		counts := InForce(app)
		if len(counts.Spec.Links) != 0 || counts.Spec.Domains[0].Consumes != nil || len(counts.Spec.Domains[1].Supplies.Services) != 0 ||
			len(counts.Spec.Policy.Network.Egress.Allowlist) != 0 || len(counts.Spec.Policy.Network.Ingress.AllowedIdPs) != 0 {
			t.Errorf("open: %+v", counts.Spec)
		}
	}
	t.Run("never approved", func(t *testing.T) { closed(t, shop()) })
	t.Run("another spec in it", func(t *testing.T) {
		app := shop()
		app.Spec.Links = nil
		approve(t, app)
		app.Spec = shop().Spec
		app.Status.InForce.Spec = Wanted(app).Text()
		closed(t, app)
	})
	t.Run("of another application", func(t *testing.T) {
		app := shop()
		approve(t, app)
		app.UID = "2"
		closed(t, app)
	})
	t.Run("lost key", func(t *testing.T) {
		app := shop()
		approve(t, app)
		app.Spec.Policy.Promotion.RequiredApprovers, app.Generation = 1, 2
		vouch.Use([]byte("another key"))
		closed(t, app)
		if rules := InForce(app).Spec.Policy.Promotion; rules.RequiredApprovers != 2 {
			t.Errorf("a broken seal makes approving easier: %+v", rules)
		}
	})
}

// The API server counts a deletion as a change. It takes nothing back, but an edit past the webhook still does.
func TestDeletionTakesNothingBack(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := shop()
	app.Generation = 1
	approve(t, app)
	app.DeletionTimestamp, app.Generation = &metav1.Time{Time: time.Now()}, 2
	if missing := Missing(app); len(missing) > 0 {
		t.Errorf("a deletion takes back %v", missing)
	}
	app.Generation = 3
	if len(Missing(app)) == 0 {
		t.Error("an edit that nobody noted leaves everything open")
	}
}

// saved does what the webhook does with an edit.
func saved(app *v1.ChoApplication, user string, change func(*v1.ChoApplicationSpec)) {
	before := app.DeepCopy()
	change(&app.Spec)
	app.Generation++
	app.Annotations = map[string]string{Annotation: Note(before, app, user)}
}

// What a domain holds can still be there when it comes back.
func TestDomainThatComesBackIsAsSensitiveAsBefore(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := shop()
	app.Spec.Domains[0].Consumes = nil
	approve(t, app)
	domain := app.Spec.Domains[1]
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Domains = s.Domains[:1] })
	if missing := Missing(app); len(missing) != 0 {
		t.Errorf("a domain that goes waits: %v", missing)
	}
	domain.Sensitivity, domain.Supplies = "public", nil
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Domains = append(s.Domains, domain) })
	missing := Missing(app)
	if InForce(app).Spec.Domains[1].Sensitivity != "confidential" || len(missing) != 1 || !strings.Contains(missing[0].Text, "from confidential to public") {
		t.Errorf("db was confidential and is now %s, and what waits is %v", InForce(app).Spec.Domains[1].Sensitivity, missing)
	}
}

// Who approves a new service has to read who gets it, because most of them aren't asked again.
func TestApproverReadsWhoGetsIn(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for name, test := range map[string]struct {
		change func(*v1.ChoApplicationSpec)
		says   []string
	}{
		"new service": {func(s *v1.ChoApplicationSpec) {
			s.Domains[1].Supplies.Services = append(s.Domains[1].Supplies.Services, "admin")
		}, []string{"may reach admin in shop/db", "None declares it now", "needs an approval for itself only", "for other applications too: bank/x."}},
		"other port": {func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Port = 22 },
			[]string{"may reach main, rest in shop/db", "Those that declare it now: shop/web.", "too: bank/x."}},
		"nobody else": {func(s *v1.ChoApplicationSpec) {
			s.Domains[0].Supplies = &v1.SupplySpec{Services: []string{"x"}, Port: 1}
		}, []string{"may reach x in shop/web, on port 1 if it is a ChoCompute. None declares it now. One that declares it later needs an approval for itself only"}},
		write: {func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Databases[0].Access = write }, []string{"Those let in now: shop/web, bank/x"}},
		"consumer": {func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Consumers[0].Domain = "y" },
			[]string{"bank/y, of another application, may reach all that shop/db supplies (main, rest)"}},
		"link": {func(s *v1.ChoApplicationSpec) { s.Links[0].Target = "farm" }, []string{"also what farm adds later"}},
	} {
		app := shop()
		approve(t, app)
		test.change(&app.Spec)
		missing := Missing(app)
		if len(missing) != 1 {
			t.Fatalf("%s: %v", name, missing)
		}
		for _, says := range test.says {
			if !strings.Contains(missing[0].Text, says) {
				t.Errorf("%s: %q doesn't say %q", name, missing[0].Text, says)
			}
		}
	}
}

// The note about the first version of an application can't name its UID.
func TestNoteOfAnEarlierApplication(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	first := shop()
	first.Annotations = map[string]string{Annotation: Note(nil, first, "zoe")}
	first.CreationTimestamp = metav1.Now()
	if authors, known := Authors(first); !known || len(authors) != 1 {
		t.Errorf("authors %v, known %v", authors, known)
	}
	again := first.DeepCopy() // Made by ann while the webhooks were off.
	again.UID, again.CreationTimestamp = "2", metav1.NewTime(time.Now().Add(time.Hour))
	if authors, known := Authors(again); known {
		t.Errorf("ann wrote it past the webhooks, and chorister is sure that %v did", authors)
	}
}

// The webhook writes the note before the API server makes a name from generateName.
func TestNoteOfAnApplicationWithAGeneratedName(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := shop()
	app.Name, app.GenerateName = "", "shop-"
	app.Annotations = map[string]string{Annotation: Note(nil, app, "zoe")}
	app.Name, app.UID, app.CreationTimestamp = "shop-x7k2p", "1", metav1.Now()
	if authors, known := Authors(app); !known || len(authors) != 1 {
		t.Errorf("authors %v, known %v", authors, known)
	}
}

// Whoever changes an application past the webhooks can take away or change what says what was in force, too. Then
// what the spec asks for now may not be what counts.
func TestRulesDontGetEasierWithoutStatus(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	easier := func(s *v1.ChoApplicationSpec) {
		s.Policy.Compliance = essential
		s.Policy.Promotion = v1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"viewer"}}
		s.Domains[1].Sensitivity = "public"
	}
	claims := shop()
	easier(&claims.Spec)
	early := shop() // When there was less to protect, this was approved.
	early.Generation = 0
	early.Status.InForce = &v1.InForce{Spec: Wanted(claims).Text(), Generation: 0}
	if err := Seal(early, early.Status.InForce); err != nil {
		t.Fatal(err)
	}
	for name, status := range map[string]*v1.InForce{
		"nothing":    nil,
		"other text": {Spec: Wanted(claims).Text(), Generation: 2, Seal: "forged"},
		"an old one": early.Status.InForce,
		"no text":    {Spec: "?", Generation: 2, Seal: "forged"},
	} {
		for note, seen := range map[string]bool{"edited with the webhooks": true, "edited without them": false} {
			t.Run(name+", "+note, func(t *testing.T) {
				app := shop()
				approve(t, app)
				if seen {
					saved(app, "mallory", easier)
				} else {
					easier(&app.Spec)
					app.Generation++
				}
				app.Status.InForce = status
				if !Broken(app) && (status != early.Status.InForce || !seen) {
					t.Error("chorister doesn't notice")
				}
				check := func(app *v1.ChoApplication) {
					t.Helper()
					counts := InForce(app).Spec
					rules := counts.Policy.Promotion
					if rules.RequiredApprovers != 2 || slices.Contains(rules.AllowedRoles, "viewer") || !slices.Contains(rules.AllowedRoles, "org-admin") || !rules.RequireSecurityScan ||
						counts.Policy.Compliance == essential || slices.Contains([]string{"", "public", "internal"}, counts.Domains[1].Sensitivity) {
						t.Errorf("nobody approved these rules: %+v of %q, db %s", rules, counts.Policy.Compliance, counts.Domains[1].Sensitivity)
					}
					if authors, known := Authors(app); known && !slices.Contains(authors, "mallory") {
						t.Error("chorister knows who changed it")
					}
					if len(Missing(app)) < 5 {
						t.Errorf("only this waits: %v", Missing(app))
					}
				}
				check(app)
				// Once chorister put down what counts now, the next edit changes nothing about that.
				counts, _ := Counts(app)
				app.Status.InForce = &v1.InForce{Spec: counts.Text(), Refused: app.Generation}
				if err := Seal(app, app.Status.InForce); err != nil {
					t.Fatal(err)
				}
				check(app)
				saved(app, "mallory", func(s *v1.ChoApplicationSpec) { s.Owners = nil })
				check(app)
			})
		}
	}
	t.Run("the first version", func(t *testing.T) {
		app := shop()
		easier(&app.Spec)
		if rules := InForce(app).Spec.Policy.Promotion; Broken(app) || rules.RequiredApprovers != 1 || rules.AllowedRoles[0] != "viewer" {
			t.Errorf("an application doesn't begin with its own rules: %+v", rules)
		}
	})
}

// Whoever may edit can ask for 1000 approvals. That holds at once, but it takes no 1000 people to go back.
func TestTooManyApprovers(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	ask := func(app *v1.ChoApplication, user string, approvers int) {
		saved(app, user, func(s *v1.ChoApplicationSpec) { s.Policy.Promotion.RequiredApprovers = approvers })
	}
	settle := func(app *v1.ChoApplication) { // as the controller does if nothing waits
		counts, missing := Counts(app)
		if len(missing) > 0 {
			t.Fatalf("this waits: %v", missing)
		}
		app.Status.InForce = &v1.InForce{Spec: counts.Text(), Generation: app.Generation}
		if err := Seal(app, app.Status.InForce); err != nil {
			t.Fatal(err)
		}
	}
	check := func(app *v1.ChoApplication, needed, holds int) {
		t.Helper()
		if n := Approvers(app); n != needed {
			t.Errorf("%d have to approve, not %d", n, needed)
		}
		if n := InForce(app).Spec.Policy.Promotion.RequiredApprovers; n != holds {
			t.Errorf("a promotion takes %d approvals, not %d", n, holds)
		}
	}
	for name, looks := range map[string]bool{"the controller looks in between": true, "it doesn't": false} {
		t.Run(name, func(t *testing.T) {
			app := shop() // 2 were asked for when it was approved
			approve(t, app)
			ask(app, "mallory", 1000)
			if looks {
				settle(app)
			}
			check(app, 1000, 1000) // For anything else that opens, the higher number counts.
			ask(app, "ann", 1)
			check(app, 2, 1000)
			if missing := Missing(app); len(missing) != 1 || !strings.Contains(missing[0].Text, "1 instead of 1000 people") {
				t.Errorf("fewer approvals wait for nobody: %v", missing)
			}
			if remarks := Remarks(app); !strings.Contains(remarks, "asks for 1000 approvals") || !strings.Contains(remarks, "as many are enough as before: 2.") {
				t.Errorf("the approvers read %q", remarks)
			}
			approve(t, app)
			check(app, 1, 1)
		})
	}
	t.Run("nobody approved anything yet", func(t *testing.T) {
		app := shop()
		app.Spec.Links, app.Spec.Policy.Network, app.Spec.Domains = nil, nil, nil
		app.Spec.Policy.Promotion.RequiredApprovers = 1000
		settle(app)
		check(app, 1000, 1000)
		ask(app, "ann", 2)
		check(app, 1, 1000)
	})
	t.Run("chorister doesn't know what was approved", func(t *testing.T) {
		app := shop()
		approve(t, app)
		app.Spec.Policy.Promotion.RequiredApprovers = 1000
		app.Generation++ // with the webhooks off
		check(app, 1000, 1000)
		ask(app, "ann", 1)
		check(app, 2, 1000)
	})
}

// An approval is for one application. Another one that gets its name has other owners and approvers.
func TestAnotherApplicationWithTheSameName(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	bank := func(uid string) v1.ChoApplication { // made with generateName, so the note about it can't have its name
		app := v1.ChoApplication{ObjectMeta: metav1.ObjectMeta{GenerateName: "ba", Namespace: "default", Generation: 1}}
		note := Note(nil, &app, "zoe")
		app.Name, app.UID, app.Annotations = "bank", types.UID(uid), map[string]string{Annotation: note}
		app.CreationTimestamp = metav1.Now().Rfc3339Copy()
		return app
	}
	look := func(app *v1.ChoApplication, all ...v1.ChoApplication) {
		t.Helper()
		in := app.Status.InForce.DeepCopy()
		in.Others = Others(app, all)
		if err := Seal(app, in); err != nil {
			t.Fatal(err)
		}
		app.Status.InForce = in
	}
	put := func(app *v1.ChoApplication) { // what waits in force
		in := app.Status.InForce.DeepCopy()
		in.Spec, in.Generation = Approved(app).Text(), app.Generation
		if err := Seal(app, in); err != nil {
			t.Fatal(err)
		}
		app.Status.InForce = in
	}
	app, first, second := shop(), bank("b1"), bank("b2")
	approve(t, app)
	look(app, first)
	if missing := Missing(app); len(missing) != 2 { // The link, and that db lets bank in.
		t.Errorf("approved before there was a bank, and this waits: %v", missing)
	}
	put(app)
	if missing := Missing(app); len(missing) > 0 || !Agreed(app, &first) || Agreed(app, &second) {
		t.Errorf("approved for the first bank: %v waits, open to the first %v, to the second %v", missing, Agreed(app, &first), Agreed(app, &second))
	}
	look(app)
	if missing := Missing(app); len(missing) > 0 {
		t.Errorf("bank is gone, and this waits: %v", missing)
	}
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Owners = nil })
	look(app, second)
	authors, known := Authors(app)
	if len(Missing(app)) != 2 || !known || !slices.Equal(authors, []string{"ann", "zoe"}) || !strings.Contains(Remarks(app), "isn't the one") {
		t.Errorf("another bank: %v waits, written by %v (all of them: %v), %q", Missing(app), authors, known, Remarks(app))
	}
	if changed, says := ChangedBy(app), "zoe made or changed bank and can't approve this"; !slices.Equal(changed, []string{"ann"}) || !strings.Contains(Remarks(app), says) {
		t.Errorf("zoe never changed shop. It was changed by %v, and the remarks don't say %q: %s", changed, says, Remarks(app))
	}
	t.Run("changed again while the link waits", func(t *testing.T) {
		app := app.DeepCopy()
		check := func(want ...string) {
			t.Helper()
			if authors, known := Authors(app); !known || !slices.Equal(authors, []string{"ann", "ben", "zoe"}) {
				t.Errorf("can't approve: %v (all of them: %v)", authors, known)
			}
			says := strings.Contains(Remarks(app), "zoe made or changed bank and can't approve this")
			if changed := ChangedBy(app); !slices.Equal(changed, want) || says == slices.Contains(want, "zoe") {
				t.Errorf("shop was changed by %v, not by %v. Remarks: %s", want, changed, Remarks(app))
			}
		}
		saved(app, "ben", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"b@example.com"} })
		check("ann", "ben")
		saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"c@example.com"} })
		check("ann", "ben")
		saved(app, "zoe", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"d@example.com"} })
		check("ann", "ben", "zoe") // Now zoe did, too.
		saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Owners = nil })
		check("ann", "ben", "zoe")
	})
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"b@example.com"} })
	look(app, first) // An old seal, put back, or the first one restored: what was closed stays closed.
	if len(Missing(app)) != 2 {
		t.Errorf("open again without an approval: %+v", InForce(app).Spec.Links)
	}
	if put(app); len(Missing(app)) > 0 {
		t.Errorf("approved, and this waits: %v", Missing(app))
	}
	app.Status.InForce.Others[0].UID = "b2"
	if !Broken(app) {
		t.Error("somebody changed which application it is, and the seal still fits")
	}
}

// Who made an application is known as long as each version of it has a note. If one hasn't, nobody can approve a link
// in place of the one with an earlier application of that name, until somebody declares that link anew.
func TestWhoMadeAnApplication(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	look := func(app, bank *v1.ChoApplication) {
		app.Status.InForce.Others = Others(app, []v1.ChoApplication{*bank})
		if err := Seal(app, app.Status.InForce); err != nil {
			t.Fatal(err)
		}
	}
	bank := shop()
	bank.Name, bank.UID = "bank", "b2"
	bank.Annotations = map[string]string{Annotation: Note(nil, bank, "mallory")}
	saved(bank, "bob", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"b@example.com"} })
	approve(t, bank)
	saved(bank, "carl", func(s *v1.ChoApplicationSpec) { s.Owners = nil })

	app := shop()
	approve(t, app)
	look(app, bank)
	if authors, known := Authors(app); !known || !slices.Equal(authors, []string{"carl", "mallory"}) {
		t.Errorf("carl changed bank last, and mallory made it. Known as authors: %v (all of them: %v)", authors, known)
	}

	changed := bank.DeepCopy() // by more people than a request can name
	for i := range 1000 {
		saved(changed, fmt.Sprintf("user-%03d@example.com", i), func(s *v1.ChoApplicationSpec) { s.Owners = []string{fmt.Sprint(i)} })
	}
	app = shop()
	approve(t, app)
	look(app, changed)
	if remarks := Remarks(app); len(remarks) > 5000 || !strings.Contains(remarks, "user-007@example.com and 992 more made or changed bank and can't approve this") {
		t.Errorf("%d bytes: %.3000s", len(remarks), remarks)
	}

	app = shop()
	approve(t, app)
	bank.Generation++ // with the webhooks off
	approve(t, bank)
	saved(bank, "carl", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"b@example.com"} })
	approve(t, bank)
	saved(bank, "carl", func(s *v1.ChoApplicationSpec) { s.Owners = nil })
	look(app, bank)
	if authors, known := Authors(app); known || !strings.Contains(Remarks(app), "somebody whom chorister doesn't know") {
		t.Errorf("chorister can't know who made bank, and is sure that only %v wrote it: %s", authors, Remarks(app))
	}
	// The way out that UnknownAuthors names.
	links, domains := app.Spec.Links, app.Spec.Domains
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Links, s.Domains = nil, nil })
	approve(t, app)
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Links, s.Domains = links, domains })
	look(app, bank)
	if authors, known := Authors(app); !known || !slices.Equal(authors, []string{"ann"}) || len(Missing(app)) == 0 {
		t.Errorf("ann declared it anew. Authors: %v (all of them: %v), missing %v", authors, known, Missing(app))
	}
}
