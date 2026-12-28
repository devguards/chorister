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
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// other is what somebody writes in the place of a good value.
const other = "other"

// The seal on what is in force is for all of it: whoever changes one part of the status by hand breaks it.
func TestInForceIsSealedAsAWhole(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for name, change := range map[string]func(*v1.ChoApplication){
		"spec":        func(app *v1.ChoApplication) { app.Status.InForce.Spec += " " },
		"generation":  func(app *v1.ChoApplication) { app.Status.InForce.Generation++ },
		"refused":     func(app *v1.ChoApplication) { app.Status.InForce.Refused = 0 },
		"request":     func(app *v1.ChoApplication) { app.Status.InForce.Request = other },
		"approved by": func(app *v1.ChoApplication) { app.Status.InForce.ApprovedBy = []string{"ann"} },
		"since":       func(app *v1.ChoApplication) { app.Status.InForce.Since = &metav1.Time{Time: time.Unix(5, 0)} },
		"uid":         func(app *v1.ChoApplication) { app.UID = other },
		"name":        func(app *v1.ChoApplication) { app.Name = other },
		"namespace":   func(app *v1.ChoApplication) { app.Namespace = other },
	} {
		app := shop()
		app.Status.InForce = &v1.InForce{Spec: Wanted(app).Text(), Generation: 1, Refused: 1, Request: "r", ApprovedBy: []string{"ben"}, Since: &metav1.Time{Time: time.Unix(9, 0)}}
		if err := Seal(app, app.Status.InForce); err != nil {
			t.Fatal(err)
		}
		if Broken(app) {
			t.Fatal("a good seal is taken for a bad one")
		}
		if change(app); !Broken(app) {
			t.Errorf("somebody changed the %s, and the seal still fits", name)
		}
	}
}

// noted is an application whose first link is in force, and ann has added another one since, which waits.
func noted(t *testing.T) *v1.ChoApplication {
	t.Helper()
	app := shop()
	approve(t, app)
	saved(app, "ann", func(s *v1.ChoApplicationSpec) {
		s.Links = append(s.Links, v1.LinkSpec{Target: "evil", TargetDomain: "x", Port: 1, Consumers: []string{"web"}})
	})
	return app
}

func rewrite(t *testing.T, app *v1.ChoApplication, change func(*trail)) {
	t.Helper()
	var note trail
	if err := json.Unmarshal([]byte(app.Annotations[Annotation]), &note); err != nil {
		t.Fatal(err)
	}
	change(&note)
	text, _ := json.Marshal(note)
	app.Annotations[Annotation] = string(text)
}

// The note about the changes since the last approval decides what is still in force and who may
// approve the rest. One that somebody rewrote, or that is about something else, says nothing.
func TestNoteIsSealedAsAWhole(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	if app := noted(t); len(InForce(app).Spec.Links) != 1 || len(Missing(app)) != 1 {
		t.Fatalf("a good note keeps %+v and lacks %v", InForce(app).Spec.Links, Missing(app))
	}
	note := func(change func(*trail)) func(*testing.T, *v1.ChoApplication) {
		return func(t *testing.T, app *v1.ChoApplication) { rewrite(t, app, change) }
	}
	for name, change := range map[string]func(*testing.T, *v1.ChoApplication){
		"kept": func(t *testing.T, app *v1.ChoApplication) {
			rewrite(t, app, func(n *trail) { n.Kept = Wanted(app) }) // all of it, also what waits
		},
		"authors": note(func(n *trail) { n.Authors = []string{"zoe"} }),
		"since":   note(func(n *trail) { n.Since = n.Since.Add(-time.Hour) }),
		"unknown": note(func(n *trail) { n.Unknown = true }),
		"others":  note(func(n *trail) { n.Others = map[string]string{"ann": "bank"} }), // so that ann didn't change it
		"made":    note(func(n *trail) { n.Made = "zoe" }),
		"seal":    note(func(n *trail) { n.Seal = "" }),
		"note's generation": func(t *testing.T, app *v1.ChoApplication) {
			app.Generation++
			rewrite(t, app, func(n *trail) { n.Generation++ })
		},
		"generation":         func(_ *testing.T, app *v1.ChoApplication) { app.Generation += 2 }, // changed and changed back while the webhooks were off
		"what is wanted now": func(_ *testing.T, app *v1.ChoApplication) { app.Spec.Links[1].Port = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			app := noted(t)
			change(t, app)
			if links := InForce(app).Spec.Links; len(links) != 0 {
				t.Errorf("open: %+v", links)
			}
			if authors, known := Authors(app); known {
				t.Errorf("chorister is sure that only %v wrote it", authors)
			}
		})
	}
	// Sealed for another application, whatever is in it.
	for name, change := range map[string]func(*v1.ChoApplication){
		"uid":       func(app *v1.ChoApplication) { app.UID = other },
		"name":      func(app *v1.ChoApplication) { app.Name = other },
		"namespace": func(app *v1.ChoApplication) { app.Namespace = other },
	} {
		app := noted(t)
		change(app)
		if _, good := trailOf(app, true); good {
			t.Errorf("a note of another application counts: %s", name)
		}
	}
}

// Everybody who wrote something since the last approval stays an author, whoever changes something after them.
func TestAuthorsStayUntilTheNextApproval(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := noted(t)
	saved(app, "zoe", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"b@example.com"} })
	if authors, known := Authors(app); !known || !slices.Equal(authors, []string{"ann", "zoe"}) {
		t.Errorf("authors %v, known %v", authors, known)
	}
}

// What somebody takes back is gone, also if they want it again before chorister looks.
func TestWhatWasTakenBackWaitsAgain(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := noted(t)
	links := app.Spec.Links
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Links = nil })
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Links = links })
	if counts := InForce(app).Spec.Links; len(counts) != 0 || len(Missing(app)) != 2 {
		t.Errorf("open: %+v, missing %v", counts, Missing(app))
	}
}

// Without a role that was approved before, the ones from before go on. With none, nobody could ever approve.
func TestOldRolesApproveNewOnes(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := shop()
	approve(t, app)
	app.Spec.Policy.Promotion.AllowedRoles = []string{"viewer"}
	if roles := InForce(app).Spec.Policy.Promotion.AllowedRoles; !slices.Equal(roles, []string{"org-admin", "domain-admin"}) {
		t.Errorf("these approve: %v", roles)
	}
}

// Somebody who takes away the note's "unknown" could approve what they wrote while the webhooks were off.
func TestUnknownAuthorsStayUnknown(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := noted(t)
	app.Spec.Links[1].Port = 2 // by mallory, with the webhooks off
	app.Generation++
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"b@example.com"} })
	if authors, known := Authors(app); known {
		t.Fatalf("mallory wrote what waits, and an edit of ann later chorister is sure that only %v did", authors)
	}
	rewrite(t, app, func(n *trail) { n.Unknown = false })
	if authors, known := Authors(app); known {
		t.Errorf("somebody took out that others wrote it, and chorister is sure that only %v did", authors)
	}
}

// What somebody put in force by hand doesn't get into the next note either.
func TestNoteKeepsNothingOfABrokenStatus(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := shop()
	app.Status.InForce = &v1.InForce{Spec: Wanted(app).Text(), Generation: 1}
	saved(app, "ann", func(s *v1.ChoApplicationSpec) { s.Owners = []string{"b@example.com"} })
	var note trail
	rewrite(t, app, func(n *trail) { note = *n })
	if note.Kept.hasWays() || !note.Unknown {
		t.Errorf("the note keeps %s, unknown %v", note.Kept.Text(), note.Unknown)
	}
}

// chorister refused what stood in the status. The note from before that still has its seal, and counts no more.
func TestOldNoteDoesntCountAfterARefusal(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := noted(t)
	app.Status.InForce = &v1.InForce{Spec: InForce(app).Status.InForce.Spec, Refused: app.Generation}
	if err := Seal(app, app.Status.InForce); err != nil {
		t.Fatal(err)
	}
	if links := InForce(app).Spec.Links; len(links) != 0 {
		t.Errorf("open: %+v", links)
	}
	if authors, known := Authors(app); known {
		t.Errorf("chorister is sure that only %v wrote it", authors)
	}
}

// Taking status.inForce out altogether is a change by hand like any other, as long as the note says that something was in it.
func TestInForceThatIsGoneIsBroken(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	app := shop()
	saved(app, "ann", func(*v1.ChoApplicationSpec) {})
	if Broken(app) {
		t.Error("nothing was in force, and chorister says that somebody took it out")
	}
	app = noted(t)
	if app.Status.InForce = nil; !Broken(app) {
		t.Error("chorister doesn't see that somebody took out what was in force")
	}
	if links := InForce(app).Spec.Links; len(links) != 0 {
		t.Errorf("open: %+v", links)
	}
}

// chorister once kept a link with auth closed, and somebody approved it like that. Without the field it reads like one that
// is open, so that approval doesn't count for it. One with a rate limit was open all the time, and stays open.
func TestApprovalOfALinkWithAuthDoesntOpenIt(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for name, test := range map[string]struct {
		field string
		open  bool
	}{
		"auth":            {`"auth":{"type":"jwt"}`, false},
		"auth of no type": {`"auth":{}`, false},
		"no auth":         {`"auth":null`, true},
		"a rate limit":    {`"rateLimit":{"requestsPerMinute":5},"circuitBreaker":{"consecutiveErrors":5}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			app := shop()
			approve(t, app)
			in := app.Status.InForce
			was := strings.Replace(in.Spec, `"port":443,`, `"port":443,`+test.field+",", 1)
			if was == in.Spec {
				t.Fatalf("no link in %s", in.Spec)
			}
			in.Spec = was
			if err := Seal(app, in); err != nil {
				t.Fatal(err)
			}
			if Broken(app) {
				t.Error("what an older version sealed counts as changed by hand")
			}
			for who, links := range map[string]int{"controller": len(InForce(app).Spec.Links), "command line": len(InForceUnverified(app).Spec.Links)} {
				if (links == 1) != test.open {
					t.Errorf("for the %s %d links are open", who, links)
				}
			}
			if missing := Missing(app); (len(missing) == 0) != test.open || !test.open && !strings.Contains(missing[0].Text, "may reach bank/api on port 443") {
				t.Errorf("waits for approval: %v", missing)
			}
			// So it is in the note that the webhook made with the next change.
			var note trail
			if err := json.Unmarshal([]byte(`{"kept":`+was+`}`), &note); err != nil || (len(note.Kept.Links) == 1) != test.open {
				t.Errorf("the note keeps %v open: %v", note.Kept.Links, err)
			}
		})
	}
}

// An approval is for exactly what it says. What is only like it waits, and keeps the old way open.
func TestApprovalOfSomethingAlikeDoesntCount(t *testing.T) {
	vouch.Use([]byte("the key of the tests"))
	for name, test := range map[string]struct {
		approved, wanted func(*v1.ChoApplicationSpec)
		says             string
		closed           func(v1.ChoApplicationSpec) bool
	}{
		"consumes from another domain": {
			func(*v1.ChoApplicationSpec) {},
			func(s *v1.ChoApplicationSpec) { s.Domains[0].Consumes[0].Domain = "vault" }, "api in shop/web may reach main in shop/vault on port 5432",
			func(s v1.ChoApplicationSpec) bool { return len(s.Domains[0].Consumes) == 0 }},
		"write to another database": {
			func(s *v1.ChoApplicationSpec) { s.Domains[1].Supplies.Databases[0].Access = "write" },
			func(s *v1.ChoApplicationSpec) {
				s.Domains[1].Supplies.Databases = append(s.Domains[1].Supplies.Databases, v1.SuppliedDatabase{Name: "rest", Access: "write"})
			}, "whoever reaches the database rest",
			func(s v1.ChoApplicationSpec) bool {
				return slices.Equal(s.Domains[1].Supplies.Databases, []v1.SuppliedDatabase{{Name: "main", Access: "write"}, {Name: "rest", Access: "read"}})
			}},
		"no login, where nothing about logins was approved": {
			func(s *v1.ChoApplicationSpec) { s.Policy.Network.Ingress = nil },
			func(s *v1.ChoApplicationSpec) {
				s.Policy.Network.Ingress = &v1.IngressPolicy{AllowAnonymousRoutes: true}
			}, "everybody without a login",
			func(s v1.ChoApplicationSpec) bool { return !s.Policy.Network.Ingress.AllowAnonymousRoutes }},
		"no login, where nothing about the network was approved": {
			func(s *v1.ChoApplicationSpec) { s.Policy.Network = nil },
			func(s *v1.ChoApplicationSpec) {
				s.Policy.Network = &v1.AppNetworkPolicy{Ingress: &v1.IngressPolicy{AllowAnonymousRoutes: true}}
			}, "everybody without a login",
			func(s v1.ChoApplicationSpec) bool { return !s.Policy.Network.Ingress.AllowAnonymousRoutes }},
	} {
		t.Run(name, func(t *testing.T) {
			app := shop()
			test.approved(&app.Spec)
			approve(t, app)
			test.wanted(&app.Spec)
			missing := Missing(app)
			if len(missing) != 1 || !strings.Contains(missing[0].Text, test.says) {
				t.Errorf("missing %v, want one with %q", missing, test.says)
			}
			if counts := InForce(app).Spec; !test.closed(counts) {
				t.Errorf("it counts already: %+v", counts)
			}
		})
	}
}
