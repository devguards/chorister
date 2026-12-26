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

package evidence

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// beforeGap is a log in which the line after these events is gone, so nothing shows that chorister wrote them. sure stands after it.
func beforeGap(t *testing.T, events []audit.Event, sure ...audit.Event) *audit.Excerpt {
	t.Helper()
	other := logged("chorister", "Other", "ChoCluster/main")
	log := chainOf(t, 200, slices.Concat(events, []audit.Event{other, other}, sure, []audit.Event{other})...)
	log.Lines = slices.Delete(log.Lines, len(events), len(events)+1)
	return log
}

// Somebody takes a line out, and writes before the gap what makes the rest look like something else: the application was in another namespace, the
// request was replaced or asked for again, another one came into force after it. Whoever approved their own work is still named, and it isn't over.
func TestAForgedEventBeforeAGapDoesNotHideWhoApprovedTheirOwn(t *testing.T) {
	about := func(action, namespace string, details ...string) audit.Event {
		e := logged(evil, action, appShop, details...)
		e.Namespace = namespace
		return e
	}
	again := func(sandbox string) audit.Event {
		return logged(evil, requested, "ChoPromotionRequest/shop-7", "domain", web, "sandbox", sandbox, "contentHash", "abc")
	}
	for name, test := range map[string]struct {
		wrong  string
		forged audit.Event
		place  int // after how many of the events
	}{
		"the first event is from another namespace":       {"own link", about("OpeningRejected", "elsewhere"), 0},
		"and is about something else":                     {"own link", about("PromotionApprovalRefused", "elsewhere"), 0},
		"the request was replaced":                        {"own link", about(actionOpeningReplaced, "cho-system", "request", "shop-opens-1"), 4},
		"the request was deleted":                         {"own link", about(actionOpeningDeleted, "cho-system", "request", "shop-opens-1"), 4},
		"somebody asked for the link again":               {"own link", about(actionOpeningAsked, "cho-system", "request", "shop-opens-1"), 4},
		"it was in force before":                          {"own link", about(actionInForce, "cho-system", "request", "shop-opens-1"), 4},
		"the next link came into force":                   {"own link", about(actionInForce, "cho-system", "request", "shop-opens-2"), 5},
		"another namespace, and a link nobody approved":   {"a link without an approval", about("OpeningRejected", "elsewhere"), 0},
		"another namespace, and only the cluster has it":  {"a link in the cluster only", about("OpeningRejected", "elsewhere"), 0},
		"somebody asked again before the approval":        {"own change, 1 needed", again("other"), 4},
		"somebody asked again for the same sandbox":       {"own change, 1 needed", again("try"), 4},
		"somebody asked again, for nothing":               {"own change, 1 needed", again(""), 4},
		"somebody asked again after the approval":         {"own change, 1 needed", again("other"), 5},
		"somebody asked again between the approvals":      {"own change, 2 needed", again("other"), 5},
		"somebody asked before, for another sandbox":      {"own change, 2 needed", again("other"), 3},
		"the request was deleted between the approvals":   {"own change, 2 needed", logged(evil, deleted, "ChoPromotionRequest/shop-7", "domain", web), 5},
		"asked again for nothing, between the approvals":  {"own change, 2 needed", again(""), 5},
		"the application's namespace, and its own change": {"own change, 2 needed", about("OpeningRejected", "elsewhere"), 0},
	} {
		t.Run(name, func(t *testing.T) {
			wrong := wrongs()[test.wrong]
			who := wrong.person
			if who == "" {
				who = map[string]string{"a link without an approval": "shop-opens-1", "a link in the cluster only": "shop/data"}[test.wrong]
			}
			whole := foundIn(beforeGap(t, wrong.events), wrong.content())
			if !named(slices.Concat(whole.holds, whole.allowed, whole.unknown), wrong.title, who) {
				t.Fatalf("%s isn't named without anything forged: %+v", who, whole)
			}
			f := foundIn(beforeGap(t, slices.Insert(slices.Clone(wrong.events), test.place, test.forged)), wrong.content())
			if !named(slices.Concat(f.holds, f.allowed), wrong.title, who) && !slices.ContainsFunc(f.unknown, func(f finding) bool { return strings.Contains(f.detail, who) }) {
				t.Errorf("nothing says any more what %s did. Wrong: %+v\nover: %+v\nnot known: %+v", who, f.holds, f.ended, f.unknown)
			}
			if named(f.ended, wrong.title, who) {
				t.Errorf("an event that anybody can have written ended it: %+v", f.ended)
			}
		})
	}
}

// What is written in between must not make those look guilty who approved the work of others, either.
func TestAForgedEventBeforeAGapAccusesNobodyWhoApproved(t *testing.T) {
	const cleo = "cleo@example.com"
	link := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", "shop-opens-1"}, details...)...)
	}
	of := func(actor, action string) audit.Event {
		return logged(actor, action, "ChoPromotionRequest/shop-7", "domain", web, "sandbox", "try", "contentHash", "abc")
	}
	change := logged(dana, "SandboxComponentChanged", "ChoCompute/api", "domain", web)
	change.Namespace = ownership.SandboxNamespace(shop, web, "try")
	f := foundIn(beforeGap(t, []audit.Event{
		logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")), logged(dana, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, "")),
		link(dana, actionOpeningAsked), link(cleo, actionOpeningApproved), link(evil, actionOpeningAsked), link("chorister", actionInForce, "approvedBy", cleo, "writtenBy", dana),
		logged(ada, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try"), change, of(dana, requested), of(cleo, approved), of(evil, requested), of("chorister", completed),
	}), &content{})
	for _, one := range slices.Concat(f.holds, f.ended, f.allowed) {
		if one.rank == notApproved || strings.Contains(one.detail, cleo) {
			t.Errorf("%s approved the work of somebody else, and then: %s: %s", cleo, one.title, one.detail)
		}
	}
	if !named(f.unknown, "The audit log can't confirm the approval of a link", cleo) {
		t.Errorf("want to read that somebody may have asked again after %s approved the link, got %+v", cleo, f.unknown)
	}
}

// Events from before a gap have the application in two namespaces, so nobody knows which one an event is about that it was deleted. That
// ends nothing then, and the summary says so and names the event.
func TestADeletionInAnotherNamespaceIsNamed(t *testing.T) {
	created := func(namespace string) audit.Event {
		e := logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, ""))
		e.Namespace = namespace
		return e
	}
	const title = "In which namespace the application was"
	gone := logged(dana, actionApplicationDeleted, appShop)
	forged := logged(evil, "OpeningRejected", appShop)
	forged.Namespace = "elsewhere"
	if f := foundIn(beforeGap(t, []audit.Event{created("cho-system"), forged}, gone, created("cho-system")), &content{}); !named(f.unknown, title, "event 5 (Application deleted, by "+dana+")") {
		t.Errorf("want to read who deleted the application before, got %+v", f.unknown)
	}
	if f := foundIn(beforeGap(t, []audit.Event{created("cho-system")}, gone, created("cho-system")), &content{}); named(f.unknown, title, "") {
		t.Errorf("it was in one namespace only, got %+v", f.unknown)
	}
}

// By chance: up to three events that somebody made of the real ones stand anywhere before the gap, also in front of all.
func TestForgedEventsByChanceHideNothing(t *testing.T) {
	for name, test := range wrongs() {
		t.Run(name, func(t *testing.T) {
			r := rand.New(rand.NewSource(3))
			whole := foundIn(chainOf(t, 200, test.events...), test.content())
			at := slices.IndexFunc(slices.Concat(whole.holds, whole.ended, whole.allowed), func(f finding) bool { return f.title == test.title })
			one := slices.Concat(whole.holds, whole.ended, whole.allowed)[at]
			about := test.person
			for _, subject := range []string{"mia@example.com", "shop-7", "RoleBinding shop-web/helper", "web/miner", "web/api", "chorister-rights", "zoe", "shop-opens-1", "domain"} {
				if about == "" && strings.Contains(one.detail+strings.Join(one.about, " "), subject) {
					about = subject
				}
			}
			for range 60 {
				all := slices.Clone(test.events)
				for range 1 + r.Intn(3) {
					e := inventions(r, test.events)
					if e.Timestamp.Before(firstDay) {
						e.Timestamp = firstDay
					}
					all = slices.Insert(all, r.Intn(len(all)+1), e)
				}
				f := foundIn(beforeGap(t, all), test.content())
				if !named(slices.Concat(f.holds, f.ended, f.allowed), test.title, about) && !slices.ContainsFunc(f.unknown, func(f finding) bool { return strings.Contains(f.detail, about) }) {
					t.Fatalf("nothing says any more what was about %q because of %+v\nwrong %+v\nnot known %+v", about, all, f.holds, f.unknown)
				}
				if named(whole.holds, test.title, "") && !named(f.holds, test.title, "") && named(f.ended, test.title, "") {
					t.Fatalf("what is wrong looks as if it was over because of %+v\nover %+v", all, f.ended)
				}
			}
		})
	}
}
