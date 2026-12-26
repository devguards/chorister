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
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const evil = "eve@example.com"

// wrongs are logs in which something is wrong, each with the words that say so.
func wrongs() map[string]struct {
	events  []audit.Event
	content func() *content
	title   string
	person  string // who is accused
} {
	const ben, cleo = "ben@example.com", "cleo@example.com"
	about := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", "shop-opens-1"}, details...)...)
	}
	of := func(who, action string, details ...string) audit.Event {
		return logged(who, action, "ChoPromotionRequest/shop-7", append(details, "domain", web, "sandbox", "try", "contentHash", "abc")...)
	}
	policy := func(approvers int) string {
		return fmt.Sprintf(`{"policy":{"promotion":{"requiredApprovers":%d}}}`, approvers)
	}
	sandbox := logged(ada, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try")
	change := logged(ben, "SandboxComponentChanged", "ChoCompute/api", "domain", web)
	change.Namespace = ownership.SandboxNamespace(shop, web, "try")
	created := logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, ""))
	declares := logged(ben, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, ""))
	none := func() *content { return &content{} }
	request := func(phase string, approvers ...string) func() *content {
		return func() *content {
			p := choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "shop-7", Namespace: "cho-system", CreationTimestamp: metav1.NewTime(firstDay.AddDate(0, 0, 10))},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: shop, Domain: web, Sandbox: "try", RequestedBy: dana}}
			p.Status.Phase, p.Status.Content = phase, &choristerv1alpha1.PromotionContent{Hash: "abc"}
			for _, name := range approvers {
				p.Status.Approvals = append(p.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: name, Role: "org-admin", ApprovedAt: metav1.NewTime(firstDay.AddDate(0, 0, 20))})
			}
			return &content{promotions: []choristerv1alpha1.ChoPromotionRequest{p}}
		}
	}
	access := func() *content {
		return &content{memberships: []choristerv1alpha1.ChoDomainMembership{{ObjectMeta: metav1.ObjectMeta{Name: "mia", Namespace: "cho-system", CreationTimestamp: metav1.NewTime(firstDay.AddDate(0, 0, 50))},
			Spec:   choristerv1alpha1.ChoDomainMembershipSpec{Application: shop, Domain: web, Identity: "mia@example.com", Role: "viewer"},
			Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: membershipActive}}}}
	}
	gives := func(action, state, end string) audit.Event {
		return logged(ada, action, "ChoDomainMembership/mia", "application", shop, "domain", web, "identity", "mia@example.com", "role", "viewer", "state", state, factEnd, end)
	}
	inCluster := func() *content {
		app := choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop, Namespace: "cho-system", Generation: 1, CreationTimestamp: metav1.NewTime(firstDay.AddDate(0, 0, 3))}}
		readSpec(&audit.Record{Event: audit.Event{Details: map[string]string{"spec": spec(webReads+","+dataSells, "")}}}, &app.Spec)
		since := metav1.NewTime(firstDay.AddDate(0, 0, 30))
		app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(&app).Text(), Generation: 1, Request: "shop-opens-1", ApprovedBy: []string{evil}, Since: &since}
		return &content{declared: &declared{Application: app}}
	}
	wrong := func(action, detail, name string) audit.Event {
		return logged("chorister", action, appShop, detail, name, "domain", web)
	}
	type one = struct {
		events  []audit.Event
		content func() *content
		title   string
		person  string
	}
	return map[string]one{
		"own change, 2 needed": {[]audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", policy(2)), sandbox, change, of(dana, requested), of(ben, approved), of(cleo, approved)},
			none, "Somebody approved their own change to production", ben},
		"own change, and the end of that approval is on record for another one": {[]audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", policy(2)), sandbox, change, of(dana, requested), of(cleo, approved), of(ben, approved),
			of("chorister", ended, "named", "zoe")}, none, "Somebody approved their own change to production", ben},
		"own change, 1 needed": {[]audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", policy(1)), sandbox, change, of(dana, requested), of(ben, approved)},
			none, "Whoever approved a change to production also wrote it", ben},
		"own link": {[]audit.Event{created, declares, about(ben, actionOpeningAsked), about(ben, actionOpeningApproved), about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)},
			none, "Somebody approved a link that they declared", ben},
		"a link without an approval": {[]audit.Event{created, declares, about(ben, actionOpeningAsked), about("chorister", actionInForce, "approvedBy", cleo, "writtenBy", ben)},
			none, "A link is in force without an approval in the audit log", ""},
		"a link in the cluster only":        {[]audit.Event{created, declares}, inCluster, "A link is in force without an approval in the audit log", ""},
		"access that the log doesn't know":  {[]audit.Event{created}, access, "Access that the audit log doesn't know", ""},
		"access that was taken away":        {[]audit.Event{created, gives("MembershipGranted", membershipActive, ""), gives("MembershipRemoved", "", "")}, access, "Access that is not as the audit log says", ""},
		"access that ended late":            {[]audit.Event{created, gives("MembershipGranted", membershipActive, "2025-03-01T13:00:00Z"), gives(membershipExpired, "Expired", "2025-03-01T13:00:00Z")}, none, "Access may have gone on after its end", ""},
		"an approval that nobody gave":      {[]audit.Event{created, of(dana, requested)}, request(choristerv1alpha1.PromotionPending, cleo), "The audit log knows nothing of this", ""},
		"a state that it never got to":      {[]audit.Event{created, of(dana, requested)}, request(choristerv1alpha1.PromotionExecuting), "The audit log knows nothing of this", ""},
		"an approval that was taken out":    {[]audit.Event{created, of(dana, requested), of(cleo, approved)}, request(choristerv1alpha1.PromotionPending), "A request says something else than the audit log", ""},
		"a request that was taken away":     {[]audit.Event{created, of(dana, requested)}, func() *content { return &content{promotions: []choristerv1alpha1.ChoPromotionRequest{}} }, "A request for production is gone, and nothing says who deleted it", ""},
		"rights of somebody else":           {[]audit.Event{created, wrong("ForeignRoleBindingFound", "binding", "RoleBinding shop-web/helper")}, none, "Rights that no membership gives", ""},
		"a component that nobody promoted":  {[]audit.Event{created, wrong("UnpromotedComponentFound", "component", "ChoCompute web/miner")}, none, "Something in production that no promotion put there like this", ""},
		"a component that is missing":       {[]audit.Event{created, wrong("PromotedComponentMissing", "component", "ChoCompute web/api")}, none, "Something is missing in production that no promotion took away", ""},
		"the rules were off":                {[]audit.Event{created, logged("unknown", "AdmissionRulesMissing", "ChoCluster/main", "problems", "ValidatingAdmissionPolicyBinding chorister-rights is missing")}, none, "The rules that let only chorister change the network, access and production are not all in force", ""},
		"somebody used chorister's account": {[]audit.Event{created, logged(edits.Controller, "MembershipGranted", "ChoDomainMembership/zoe", "account", edits.OwnAccount, "identity", "zoe")}, none, "Somebody used chorister's own account", ""},
	}
}

// inventions are events that somebody may add: each that is real, with another action, person, time or detail.
func inventions(r *rand.Rand, real []audit.Event) audit.Event {
	actions := append(Beginnings(), requested, approved, ended, rejected, deleted, completed, "PromotionExecuting", "SandboxCreated", "SandboxDestroyed", "SandboxAutoDestroyed", "SandboxComponentCreated",
		"SandboxComponentChanged", actionApplicationEdited, "MembershipEdited", audit.ActionLogOff, audit.ActionLogBegunAgain, "ClusterDeleted")
	e := real[r.Intn(len(real))]
	e.Details = maps.Clone(e.Details)
	if r.Intn(4) > 0 {
		e.Action = actions[r.Intn(len(actions))]
	}
	e.Actor = []string{e.Actor, real[r.Intn(len(real))].Actor, evil, "cleo@example.com", "zoe@example.com"}[r.Intn(5)]
	e.Timestamp = []time.Time{firstDay.AddDate(-1, 0, 0), firstDay, firstDay.AddDate(0, 0, 12), firstDay.AddDate(0, 0, 100).Add(59 * time.Minute)}[r.Intn(4)]
	if r.Intn(4) == 0 {
		e.Namespace = "elsewhere"
	}
	for key, values := range map[string][]string{"named": {"ben@example.com", "cleo@example.com"}, "approvedBy": {evil}, "spec": {`{"policy":{"promotion":{"requiredApprovers":1}}}`, spec(webReads+","+dataSells, "")},
		"state": {membershipActive, ""}, "name": {"try"}, "sandbox": {"try", "other"}, choristerv1alpha1.EditorsDetail: {"zoe@example.com"}, "deletedAt": {"2025-03-20T12:00:00Z"}} {
		if r.Intn(3) == 0 {
			e.Details[key] = values[r.Intn(len(values))]
		}
	}
	return e
}

func foundIn(log *audit.Excerpt, c *content) *findings {
	c.log = log
	return newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, c).f
}

func named(all []finding, title, detail string) bool {
	return slices.ContainsFunc(all, func(f finding) bool { return f.title == title && strings.Contains(f.detail, detail) })
}

// The log has no events with the first numbers, because there was no Loki yet. Somebody who can only write into it can add
// such, and that isn't a problem that anybody sees at once. Whatever these say, what is wrong stays where it was, and nobody is accused who wasn't.
func TestAddedEventsTakeNothingBack(t *testing.T) {
	const early = 4 // An added one that is followed by a real one would be found out.
	for name, test := range wrongs() {
		t.Run(name, func(t *testing.T) {
			r := rand.New(rand.NewSource(1))
			log := func(invented ...audit.Event) *audit.Excerpt {
				log := chainOf(t, 200, append(slices.Repeat([]audit.Event{logged(ada, "ClusterChanged", "ChoCluster/main")}, early), test.events...)...)
				log.Head.StdoutOnly = early
				log.Lines = log.Lines[early:]
				if len(invented) > 0 {
					log.Lines = append(chainOf(t, 200, invented...).Lines, log.Lines...)
				}
				return log
			}
			at := func(f *findings) []finding { return slices.Concat(f.holds, f.ended, f.allowed) }
			was := at(foundIn(log(), test.content()))
			if !named(was, test.title, test.person) {
				t.Fatalf("%q isn't there without anything added: %+v", test.title, was)
			}
			for range 60 {
				all := []audit.Event{inventions(r, test.events), inventions(r, test.events), inventions(r, test.events)}
				log := log(all...)
				if n := len(log.Verify().Problems); n > 0 {
					t.Fatalf("want no problem, got %d", n)
				}
				f := foundIn(log, test.content())
				now := at(f)
				for _, one := range was {
					if !named(now, one.title, one.detail) && !named(now, one.title, test.person) || named(f.holds, one.title, "") != namedLike(was, one) {
						t.Fatalf("%q is gone from where it was because of %+v\nnow %+v\nnot checked %+v", one.title, all, now, f.unknown)
					}
				}
				for _, one := range now {
					if strings.HasPrefix(one.title, "Somebody approved") && !named(was, one.title, "") {
						t.Fatalf("somebody is accused because of %+v: %+v", all, one)
					}
				}
			}
		})
	}
}

func namedLike(was []finding, one finding) bool {
	return one.until.IsZero() && !strings.HasPrefix(one.title, "Whoever") && named(was, one.title, "")
}

// Somebody takes a line out of the log and writes the one before it anew: that something is over. The gap is a problem that everybody
// sees, and nothing shows that chorister wrote what is before it. So that ends nothing. Where it would excuse a person, the summary names them under what nobody knows.
func TestWhatIsBeforeAGapEndsNothing(t *testing.T) {
	other := logged("chorister", "Other", appShop)
	end := func(action, detail, name string) audit.Event {
		return logged("chorister", action, appShop, detail, name, "domain", web)
	}
	of := func(action string, details ...string) audit.Event {
		return logged("chorister", action, "ChoPromotionRequest/shop-7", append(details, "domain", web)...)
	}
	const own = "Whether somebody approved their own change to production"
	for name, test := range map[string]struct {
		wrote  audit.Event
		doubt  string // else it is still wrong now, as it was
		detail string
	}{
		"rights of somebody else":          {end("ForeignRoleBindingGone", "binding", "RoleBinding shop-web/helper"), "", "Event 3 says that it was over, but a line after that one is missing"},
		"a component that is missing":      {logged(ada, actionApplicationDeleted, appShop), "", "Event 3 says that it was over"},
		"a request that was taken away":    {of(deleted), "", "Event 3 says who deleted it, but a line after that one is missing"},
		"own change, 1 needed":             {of(ended, "named", "ben@example.com"), own, "ben@example.com in request shop-7 for domain web may have"},
		"own link":                         {logged(ada, "ClusterChanged", "ChoCluster/main"), "", "ben@example.com approved it"},
		"access that the log doesn't know": {logged(ada, actionApplicationDeleted, appShop), "", "mia@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			one := wrongs()[name]
			n := len(one.events)
			log := chainOf(t, 200, append(slices.Clone(one.events), other, other, other)...)
			log.Lines = slices.Delete(log.Lines, n+1, n+2)
			log.Lines[n] = chainOf(t, 200, append(slices.Clone(one.events), test.wrote)...).Lines[n]
			c := one.content()
			f := foundIn(log, c)
			title, where := one.title, slices.Concat(f.holds, f.allowed)
			if test.doubt != "" {
				title, where = test.doubt, f.unknown
			}
			if !named(where, title, test.detail) {
				t.Errorf("want %q with %q\nnow %+v\nover %+v\nnot checked %+v", title, test.detail, where, f.ended, f.unknown)
			}
		})
	}
}

// Somebody takes lines out and writes before the gap what would have made something right: a grant, easier rules, an approval. It can be
// true, because a log that lost a line looks the same. So nobody is accused, but the summary names whom it is about, and the event that says so,
// under what nobody knows and beside what it is about.
func TestWhatExcusesBeforeAGapIsNamed(t *testing.T) {
	other := logged("chorister", "Other", appShop)
	of := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, "ChoPromotionRequest/shop-7", append(details, "domain", web, "sandbox", "try")...)
	}
	grant := logged(ada, "MembershipGranted", "ChoDomainMembership/mia", "application", shop, "domain", web, "identity", "mia@example.com", "role", "viewer", "state", membershipActive, factEnd, "")
	otherEnd := grant
	otherEnd.Action, otherEnd.Details = "MembershipChanged", maps.Clone(grant.Details)
	otherEnd.Details[factEnd] = "2026-01-01T00:00:00Z"
	const cleo = "cleo@example.com"
	const own, requests, inLog = "Whether somebody approved their own change to production", "Whether people decided about requests as the audit log says", "Whether the audit log has this access"
	for name, test := range map[string]struct {
		wrote  audit.Event
		before int // how many of the events come after it, at the end
		title  string
		detail string
		beside string // in the text of the summary
	}{
		"access that the log doesn't know": {grant, 0, inLog, "mia@example.com as viewer in domain web (event 2)", "Granted, ada@example.com (event 2, not proven)"},
		"access that was taken away":       {grant, 0, inLog, "mia@example.com as viewer in domain web (event 4)", "Granted, ada@example.com (event 4, not proven)"},
		"access that ended late":           {otherEnd, 1, "Whether access went on after its end", "mia@example.com as viewer in domain web", ""},
		"own change, 2 needed": {logged(ada, actionApplicationCreated, appShop, "spec", `{"policy":{"promotion":{"requiredApprovers":1}}}`), 5, own, "ben@example.com in request shop-7 for domain web may have",
			"ben@example.com in request shop-7 for domain web may have"},
		"own change, 1 needed": {logged(ada, actionApplicationCreated, appShop, "spec", `{"policy":{"promotion":{"requiredApprovers":7}}}`), 4, own, "ben@example.com in request shop-7 for domain web may have", ""},
		"an approval that nobody gave": {of(cleo, approved, "role", "org-admin", "approvedAt", "2025-01-21T12:00:00Z"), 0, requests,
			"request shop-7 for domain web: dana@example.com asked for it (event 2), cleo@example.com approved it (event 3)", "(event 3, not proven)"},
		"a state that it never got to": {of("chorister", "PromotionExecuting"), 0, requests, "it got to the state Executing (event 3)", ""},
	} {
		t.Run(name, func(t *testing.T) {
			one := wrongs()[name]
			events := slices.Insert(slices.Clone(one.events), len(one.events)-test.before, test.wrote)
			n := len(events)
			if strings.HasPrefix(name, "own change") { // The first event says 2. The added one has the time after it.
				events[1].Timestamp = firstDay.Add(time.Hour)
			}
			log := chainOf(t, 200, append(events, other, other, other)...)
			log.Lines = slices.Delete(log.Lines, n+1, n+2)
			c := one.content()
			c.log = log
			s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, c)
			if !named(s.f.unknown, test.title, test.detail) {
				t.Errorf("want %q with %q, got %+v\nwrong %+v", test.title, test.detail, s.f.unknown, s.f.holds)
			}
			s.findingsSection()
			s.promotionSection()
			s.membershipSection()
			if whole := s.String(); !strings.Contains(whole, test.beside) {
				t.Errorf("want %q in\n%s", test.beside, whole)
			}
			// With the whole log, it is as it says.
			log = chainOf(t, 200, append(events, other, other, other)...)
			if f := foundIn(log, one.content()); named(f.unknown, test.title, "") || named(slices.Concat(f.holds, f.ended), one.title, "") {
				t.Errorf("nothing is missing, so want neither a doubt nor %q, got %+v and %+v", one.title, f.unknown, slices.Concat(f.holds, f.ended))
			}
		})
	}
}

// The same with whatever somebody may write before the gap: what is wrong is still there, or the summary says under what nobody knows whom or what
// it was about, and not only that there is a gap.
func TestWhatIsForgedBeforeAGapHidesNothing(t *testing.T) {
	other := logged("chorister", "Other", appShop)
	for name, test := range wrongs() {
		t.Run(name, func(t *testing.T) {
			r := rand.New(rand.NewSource(1))
			log := func(place int, forged ...audit.Event) *audit.Excerpt { // place is after how many of the events they stand
				gap := uint64(len(test.events) + len(forged) + 2)
				log := chainOf(t, 200, slices.Concat(slices.Insert(slices.Clone(test.events), place, forged...), []audit.Event{other, other, other})...)
				log.Lines = slices.DeleteFunc(log.Lines, func(line audit.Line) bool { return audit.NumberOf(line.Text) == gap })
				return log
			}
			f := foundIn(chainOf(t, 200, test.events...), test.content())
			at := slices.IndexFunc(slices.Concat(f.holds, f.ended, f.allowed), func(f finding) bool { return f.title == test.title })
			if at < 0 {
				t.Fatalf("%q isn't there without anything forged: %+v", test.title, f)
			}
			one := slices.Concat(f.holds, f.ended, f.allowed)[at]
			about := test.person
			for _, subject := range []string{"mia@example.com", "shop-7", "RoleBinding shop-web/helper", "web/miner", "web/api", "chorister-rights", "zoe", "shop-opens-1"} {
				if about == "" && strings.Contains(one.detail+strings.Join(one.about, " "), subject) {
					about = subject
				}
			}
			for range 40 {
				all := []audit.Event{inventions(r, test.events), inventions(r, test.events), inventions(r, test.events)}[:1+r.Intn(3)]
				for i := range all {
					if all[i].Timestamp.Before(firstDay) { // chainOf files them by that, and a line with a higher number isn't from before the period.
						all[i].Timestamp = firstDay
					}
				}
				place := 1 + r.Intn(len(test.events))
				f := foundIn(log(place, all...), test.content())
				if now := slices.Concat(f.holds, f.ended, f.allowed); !named(now, one.title, about) && !slices.ContainsFunc(append(now, f.unknown...), func(f finding) bool { return strings.Contains(f.detail, about) }) {
					t.Fatalf("nothing says any more what was about %q because of %+v after %d\nnow %+v\nnot checked %+v", about, all, place, now, f.unknown)
				}
			}
		})
	}
}

// withoutAfter is the log of events in which the line after the first n of them is gone. There are always some more.
func withoutAfter(t *testing.T, n int, events ...audit.Event) *audit.Excerpt {
	t.Helper()
	other := logged("chorister", "Other", appShop)
	log := chainOf(t, 200, slices.Concat(events[:n], []audit.Event{other}, events[n:], []audit.Event{other, other})...)
	log.Lines = slices.Delete(log.Lines, n, n+1)
	return log
}

// A link is in force in the cluster. Whatever the log says before a gap about how that came, or that it was over, may be written by whoever took the line
// out. So it is neither right nor wrong: the summary names the link, the request, who approved it as the cluster says, and the event.
func TestALinkThatOnlyEventsBeforeAGapApprove(t *testing.T) {
	const title, ledger = "Whether somebody else approved what is in force, as the audit log says", "in application shop: everything in shop/web may reach ledger in shop/data on port 5432 (event "
	const over, wrong = "The audit log can't confirm the approval of a link", "A link is in force without an approval in the audit log"
	const cluster = ". The cluster says that it is approved by eve@example.com with request shop-opens-1"
	one := wrongs()["a link in the cluster only"]
	force := func(opens string) audit.Event {
		return logged("chorister", actionInForce, appShop, "request", "shop-opens-1", "approvedBy", evil, "writtenBy", ada, "opens", opens)
	}
	created, link := one.events[0], one.events[1]
	gone := logged(ada, actionApplicationDeleted, appShop)
	refused := logged("chorister", actionInForceRefused, appShop, "claims", "all", "reason", "no seal")
	const opens = "everything in shop/web may reach ledger in shop/data on port 5432; stats/night may reach ledger, api in shop/data on port 8080"
	for name, test := range map[string]struct {
		gap    int
		events []audit.Event
		title  string
		detail string
	}{
		"deleted, and made again with it":       {4, []audit.Event{created, link, gone, link}, title, ledger + "4)" + cluster},
		"deleted, and changed after the gap":    {3, []audit.Event{created, link, gone, link}, title, ledger + "3)" + cluster},
		"deleted":                               {3, []audit.Event{created, link, gone}, over, "everything in shop/web may reach ledger"},
		"in force":                              {3, []audit.Event{created, link, force(opens)}, title, ledger + "3)" + cluster},
		"declared, and something else in force": {2, []audit.Event{created, link, force("another way")}, title, ledger + "2)" + cluster},
		"declared, and in force after the gap":  {2, []audit.Event{created, link, force(opens)}, "", ""},
		"declared and in force after the gap":   {1, []audit.Event{created, link, force("another way")}, "", ""},
		"in force, and taken back":              {4, []audit.Event{created, link, force(opens), created}, over, "everything in shop/web may reach ledger"},
		"in force, and refused":                 {4, []audit.Event{created, link, force(opens), refused}, over, "the last of them event 4"},
		"in force, and taken back for sure":     {3, []audit.Event{created, link, force(opens), created}, wrong, "everything in shop/web may reach ledger"},
		"declared only":                         {2, []audit.Event{created, link}, wrong, "everything in shop/web may reach ledger"},
		"how many approvals it takes":           {3, []audit.Event{created, link, force(opens)}, title, "in application shop: that a promotion takes 0 approvals (event 3)"},
	} {
		t.Run(name, func(t *testing.T) {
			f := foundIn(withoutAfter(t, test.gap, test.events...), one.content())
			where := f.unknown
			if test.title == wrong {
				where = f.holds
			} else if named(slices.Concat(f.holds, f.ended), wrong, "The cluster says") {
				t.Errorf("nobody knows, so it isn't wrong: %+v", f.holds)
			}
			if test.title != "" && !named(where, test.title, test.detail) {
				t.Errorf("want %q with %q, got %+v", test.title, test.detail, where)
			} else if test.title == "" && named(f.unknown, title, ledger) {
				t.Errorf("chorister wrote for sure that it was approved, got %+v", f.unknown)
			}
			// Without a gap nothing of this is said.
			if f := foundIn(chainOf(t, 200, test.events...), one.content()); named(f.unknown, title, "") || named(f.unknown, over, "") {
				t.Errorf("nothing is missing, got %+v", f.unknown)
			}
		})
	}
}

// The same for a request that the log has. What it took can be from before the gap, and the approval from after it.
func TestARequestThatOnlyEventsBeforeAGapApprove(t *testing.T) {
	const title, cleo = "Whether somebody else approved what is in force, as the audit log says", "cleo@example.com"
	events := slices.Insert(slices.Clone(wrongs()["a link without an approval"].events), 3, logged(cleo, actionOpeningApproved, appShop, "request", "shop-opens-1"))
	for gap, want := range map[int]string{
		5: "request shop-opens-1 of application shop: cleo@example.com approved it (event 4), it took 1 approval (event 1), it came into force (event 5)",
		4: "request shop-opens-1 of application shop: cleo@example.com approved it (event 4), it took 1 approval (event 1). Lines after",
		1: "request shop-opens-1 of application shop: it took 1 approval (event 1). Lines after",
	} {
		if f := foundIn(withoutAfter(t, gap, events...), &content{}); !named(f.unknown, title, want) {
			t.Errorf("a gap after event %d: want %q, got %+v", gap, want, f.unknown)
		}
	}
	if f := foundIn(chainOf(t, 200, events...), &content{}); named(f.unknown, title, "") {
		t.Errorf("nothing is missing, got %+v", f.unknown)
	}
}

// An approval that says who changed the sandbox shows that chorister compared the names. Before a gap somebody can have written it, and then
// it leaves open whether the approver is among them.
func TestNobodyKnowsWhatWasCheckedBeforeAGap(t *testing.T) {
	const title, checked, bob, olga = "Whether somebody approved their own change to production", "chorister checked for each of them", "bob@example.com", "olga@example.com"
	ask := []string{"domain", web, "sandbox", "try", "resources", "ChoCompute/api shop/api:1", "editors", bob}
	events := []audit.Event{logged(ada, actionApplicationCreated, appShop), logged(dana, requested, "ChoPromotionRequest/first", ask...), logged(olga, approved, "ChoPromotionRequest/first", ask...)}
	for gap, open := range map[int]bool{0: false, 1: false, 2: false, 3: true} {
		log := chainOf(t, 200, events...)
		if gap > 0 {
			log = withoutAfter(t, gap, events...)
		}
		s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
		if named(s.f.unknown, title, "in request first, which olga@example.com approved") != open {
			t.Errorf("a gap after event %d: open should be %v, got %+v", gap, open, s.f.unknown)
		}
		s.sayPromotionApprovals()
		if said := s.String(); strings.Contains(said, checked) == open || strings.Contains(said, "**For 1 of them only events from before a line that is missing or was changed say who had changed the sandbox**") != open {
			t.Errorf("a gap after event %d: %s", gap, said)
		}
	}
}

// An event from before a gap that differs from a request accuses nobody: somebody can have written it. The summary says what differs.
func TestADifferenceToAnEventBeforeAGapIsADoubt(t *testing.T) {
	const wrong, open, cleo = "A request says something else than the audit log", "Whether a request says something else than the audit log", "cleo@example.com"
	of := func(who, action string, details ...string) audit.Event {
		return logged(who, action, "ChoPromotionRequest/shop-7", append([]string{"domain", web, "sandbox", "try"}, details...)...)
	}
	approves := func(role string) audit.Event {
		return of(cleo, approved, "role", role, "approvedAt", "2025-03-21T12:00:00Z")
	}
	created := logged(ada, actionApplicationCreated, appShop)
	asks := of(dana, requested)
	for name, test := range map[string]struct {
		request string
		wrote   audit.Event
		detail  string
	}{
		"another role":     {"an approval that nobody gave", approves("viewer"), `request shop-7 for domain web has the role of cleo@example.com "org-admin", and event 3 has "viewer"`},
		"another checksum": {"an approval that nobody gave", of(cleo, approved, "role", "org-admin", "approvedAt", "2025-03-21T12:00:00Z", "contentHash", "forged"), `has the checksum "abc", and event 3 has "forged"`},
		"another approval": {"an approval that was taken out", approves("org-admin"), "doesn't show that cleo@example.com approved it, see event 3"},
		"another state":    {"an approval that was taken out", of("chorister", "PromotionFailed"), "doesn't show that it got to the state Failed, see event 3"},
	} {
		t.Run(name, func(t *testing.T) {
			c := wrongs()[test.request].content
			events := []audit.Event{created, asks, test.wrote}
			f := foundIn(withoutAfter(t, 3, events...), c())
			if named(f.holds, wrong, "") || !named(f.unknown, open, test.detail) || !named(f.unknown, open, "Lines after") {
				t.Errorf("want a doubt with %q, got %+v\nwrong %+v", test.detail, f.unknown, f.holds)
			}
			for log, event := range map[*audit.Excerpt]string{chainOf(t, 200, events...): "event 3", withoutAfter(t, 1, events...): "event 4"} {
				if f := foundIn(log, c()); !named(f.holds, wrong, strings.Replace(test.detail, "event 3", event, 1)) || named(f.unknown, open, "") {
					t.Errorf("chorister wrote it for sure, so it is wrong: got %+v\nnot checked %+v", f.holds, f.unknown)
				}
			}
			// What chorister wrote for sure decides, and not another one.
			if test.request == "an approval that nobody gave" {
				f := foundIn(withoutAfter(t, 3, created, asks, test.wrote, approves("org-admin")), c())
				if named(f.holds, wrong, "") || named(f.holds, "The audit log knows nothing of this", "") {
					t.Errorf("event 4 says the same as the request, got %+v", f.holds)
				}
			}
		})
	}
	// Somebody writes that the approval was over that they took out of the request.
	f := foundIn(withoutAfter(t, 4, created, asks, approves("org-admin"), of("chorister", ended, "named", cleo, "approvedAt", "2025-03-21T12:00:00Z")), wrongs()["an approval that was taken out"].content())
	if !named(f.unknown, "Whether people decided about requests as the audit log says", "the approval by cleo@example.com ended (event 4)") {
		t.Errorf("want the end of the approval, got %+v", f.unknown)
	}
}

// Somebody writes a change in the name of whoever approved before a gap. What chorister wrote after it for sure says who made the changes, and they aren't
// among them. So they are no more than named under what nobody knows.
func TestAChangeBeforeAGapAccusesNobody(t *testing.T) {
	const cleo, bob = "cleo@example.com", "bob@example.com"
	about := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", "shop-opens-1"}, details...)...)
	}
	ask := []string{"domain", web, "sandbox", "try", "resources", "ChoCompute/api shop/api:1", "editors", bob}
	component := func(who string) audit.Event {
		e := logged(who, "SandboxComponentCreated", "ChoCompute/api", "domain", web)
		e.Namespace = ownership.SandboxNamespace(shop, web, "try")
		return e
	}
	policy := `{"policy":{"promotion":{"requiredApprovers":1}}}`
	for name, test := range map[string]struct {
		gap    int
		events []audit.Event
		wrong  string
		open   string
		detail string
	}{
		"a link": {3, []audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")), logged(dana, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(cleo, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, "")), about(dana, actionOpeningAsked), about(cleo, actionOpeningApproved),
			about("chorister", actionInForce, "approvedBy", cleo, "writtenBy", dana)}, "Somebody approved a link that they declared", "Whether somebody approved a link that they declared", cleo + " approved request shop-opens-1"},
		"a promotion": {4, []audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", policy), logged(ada, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try"), component(bob), component(cleo),
			logged(dana, requested, "ChoPromotionRequest/first", ask...), logged(cleo, approved, "ChoPromotionRequest/first", ask...)},
			"Whoever approved a change to production also wrote it", "Whether somebody approved their own change to production", cleo + " in request first for domain web may have"},
	} {
		t.Run(name, func(t *testing.T) {
			at := func(f *findings) []finding { return slices.Concat(f.holds, f.ended, f.allowed) }
			f := foundIn(withoutAfter(t, test.gap, test.events...), &content{})
			if named(at(f), test.wrong, "") || !named(f.unknown, test.open, test.detail) {
				t.Errorf("want only a doubt with %q, got %+v\nwrong %+v", test.detail, f.unknown, at(f))
			}
			if f := foundIn(chainOf(t, 200, test.events...), &content{}); !named(at(f), test.wrong, cleo) || strings.Contains(fmt.Sprint(at(f)), besideGap) {
				t.Errorf("chorister wrote it for sure, so want %q, got %+v", test.wrong, at(f))
			}
			// All of it is from before the gap: it stays where it was, and says so.
			if f := foundIn(withoutAfter(t, len(test.events), test.events...), &content{}); !slices.ContainsFunc(at(f), func(f finding) bool {
				return f.title == test.wrong && strings.Contains(f.detail, cleo) && strings.Contains(f.detail, besideGap)
			}) {
				t.Errorf("want %q with the gap beside it, got %+v", test.wrong, at(f))
			}
		})
	}
}
