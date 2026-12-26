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
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// honest is a log in which everybody did what they may, and what the cluster has then. People take turns: whoever approves
// something changed something before, and that was over by then. So there is one line between each of them and an accusation.
func honest() (events []audit.Event, now func() *content) {
	const ben, cleo, mia, lea = "ben@example.com", "cleo@example.com", "mia@example.com", "lea@example.com"
	declares := func(domains string, approvers int) string {
		return strings.TrimSuffix(spec(domains, ""), "}") + fmt.Sprintf(`,"policy":{"promotion":{"requiredApprovers":%d}}}`, approvers)
	}
	day := func(n int) metav1.Time { return metav1.NewTime(firstDay.AddDate(0, 0, n)) }
	text := func(n int) string { return day(n).UTC().Format("2006-01-02T15:04:05Z") }
	add := func(e audit.Event) { events = append(events, e) }
	var requests []choristerv1alpha1.ChoPromotionRequest
	var force choristerv1alpha1.InForce
	link := func(who, name, declared, opens string, approvers ...string) {
		about := func(actor, action string, details ...string) {
			add(logged(actor, action, appShop, append([]string{"request", name}, details...)...))
		}
		add(logged(who, actionApplicationChanged, appShop, "spec", declared))
		about(who, actionOpeningAsked)
		for _, one := range approvers {
			about(one, actionOpeningApproved)
		}
		since := day(len(events))
		force = choristerv1alpha1.InForce{Request: name, ApprovedBy: approvers, Since: &since}
		about("chorister", actionInForce, "approvedBy", strings.Join(approvers, ", "), "writtenBy", who, "opens", opens)
	}
	box := func(who, action string) { add(logged(who, action, "ChoSandbox/try", "domain", web, "name", "try")) }
	change := func(who, action string) {
		e := logged(who, action, "ChoCompute/api", "domain", web)
		e.Namespace = ownership.SandboxNamespace(shop, web, "try")
		add(e)
	}
	promote := func(who, name string, approvers ...string) {
		of := func(actor, action string, details ...string) {
			add(logged(actor, action, "ChoPromotionRequest/"+name, append(details, "domain", web, "sandbox", "try", "contentHash", name, "resources", "ChoCompute/api shop/api:1")...))
		}
		p := choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "cho-system", CreationTimestamp: day(len(events))},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: shop, Domain: web, Sandbox: "try", RequestedBy: who}}
		p.Status.Phase = choristerv1alpha1.PromotionCompleted
		p.Status.Content = &choristerv1alpha1.PromotionContent{Hash: name, Resources: []choristerv1alpha1.PromotedResource{{Kind: "ChoCompute", Name: "api", Image: "shop/api:1"}}}
		of(who, requested)
		for _, one := range approvers {
			at := len(events)
			p.Status.Approvals = append(p.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: one, Role: "org-admin", ApprovedAt: day(at)})
			of(one, approved, "role", "org-admin", "approvedAt", text(at))
		}
		of("chorister", "PromotionExecuting")
		of("chorister", completed)
		requests = append(slices.DeleteFunc(requests, func(old choristerv1alpha1.ChoPromotionRequest) bool { return old.Name == name }), p)
	}
	gives := func(action, name, who, role, state, end string) {
		add(logged(ada, action, "ChoDomainMembership/"+name, "application", shop, "domain", web, "identity", who, "role", role, "state", state, factEnd, end))
	}

	add(logged(ada, actionApplicationCreated, appShop, "spec", declares(webAlone+","+dataAlone, 2)))
	granted := len(events)
	gives("MembershipGranted", "mia", mia, "viewer", membershipActive, "")
	gives("MembershipGranted", "lea", lea, "viewer", membershipActive, text(6))
	link(cleo, "shop-opens-1", declares(webReads+","+dataSells, 2), "everything in shop/web may reach ledger in shop/data on port 5432", ben, dana)
	gives(membershipExpired, "lea", lea, "viewer", "Expired", text(6))
	events[len(events)-1].Timestamp = day(6).Time // on time, and written late
	gives("MembershipChanged", "mia", mia, "developer", membershipActive, "")
	box(ben, "SandboxCreated")
	change(ben, "SandboxComponentCreated")
	promote(ben, "shop-1", cleo, dana)
	box(ben, "SandboxDestroyed")
	box(cleo, "SandboxCreated")
	change(cleo, "SandboxComponentCreated")
	promote(cleo, "shop-2", ben, dana)
	change(dana, "SandboxComponentChanged")
	add(logged(ada, deleted, "ChoPromotionRequest/shop-1", "domain", web))
	promote(dana, "shop-1", ben, cleo)
	link(dana, "shop-opens-2", declares(webReads+","+dataSells, 1), "a promotion takes 1 approval", ben, cleo)
	change(ben, "SandboxComponentChanged")
	promote(ben, "shop-3", cleo)
	change(cleo, "SandboxComponentChanged")
	promote(cleo, "shop-4", ben)
	add(logged("chorister", "Other", appShop))
	add(logged("chorister", "Other", appShop))

	return events, func() *content {
		app := choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop, Namespace: "cho-system", Generation: 1, CreationTimestamp: day(0)}}
		readSpec(&audit.Record{Event: audit.Event{Details: map[string]string{"spec": declares(webReads+","+dataSells, 1)}}}, &app.Spec)
		in := force
		in.Spec, in.Generation = opening.Wanted(&app).Text(), 1
		app.Status.InForce = &in
		m := choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "mia", Namespace: "cho-system", CreationTimestamp: day(granted)},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: shop, Domain: web, Identity: mia, Role: "developer"}, Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: membershipActive}}
		return &content{declared: &declared{Application: app}, memberships: []choristerv1alpha1.ChoDomainMembership{m}, promotions: slices.Clone(requests)}
	}
}

// Nobody did anything wrong, and the log lost a line, or somebody changed it, or the first ones are gone. Whatever is missing, nobody is
// accused. The check of the log says that a line is missing, and what follows from that stands under what nobody knows.
func TestALostLineAccusesNobody(t *testing.T) {
	events, now := honest()
	accused := map[string][]string{}
	try := func(what string, log *audit.Excerpt) (f *findings) {
		c := now()
		c.log = log
		s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, c)
		for _, one := range slices.Concat(s.f.holds, s.f.ended, s.f.earlier, s.f.allowed) {
			if one.title != "The audit log is not intact" {
				accused[one.title+": "+one.detail] = append(accused[one.title+": "+one.detail], what)
			}
		}
		s.promotionSection()
		for line := range strings.Lines(s.String()) {
			if strings.Contains(line, "who changed it too") {
				accused["part 3: "+line] = append(accused["part 3: "+line], what)
			}
		}
		return s.f
	}
	without := func(log *audit.Excerpt, is func(n int) bool) *audit.Excerpt {
		log.Lines = slices.DeleteFunc(log.Lines, func(l audit.Line) bool { return is(int(audit.NumberOf(l.Text))) })
		return log
	}
	if f := try("nothing", chainOf(t, 200, events...)); len(accused) > 0 || slices.ContainsFunc(f.unknown, func(f finding) bool { return len(f.look) > 0 && f.look[0] != "part 7" }) {
		t.Fatalf("nothing is missing, so want no accusation and no doubt, got %v\nnot checked %+v", accused, f.unknown)
	}
	for i := 1; i <= len(events); i++ {
		try(fmt.Sprintf("without %d", i), without(chainOf(t, 200, events...), func(n int) bool { return n == i }))
		changed := chainOf(t, 200, events...)
		changed.Lines[i-1].Text = strings.Replace(changed.Lines[i-1].Text, `"application":"shop"`, `"application":"none"`, 1)
		try(fmt.Sprintf("changed %d", i), changed)
		try(fmt.Sprintf("only since %d", i), without(chainOf(t, 200, events...), func(n int) bool { return n < i }))
		late := chainOf(t, 200, events...)
		late.Head.StdoutOnly = uint64(i)
		try(fmt.Sprintf("Loki only since %d", i), without(late, func(n int) bool { return n <= i && n%2 == 0 }))
	}
	// The period begins later, in the middle of a link, of a promotion, and between two. What is older is picked out, by whoever reads the log
	// with all lines that are left.
	for _, days := range []int{95, 84, 74, 64} {
		for i := range len(events) + 1 { // 0 is a log that has everything
			log, steps := chainOf(t, days, events...), audit.Steps{}
			is := func(l audit.Line) bool { return audit.NumberOf(l.Text) == uint64(i) }
			for _, l := range chainOf(t, 200, events...).Lines {
				if !is(l) {
					steps.Add(l.Text)
				}
				if !is(l) && l.Time.Before(log.From) {
					log.Before = &audit.Before{Line: &l}
				}
			}
			log.Lines, log.Earlier = slices.DeleteFunc(log.Lines, is), slices.DeleteFunc(log.Earlier, is)
			log.Connect(&steps)
			try(fmt.Sprintf("%d days without %d", days, i), log)
		}
	}
	for _, detail := range slices.Sorted(maps.Keys(accused)) {
		t.Errorf("%v: %s", accused[detail], detail)
	}
}

// The other side: something is wrong, and whoever did it takes one line out, whichever. Then part 1 still names whom or what it was about, if
// not among what is wrong, then under what nobody knows.
func TestATakenOutLineHidesNobody(t *testing.T) {
	const ben = "ben@example.com"
	other := logged("chorister", "Other", "ChoCluster/main")
	// The one line that says who or what it is. Nothing else in the log or in the cluster does, and only the gap is left.
	only := map[string]string{"a request that was taken away": requested, "rights of somebody else": "ForeignRoleBindingFound", "a component that nobody promoted": "UnpromotedComponentFound",
		"a component that is missing": "PromotedComponentMissing", "the rules were off": "AdmissionRulesMissing", "somebody used chorister's account": "MembershipGranted"}
	tests := wrongs()
	// What the cluster has of it, where the test has only the log.
	inCluster := func() *content {
		c := wrongs()["a link in the cluster only"].content()
		in := c.declared.Application.Status.InForce
		since := metav1.NewTime(firstDay.AddDate(0, 0, 4))
		in.ApprovedBy, in.Since = []string{ben}, &since
		return c
	}
	for name, content := range map[string]func() *content{"own link": inCluster, "a link without an approval": inCluster,
		"access that ended late": func() *content { return &content{memberships: []choristerv1alpha1.ChoDomainMembership{}} }} {
		test := tests[name]
		test.content = content
		tests[name] = test
	}
	for name, test := range tests {
		if strings.HasPrefix(name, "own change") {
			test.content = func() *content {
				c := wrongs()["an approval that was taken out"].content()
				p := &c.promotions[0]
				p.CreationTimestamp = metav1.NewTime(firstDay.AddDate(0, 0, 3))
				for i, e := range test.events {
					if e.Action == approved {
						p.Status.Approvals = append(p.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: e.Actor, ApprovedAt: metav1.NewTime(firstDay.AddDate(0, 0, i))})
					}
				}
				return c
			}
			tests[name] = test
		}
	}
	tests["own link"].events[4].Details["writtenBy"] = "dana@example.com, " + ben // as chorister writes it
	for name, test := range tests {
		f := foundIn(chainOf(t, 200, append(slices.Clone(test.events), other)...), test.content())
		at := slices.Concat(f.holds, f.ended, f.allowed)
		i := slices.IndexFunc(at, func(f finding) bool { return f.title == test.title })
		if i < 0 {
			t.Fatalf("%s: %q isn't there with the whole log: %+v", name, test.title, at)
		}
		about := test.person
		for _, subject := range []string{"mia@example.com", "shop-7", "RoleBinding shop-web/helper", "web/miner", "web/api", "chorister-rights", "zoe", "shop-opens-1"} {
			if about == "" && strings.Contains(at[i].detail+strings.Join(at[i].about, " "), subject) {
				about = subject
			}
		}
		for n, gone := range test.events {
			log := chainOf(t, 200, append(slices.Clone(test.events), other)...)
			log.Lines = slices.Delete(log.Lines, n, n+1)
			f := foundIn(log, test.content())
			named := slices.ContainsFunc(slices.Concat(f.holds, f.ended, f.allowed, f.unknown), func(f finding) bool { return strings.Contains(f.detail+strings.Join(f.about, " "), about) })
			if want := only[name] != gone.Action; named != want {
				t.Errorf("%s without event %d (%s): names %q: %v, want %v\nwrong %+v\nnot checked %+v", name, n+1, gone.Action, about, named, want, f.holds, f.unknown)
			}
		}
	}
}

// A line that is missing before all that an accusation rests on can't have said anything about it. So it takes nothing back.
func TestALineThatIsMissingElsewhereExcusesNobody(t *testing.T) {
	other := logged("chorister", "Other", "ChoCluster/main")
	for name, test := range wrongs() {
		log := chainOf(t, 200, slices.Concat([]audit.Event{other, other, other}, test.events, []audit.Event{other})...)
		log.Lines = slices.Delete(log.Lines, 1, 2)
		if f := foundIn(log, test.content()); !named(slices.Concat(f.holds, f.ended, f.allowed), test.title, test.person) {
			t.Errorf("%s: want %q as with the whole log, got %+v\nnot checked %+v", name, test.title, f.holds, f.unknown)
		}
	}
}
