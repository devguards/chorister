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
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/cputime"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// aLongLog returns n events or a few more, of so many applications, one after the other, and what the cluster has of the one called shop. One event of
// 50 asks for a promotion. The rest is what goes with that: changes in the sandbox, approvals, links, memberships, and what chorister found.
func aLongLog(n, applications int) (all []audit.Event, now *content) {
	const ben, cleo = "ben@example.com", "cleo@example.com"
	declares := strings.TrimSuffix(spec(webReads+","+dataSells, ""), "}") + `,"policy":{"promotion":{"requiredApprovers":2}}}`
	now = &content{promotions: []choristerv1alpha1.ChoPromotionRequest{}, memberships: []choristerv1alpha1.ChoDomainMembership{}}
	add := func(app string, e audit.Event) {
		if e.Timestamp = firstDay.Add(time.Duration(len(all)) * time.Minute); e.Application != "" {
			e.Application = app
		}
		e.ID = fmt.Sprint("id-", len(all))
		all = append(all, e)
	}
	names := make([]string, applications)
	for i := range names {
		if names[i] = fmt.Sprint("app-", i); i == 0 {
			names[i] = shop
		}
		add(names[i], logged(ada, actionApplicationCreated, "ChoApplication/"+names[i], "spec", declares))
	}
	for round := 0; len(all) < n; round++ {
		app := names[round%applications]
		about := func(who, action, resource string, details ...string) {
			add(app, logged(who, action, resource, details...))
		}
		name, link, member := fmt.Sprint(app, "-", round), fmt.Sprint(app, "-opens-", round), fmt.Sprint("dev-", round)
		of := func(who, action string, details ...string) {
			about(who, action, "ChoPromotionRequest/"+name, append(details, "domain", web, "sandbox", "try", "contentHash", name, "resources", "ChoCompute/api shop/api:1")...)
		}
		opens := func(who, action string, details ...string) {
			about(who, action, "ChoApplication/"+app, append(details, "request", link)...)
		}
		gives := func(action, state string) {
			about(ada, action, "ChoDomainMembership/"+member, "application", app, "domain", web, "identity", member+"@example.com", "role", "viewer", "state", state)
		}
		if round/applications%10 == 0 {
			about(ben, "SandboxDestroyed", "ChoSandbox/try", "domain", web, "name", "try")
			about(ben, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try")
			about(cleo, actionApplicationChanged, "ChoApplication/"+app, "spec", declares)
			opens(cleo, actionOpeningAsked)
			opens(ben, actionOpeningApproved)
			opens(dana, actionOpeningApproved)
			opens("chorister", actionInForce, "approvedBy", ben+", "+dana, "writtenBy", cleo, "opens", "everything in shop/web may reach ledger in shop/data on port 5432")
		}
		gives("MembershipGranted", membershipActive)
		about("chorister", "UnpromotedComponentFound", "ChoApplication/"+app, "domain", web, "component", "ChoCompute web/"+name)
		about("chorister", "UnpromotedComponentGone", "ChoApplication/"+app, "domain", web, "component", "ChoCompute web/"+name)
		for i := range 35 {
			e := logged(ben, "SandboxComponentChanged", fmt.Sprint("ChoCompute/api-", i), "domain", web, "changedFields", "spec.image")
			e.Namespace = ownership.SandboxNamespace(app, web, "try")
			add(app, e)
		}
		asked := len(all)
		of(ben, requested, "readAt", firstDay.Add(time.Duration(asked)*time.Minute).Format(time.RFC3339))
		p := choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "cho-system", CreationTimestamp: metav1.NewTime(firstDay.Add(time.Duration(asked) * time.Minute))},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app, Domain: web, Sandbox: "try", RequestedBy: ben}}
		p.Status.Phase = choristerv1alpha1.PromotionCompleted
		p.Status.Content = &choristerv1alpha1.PromotionContent{Hash: name, Resources: []choristerv1alpha1.PromotedResource{{Kind: "ChoCompute", Name: "api", Image: "shop/api:1"}}}
		for _, one := range []string{cleo, dana} {
			at := firstDay.Add(time.Duration(len(all)) * time.Minute)
			p.Status.Approvals = append(p.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: one, Role: "org-admin", ApprovedAt: metav1.NewTime(at)})
			of(one, approved, "role", "org-admin", "approvedAt", at.Format(time.RFC3339))
		}
		of("chorister", "PromotionExecuting")
		of("chorister", completed)
		gives("MembershipRemoved", "")
		for range 5 {
			about("chorister", "Other", "ChoCluster/main")
		}
		if app == shop {
			now.promotions = append(now.promotions, p)
		}
	}
	return all, now
}

// What the summary finds out about each request, approval and membership takes about 4 times as long in a log that is 4 times as long, also
// if all of it is about one application, and if lines are missing: below those, more than one reading of the log counts.
func TestALongLogTakesNoSquare(t *testing.T) {
	for name, lost := range map[string]bool{"whole": false, "with lines missing": true} {
		t.Run(name, func(t *testing.T) {
			cputime.NotTheSquare(t, 16000, func(n int) func() {
				all, now := aLongLog(n, 1)
				now.log = chainOf(t, 200, all...)
				if lost {
					now.log.Lines = slices.DeleteFunc(now.log.Lines, func(l audit.Line) bool { return audit.NumberOf(l.Text)%100 == 99 })
				}
				m := &Manifest{Application: shop, CollectedAt: now.log.Read, Period: Period{From: now.log.From, To: now.log.Read}}
				return func() {
					s := newSummary(m, now)
					s.promotionSection()
					s.membershipSection()
					if n := len(s.authorships()); n < len(now.promotions)*9/10 { // A line that is missing can be the one that somebody asked.
						t.Errorf("it knows the authors of %d requests of %d", n, len(now.promotions))
					}
				}
			})
		})
	}
}

// How many approvals it took at a time, going by an order that was put together once, is what a walk through all the events says.
func TestRulesAtATime(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for range 2000 {
		all := make([]audit.Record, 0, 8)
		for i := range cap(all) {
			e := audit.Record{Seq: uint64(i + 1), Unproven: r.Intn(2) == 0, Unsure: r.Intn(6) == 0}
			e.Timestamp = firstDay.Add(time.Duration(i+r.Intn(1+5*r.Intn(2))) * time.Hour)
			e.Action, e.Resource = []string{actionApplicationChanged, actionInForce, actionApplicationCreated, "Other"}[r.Intn(4)], appShop
			if e.Details = map[string]string{}; r.Intn(2) == 0 {
				e.Details["spec"] = fmt.Sprintf(`{"policy":{"promotion":{"requiredApprovers":%d}}}`, r.Intn(3))
			} else if r.Intn(4) == 0 {
				e.Details["spec"] = "cut"
			}
			all = append(all, e)
		}
		app := choristerv1alpha1.ChoApplication{}
		app.Spec.Policy.Promotion.RequiredApprovers = 7
		s := &summary{m: &Manifest{Application: shop}, c: &content{log: &audit.Excerpt{}, declared: &declared{Application: app}}, past: all}
		inCluster := opening.InForceUnverified(&app).Spec.Policy.Promotion.RequiredApprovers
		for hour := range 14 {
			at := firstDay.Add(time.Duration(hour) * time.Hour)
			needed, declared, later, since, loose := 0, 0, false, uint64(0), []int(nil)
			for i := range all {
				e := &all[i]
				says, ok := approversIn(e)
				switch {
				case e.Unsure:
					continue
				case e.Timestamp.After(at):
					later = later || e.Details["spec"] != ""
					continue
				case e.Action == actionInForce:
					needed = declared
				case e.Action == actionApplicationCreated:
					needed = 0
				}
				if ok && e.Action != actionInForce { // That one says what was approved, and not what somebody declared.
					declared = says
				}
				if e.Action != actionInForce {
					needed = max(needed, declared)
				}
				if ok || e.Action == actionInForce || e.Action == actionApplicationCreated {
					since = e.Seq
				}
				if ok && e.Unproven && !slices.Contains(loose, says) {
					loose = append(loose, says)
				}
			}
			if needed == 0 && !later {
				needed = inCluster
			}
			request := &loggedRequest{events: []audit.Record{{Event: audit.Event{Action: approved, Timestamp: at}}}}
			if n, seq, wanted := s.approversAt(at), s.rulesSince(at), s.unprovenRules(request); n != needed || seq != since || !slices.Equal(wanted, loose) {
				t.Fatalf("after %d hours: %d approvals since event %d, and before a gap %v, want %d, %d and %v\n%+v", hour, n, seq, wanted, needed, since, loose, all)
			}
		}
	}
}

// What is left out before anybody looks at it can't count: whatever the numbers and times are, also after a clock was set back.
func TestATimelineLeavesOutOnlyWhatCannotCount(t *testing.T) {
	r, left := rand.New(rand.NewSource(1)), 0
	for range 3000 {
		var all timeline
		some := func(n int) (uint64, time.Time) {
			return uint64(n + r.Intn(6)), firstDay.Add(time.Duration(n+r.Intn(1+5*r.Intn(2))) * time.Hour)
		}
		request := func() *loggedRequest {
			seq, readAt := some(r.Intn(20))
			asked := &audit.Record{Seq: seq, Event: audit.Event{Details: map[string]string{"readAt": readAt.Format(time.RFC3339)}}}
			if r.Intn(5) == 0 {
				asked.Details = nil
			}
			return &loggedRequest{asked: asked}
		}
		for i := range 20 {
			e := &audit.Record{Unproven: r.Intn(3) == 0}
			e.Seq, e.Timestamp = some(i)
			all.add(e)
		}
		all.close()
		first, last, next := uint64(r.Intn(20)), request(), request()
		if r.Intn(3) == 0 {
			last = nil
		}
		begin, end := all.between(first, last, next)
		left += end - begin
		for i, e := range all.events {
			if counts := e.Seq >= first && next.has(e) && (last == nil || !last.has(e)); counts && (i < begin || i >= end) {
				t.Fatalf("event %d at %s counts, and is left out of %d to %d", e.Seq, at(e.Timestamp), begin, end)
			}
		}
		// The sandbox begins with the last of those that count, and the highest number of all of them is as far as the content goes back.
		var start *audit.Record
		var highest uint64
		for _, e := range all.events {
			if !e.Unproven && next.has(e) && (last == nil || !last.has(e)) {
				start, highest = e, max(highest, e.Seq)
			}
		}
		if e, seq := (&basis{starts: map[box]*timeline{next.box(): &all}}).lastStart(next, last, byProven); e != start || seq != highest {
			t.Fatalf("the sandbox begins with %+v and %d, want %+v and %d", e, seq, start, highest)
		}
	}
	if left > 3000*10 {
		t.Errorf("nearly nothing is left out: %d of %d stay", left, 3000*20)
	}
}
