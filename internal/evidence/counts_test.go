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
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
)

// headAndLinks returns the summary up to part 3 without the parts that need the cluster.
func headAndLinks(t *testing.T, days int, promotions []choristerv1alpha1.ChoPromotionRequest, all ...audit.Event) string {
	t.Helper()
	log := chainOf(t, days, all...)
	log.Earlier = stillOpen(log, shop, nil)
	s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log, promotions: promotions})
	s.sayChanges()
	s.accessSection()
	s.promotionSection()
	return s.String()
}

// What chorister remarked about an approver is no use to an auditor who finds it nowhere near the name.
func TestTheRemarkStandsBesideTheApprover(t *testing.T) {
	const ben, eve, request = "ben@example.com", "Smith, Eve", "shop-opens-1"
	const remark = "ben@example.com may approve because of the membership shop-web-ben, which dana@example.com wrote, who also changed the application. That was before the change."
	const raised = "shop asks for 3 approvals since somebody raised that."
	const beside = "ben@example.com (remark: " + remark + ")"
	about := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", request}, details...)...)
	}
	declared := logged(dana, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, ""))
	asked := about(dana, actionOpeningAsked)
	promotion := func(remark string) []choristerv1alpha1.ChoPromotionRequest {
		p := choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "shop-7", Namespace: "cho-system"}, Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: shop, Domain: "web", RequestedBy: dana}}
		p.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: ben, Role: "org-admin", ApprovedAt: metav1.NewTime(firstDay.Add(72 * time.Hour)), Remark: remark}}
		return []choristerv1alpha1.ChoPromotionRequest{p}
	}
	for name, test := range map[string]struct {
		promotions  []choristerv1alpha1.ChoPromotionRequest
		events      []audit.Event
		want, never []string
	}{
		"in force": {nil, []audit.Event{declared, asked, about(ben, actionOpeningApproved, "remarks", remark), about(eve, actionOpeningApproved),
			about("chorister", actionInForce, "approvedBy", ben+", "+eve, "writtenBy", dana, "remarks", raised+" "+remark)},
			[]string{"Approvals of what the application opens, given in the period: 2. **1 of them has a remark about the approver**",
				"| by " + beside + ", Smith, Eve with request shop-opens-1 of application shop at 2025-03-05 12:00:00 (event 5). " + raised + " |"}, nil},
		"not enough yet": {nil, []audit.Event{declared, asked, about(ben, actionOpeningApproved, "remarks", remark)},
			[]string{"**1 of them has a remark", "Approved by " + beside + " at 2025-03-03 12:00:00 (event 3), which isn't enough"}, nil},
		"no remark": {nil, []audit.Event{declared, asked, about(ben, actionOpeningApproved), about("chorister", actionInForce, "approvedBy", ben)},
			[]string{"given in the period: 1. None has a remark about the approver"}, []string{"(remark"}},
		"no approval": {nil, []audit.Event{declared, asked}, []string{"given in the period: 0.\n"}, []string{"remark"}},
		"of a promotion": {promotion(remark), []audit.Event{declared},
			[]string{"**1 approval of a promotion has a remark about the approver** too", "approved by ben@example.com (org-admin) at 2025-03-04 12:00:00. Remark: " + remark}, nil},
		"of a promotion, none": {promotion(""), []audit.Event{declared}, nil, []string{"emark"}},
	} {
		t.Run(name, func(t *testing.T) {
			expectText(t, headAndLinks(t, 200, test.promotions, test.events...), test.want, test.never)
		})
	}
}

// A link is approved with an application. After that was deleted, anybody can make another one with its name.
func TestAnotherApplicationWithTheNameOfTheLinkedOne(t *testing.T) {
	const mallory, ben, appStats = "mallory@example.com", "ben@example.com", "ChoApplication/stats"
	const reason = "The application stats isn't the one that a link was approved for: that was deleted, and this one was made at 2025-03-06T11:00:00Z by mallory@example.com."
	const lets = "stats/night, of another application, may reach all that shop/data supplies (ledger, api), once stats declares a link that somebody approved there"
	night := spec(`{"name":"night"}`, toData)
	replaced := logged(edits.Controller, "LinkedApplicationReplaced", appShop, "otherApplication", "stats", "uid", "2", "writtenBy", mallory, "reason", reason)
	events := []audit.Event{
		logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")), inForce("shop-opens-1"),
		inStats(logged(dana, actionApplicationCreated, appStats, "spec", night)), inStats(inForce("stats-opens-1")),
		inStats(logged(dana, actionApplicationDeleted, appStats)),
		inStats(logged(mallory, actionApplicationCreated, appStats, "spec", night)), inStats(inForce("stats-opens-1")),
		replaced,
	}
	const closed = "- In application shop, what was approved for links with stats counts no more since 2025-03-08 12:00:00 (event 8), so they are closed. " + reason + " This isn't approved any more: " + lets + ". "
	for name, test := range map[string]struct {
		days        int
		later       []audit.Event
		want, never []string
	}{
		"nobody approved it": {200, nil, []string{closed + "Nobody has approved it for this one since then",
			"| no, but chorister closed it at 2025-03-08 12:00:00 (event 8). " + reason + " |"}, nil},
		"approved again": {200, []audit.Event{logged(edits.Controller, actionInForce, appShop, "approvedBy", ben, "request", "shop-opens-2", "opens", lets)},
			[]string{closed + "ben@example.com approved it for this one with request shop-opens-2 at 2025-03-09 12:00:00 (event 9)"}, []string{"Nobody has approved"}},
		"taken out": {200, []audit.Event{logged(ada, actionApplicationChanged, appShop, "spec", spec(dataAlone, ""))},
			[]string{closed + "Nobody approved it for this one before it was taken out by ada@example.com at 2025-03-09 12:00:00 (event 9)"}, []string{"Nobody has approved"}},
		"a third one": {200, []audit.Event{replaced}, []string{closed + "Nobody approved it for this one before yet another one had its name (event 9)"}, nil},
		"deleted": {200, []audit.Event{logged(ada, actionApplicationDeleted, appShop)},
			[]string{closed + "Nobody approved it for this one before the application shop was deleted by ada@example.com at 2025-03-09 12:00:00 (event 9)"}, []string{"Nobody has approved"}},
		"before the period, and it still waits": {92, nil, []string{closed + "Nobody has approved it"}, nil},
		"over before the period": {91, []audit.Event{logged(edits.Controller, actionInForce, appShop, "approvedBy", ben, "request", "shop-opens-2", "opens", lets)},
			nil, []string{"counts no more since"}},
	} {
		t.Run(name, func(t *testing.T) {
			log := chainOf(t, test.days, append(events[:len(events):len(events)], test.later...)...)
			log.Earlier = stillOpen(log, shop, nil)
			m := &Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}
			if name == "deleted" {
				m.Deleted = &Deletion{Event: 9}
			}
			s := newSummary(m, &content{log: log})
			s.linksSection()
			expectText(t, strings.TrimSpace(s.String()), test.want, test.never)
		})
	}
}
