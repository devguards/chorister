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
				"| by " + beside + ", Smith, Eve with request shop-opens-1 of application shop at 2025-03-05 12:00:00 (event 5). See note 1 below the table |", "\n1. " + raised + "\n"}, nil},
		"not enough yet": {nil, []audit.Event{declared, asked, about(ben, actionOpeningApproved, "remarks", remark)},
			[]string{"**1 of them has a remark", "Approved by " + beside + " at 2025-03-03 12:00:00 (event 3), which isn't enough"}, nil},
		"no remark": {nil, []audit.Event{declared, asked, about(ben, actionOpeningApproved), about("chorister", actionInForce, "approvedBy", ben)},
			[]string{"given in the period: 1. None has a remark about the approver"}, []string{"(remark"}},
		"no approval": {nil, []audit.Event{declared, asked}, []string{"given in the period: 0.\n"}, []string{"remark"}},
		"of a promotion": {promotion(remark), []audit.Event{declared},
			[]string{"approved by ben@example.com (org-admin) at 2025-03-04 12:00:00. Remark: " + remark}, nil},
		"of a promotion, none": {promotion(""), []audit.Event{declared}, nil, []string{"emark"}},
	} {
		t.Run(name, func(t *testing.T) {
			expectText(t, headAndLinks(t, 200, test.promotions, test.events...), test.want, test.never)
		})
	}
}

// The evidence of shop shows the approvals at the other end of its links too. Who has which membership in stats, and who
// wrote it, is nothing for its readers.
func TestTheRemarkAboutAnApproverOfAnotherApplicationStaysThere(t *testing.T) {
	const ben, appStats, request = "ben@example.com", "ChoApplication/stats", "stats-opens-1"
	const remark = "ben@example.com may approve because of the membership stats-night-ben, which carl@example.com wrote, who also changed the application."
	about := func(actor, action string, details ...string) audit.Event {
		return inStats(logged(actor, action, appStats, append([]string{"request", request}, details...)...))
	}
	waits := []audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")), inForce("shop-opens-1"),
		inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toData))),
		about(dana, actionOpeningAsked), about(ben, actionOpeningApproved, "remarks", remark)}
	for name, test := range map[string]struct {
		events []audit.Event
		want   string
	}{
		"not enough yet": {waits, "Approved by ben@example.com (remark: in the evidence of application stats, event 5) at 2025-03-05 12:00:00 (event 5), which isn't enough"},
		"in force": {append(waits[:len(waits):len(waits)], about("chorister", actionInForce, "approvedBy", ben, "remarks", remark)),
			"by ben@example.com (remark: in the evidence of application stats, event 5) with request stats-opens-1 of application stats"},
	} {
		t.Run(name, func(t *testing.T) {
			expectText(t, headAndLinks(t, 200, nil, test.events...), []string{test.want}, []string{"stats-night-ben", "carl"})
		})
	}
}

// A link is approved with an application. After that was deleted, anybody can make another one with its name.
func TestAnotherApplicationWithTheNameOfTheLinkedOne(t *testing.T) {
	const mallory, ben, appStats = "mallory@example.com", "ben@example.com", "ChoApplication/stats"
	const reason = "The application stats isn't the one that a link was approved for: that was deleted, and this one was made at 2025-03-06T11:00:00Z, and made or changed by mallory@example.com."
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

// If nothing trustworthy says what was approved, everything closes and the strictest rules hold, until people
// approve easier ones by these rules. The evidence has the whole course: from when to when, and who approved it.
func TestTheStrictestRulesHoldAfterARefusal(t *testing.T) {
	const cleo, dora = "cleo@example.com", "dora@example.com"
	const strict, easy = `"policy":{"compliance":"regulated","promotion":{"requiredApprovers":2,"allowedRoles":["org-admin"],"requireSecurityScan":true}}`,
		`"policy":{"compliance":"standard","promotion":{"requiredApprovers":1,"allowedRoles":["developer"]}}`
	says := func(rules, domains string) string {
		return strings.Replace(spec(domains, ""), `"owners"`, rules+`,"owners"`, 1)
	}
	restricted := strings.NewReplacer(`"web"`, `"web","sensitivity":"restricted"`, `{"name":"data"`, `{"name":"data","sensitivity":"restricted"`)
	const easier = "1 instead of 2 people have to approve what changes in shop; promotions in shop don't wait for a scan of their images any more; everybody with the role developer can approve what changes in shop"
	const holds = "- In application shop, nothing trustworthy said any more at 2025-03-05 12:00:00 (event 5) what was approved. chorister closed all of its ways then, and the strictest rules hold since then: " +
		"2 approvals for each domain, by somebody with one of these roles: org-admin; a scan before each promotion; compliance regulated; restricted: web, data. "
	held := strings.Replace(holds, "hold since then", "held from then on", 1)
	about := func(actor, action, request string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", request}, details...)...)
	}
	begins := []audit.Event{
		logged(dana, actionApplicationCreated, appShop, "spec", says(easy, webReads+","+dataSells)), about(dana, actionOpeningAsked, "shop-opens-1"),
		about(cleo, actionOpeningApproved, "shop-opens-1"), about(edits.Controller, actionInForce, "shop-opens-1", "approvedBy", cleo, "writtenBy", dana),
		logged("unknown", actionInForceRefused, appShop, "claims", "all of it", "reason", "no seal", "inForce",
			`{`+strict+`,"domains":[{"name":"web","sensitivity":"restricted"},{"name":"data","sensitivity":"restricted"}],"approvers":2}`),
	}
	declaresStrict := logged(dana, actionApplicationChanged, appShop, "spec", says(strict, restricted.Replace(webAlone+","+dataAlone)))
	asksAgain := []audit.Event{declaresStrict,
		logged(dana, actionApplicationChanged, appShop, "spec", says(easy, webReads+","+dataSells)),
		about(dana, actionOpeningAsked, "shop-opens-2")}
	approves := func(rules string, who ...string) (events []audit.Event) {
		for _, one := range who {
			events = append(events, about(one, actionOpeningApproved, "shop-opens-2"))
		}
		return append(events, about(edits.Controller, actionInForce, "shop-opens-2", "approvedBy", strings.Join(who, ", "), "writtenBy", dana, "rules", rules))
	}
	wrong := []string{"Somebody approved a link", "without an approval", "No person approved"}
	for name, test := range map[string]struct {
		days        int
		later       []audit.Event
		want, never []string
	}{
		"easier ones wait": {200, nil, []string{holds + "Nobody has approved easier ones since then. These wait for approval: the compliance of shop goes down from regulated to standard; " + easier,
			"chorister closed it at 2025-03-05 12:00:00 (event 5)"}, wrong},
		"the application asks for nothing easier": {200, []audit.Event{declaresStrict}, []string{holds + "Nobody has approved easier ones since then, and the application asks for none"}, wrong},
		"two approved easier ones": {200, append(asksAgain, approves("2 of org-admin, for each domain", cleo, dora)...),
			[]string{held + "They held until 2025-03-11 12:00:00 (event 11). Then cleo@example.com, dora@example.com had approved easier ones with request shop-opens-2, by the rules \"2 of org-admin, for each domain\": the compliance of shop goes down from regulated to standard; " + easier,
				"| by cleo@example.com, dora@example.com with request shop-opens-2 of application shop at 2025-03-11 12:00:00 (event 11) | no | since 2025-03-11 12:00:00",
				"Part 2 says which rules held after that"}, append(wrong, "Nobody has approved")},
		"one alone approved them": {200, append(asksAgain, approves("2 of org-admin, for each domain", cleo)...), []string{"the log has 1 approval of 2 that it took"}, nil},
		"an older version couldn't check it, and the later one is back": {200, []audit.Event{about(edits.Controller, actionInForceAgain, "shop-opens-1", "approvedBy", cleo, "reason", "this one can check it",
			"inForce", `{`+easy+`,"domains":[`+webReads+","+dataSells+`],"approvers":1}`)},
			[]string{held + "They held until 2025-03-06 12:00:00 (event 6). Then what was approved before counted again, because this one can check it",
				"| by cleo@example.com with request shop-opens-1 of application shop, which counts again since 2025-03-06 12:00:00 (event 6) | no |"}, append(wrong, "Nobody has approved")},
		"again": {200, []audit.Event{begins[4]}, []string{held + "They held until 2025-03-06 12:00:00 (event 6), when it happened again", "said any more at 2025-03-06 12:00:00 (event 6)"}, wrong},
		"they hold since before the period, and the application declares them": {93, append(asksAgain[:1:1], logged(ada, "NothingElse", appShop), logged(ada, "NothingElse", appShop), asksAgain[1], asksAgain[2]),
			[]string{holds + "Nobody has approved easier ones since then. These wait"}, wrong},
		"over before the period": {86, append(append(asksAgain, approves("2 of org-admin", cleo, dora)...), logged(ada, "NothingElse", appShop), logged(ada, "NothingElse", appShop), logged(ada, "NothingElse", appShop)),
			nil, append(wrong, "nothing trustworthy")},
	} {
		t.Run(name, func(t *testing.T) {
			log := chainOf(t, test.days, append(begins[:5:5], test.later...)...)
			log.Earlier = stillOpen(log, shop, nil)
			s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
			s.findingsSection()
			s.linksSection()
			expectText(t, s.String(), test.want, test.never)
		})
	}
}

// A reader wants to know why nothing trustworthy said any more what was approved: chorister alone can't tell a forgery
// from a key that is gone or from a new version, but the log around it can say which of them it wasn't.
func TestWhyNoSealFitted(t *testing.T) {
	refused := func(claims, made string) audit.Event {
		return logged("unknown", actionInForceRefused, appShop, "claims", claims,
			"reason", "none fits here, or the key for the seals was lost. The key was new then, made at "+made+" UTC, and what chorister sealed before that looks the same")
	}
	const newKey, notTheKey, newVersion = "**A new key for the seals, made at 2025-03-02 18:00:00, can be the one reason", "A lost key isn't the reason here: chorister sealed what was approved with the new key already, at 2025-03-02 12:00:00 (event 2)",
		"(event 3) that it is another version, which can be the reason"
	made := logged(dana, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, ""))
	update := logged("unknown", "SchemasUpdated", "ChoCluster/default", "reason", "this is another version of chorister, with other rules")
	for name, test := range map[string]struct {
		events      []audit.Event
		want, never []string
	}{
		"the key was lost": {[]audit.Event{made, inForce("a"), refused("all of it", "2025-03-02 18:00:00")}, []string{newKey, "this is approved: all of it"}, []string{notTheKey, "it is another version"}},
		"sealed with it":   {[]audit.Event{made, inForce("a"), refused(`{"domains":[{"name":"web"}]}`, "2025-03-02 06:00:00")}, []string{notTheKey, `this is approved: what "claims" has in the event`}, []string{`{"domains"`, "it is another version"}},
		"a new version":    {[]audit.Event{made, inForce("a"), update, refused("all of it", "2025-03-02 06:00:00")}, []string{newVersion}, []string{notTheKey}},
		"noted a moment later": {[]audit.Event{made, inForce("a"), refused("all of it", "2025-03-02 06:00:00"), update},
			[]string{"chorister noted at 2025-03-03 12:00:03 (event 4) that it is another version"}, []string{notTheKey}},
		"an update long ago": {[]audit.Event{update, made, inForce("a"), refused("all of it", "2025-03-01 06:00:00")}, []string{"A lost key isn't the reason"}, []string{"it is another version"}},
	} {
		t.Run(name, func(t *testing.T) {
			log := chainOf(t, 200, test.events...)
			if name == "noted a moment later" {
				log.Lines[3].Text = strings.Replace(log.Lines[3].Text, "2025-03-04T12:00:00", "2025-03-03T12:00:03", 1)
			}
			s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
			s.findingsSection()
			s.linksSection()
			expectText(t, s.String(), test.want, test.never)
		})
	}
}
