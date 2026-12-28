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
	"slices"
	"strings"
	"testing"

	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
)

// spec is an application as the audit log shows it: what its domains and links say.
func spec(domains, links string) string {
	return fmt.Sprintf(`{"owners":["ada@example.com"],"domains":[%s],"links":[%s]}`, domains, links)
}

const (
	webAlone  = `{"name":"web"}`
	webReads  = `{"name":"web","consumes":[{"domain":"data","services":["ledger"],"port":5432}]}`
	webCalls  = `{"name":"web","consumes":[{"domain":"data","services":["api"],"port":8080,"computes":["cart"]}]}`
	dataSells = `{"name":"data","supplies":{"services":["ledger","api"],"port":8080,"consumers":[{"application":"stats","domain":"night"}]}}`
	dataWrite = `{"name":"data","supplies":{"services":["ledger"],"port":5432,"databases":[{"name":"ledger","access":"write"}]}}`
	dataAlone = `{"name":"data"}`
	toData    = `{"name":"nightly","target":"shop","targetDomain":"data","port":8080,"consumers":["night"]}`
	// toDataWithLogin is how an older version of chorister wrote it down.
	toDataWithLogin = `{"name":"nightly","target":"shop","targetDomain":"data","port":8080,"consumers":["night"],"auth":{"type":"jwt"}}`
)

// closedAll is what is in force when nothing is, as the log has it.
const closedAll = `{"policy":{"promotion":{"requiredApprovers":0,"allowedRoles":null,"requireSecurityScan":false}}}`

func inStats(e audit.Event) audit.Event {
	e.Application, e.Resource = "stats", "ChoApplication/stats"
	return e
}

// linksOf returns what a bundle about the log says about links that were declared or taken back.
func linksOf(t *testing.T, days int, all ...audit.Event) string {
	t.Helper()
	log := chainOf(t, days, all...)
	log.Earlier = stillOpen(log, shop, nil)
	s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
	s.accessSection()
	return s.String()
}

// inForce is the event that what the application says was approved, by ben.
func inForce(request string) audit.Event {
	return logged("chorister", actionInForce, appShop, "approvedBy", "ben@example.com", "request", request)
}

// The approvals of part 3 are about what runs, and a link needs one of its own.
func TestEveryBundleSaysThatALinkNeedsApproval(t *testing.T) {
	const needed = "**A link opens only after somebody else approved it**"
	never := []string{"\nProduction changes only", "Nobody has to approve", "need no approval"}
	for _, name := range samples {
		expectText(t, string(bundleIn(t, name).Files[SummaryFile]), []string{needed, "What runs in production changes only by a promotion"}, never)
	}
	expectText(t, linksOf(t, 200, logged(ada, actionApplicationCreated, appShop)), []string{needed}, never)
}

func TestLinksDeclaredOrTakenBack(t *testing.T) {
	const appStats, changed = "ChoApplication/stats", "ApplicationChanged"
	for name, test := range map[string]struct {
		days        int
		events      []audit.Event
		want, never []string
	}{
		"used and taken back": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataSells, "")),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, "")),
			inForce("shop-opens-1"),
			logged("chorister", "DatabaseLoginMade", appShop, "database", "data/ledger", "consumer", "shop/web", "domain", "data"),
			logged(olga, "DomainIsolated", appShop, "domain", "data"),
			logged(olga, "DomainRestored", appShop, "domain", "data"),
			logged("chorister", "DatabaseLoginGone", appShop, "database", "data/ledger", "consumer", "shop/web", "domain", "data", "droppedAt", "2025-03-07T11:20:00Z"),
			logged(olga, changed, appShop, "spec", spec(webAlone+","+dataSells, "")),
		}, []string{"| shop-web (all programs) | shop-data: database ledger (may read), port 5432 " +
			"| asked for by dana@example.com at 2025-03-02 12:00:00 (event 2), offered by ada@example.com at 2025-03-01 12:00:00 (event 1) " +
			"| by ben@example.com with request shop-opens-1 of application shop at 2025-03-03 12:00:00 (event 3) " +
			"| by olga@example.com at 2025-03-08 12:00:00 (event 8) " +
			"| from 2025-03-03 12:00:00 to 2025-03-08 12:00:00, but closed from 2025-03-05 12:00:00 to 2025-03-06 12:00:00, because a domain was isolated. " +
			"Login to the database made at 2025-03-04 12:00:00 (event 4), taken away at 2025-03-07 11:20:00 (event 7) |"}, nil},
		"only one program, and one side takes it back": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webCalls+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", spec(webCalls+","+dataAlone, "")),
		}, []string{"| shop-web/cart | shop-data: api, port 8080 | by ada@example.com at 2025-03-01 12:00:00 (event 1) | by ben@example.com with request shop-opens-1 of application shop at 2025-03-02 12:00:00 (event 2) | by olga@example.com at 2025-03-03 12:00:00 (event 3) |"}, nil},
		"more rights in a database": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", spec(webReads+","+dataWrite, "")), inForce("shop-opens-2"),
		}, []string{"(may read), port 5432 | by ada@example.com", "(may read and write), port 5432 | asked for by ada@example.com at 2025-03-01 12:00:00 (event 1), offered by olga@example.com at 2025-03-03 12:00:00 (event 3) | by ben@example.com with request shop-opens-1 of application shop at 2025-03-02 12:00:00 (event 2), and by ben@example.com with request shop-opens-2 of application shop at 2025-03-04 12:00:00 (event 4) | no |",
			"| no, but request shop-opens-2 changed it to another line here at 2025-03-04 12:00:00 (event 4) |",
			"(may read), port 5432 | by ada@example.com at 2025-03-01 12:00:00 (event 1) | by ben@example.com with request shop-opens-1"}, nil},
		"from another application that was deleted": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")), inForce("shop-opens-1"),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toData))), inStats(inForce("stats-opens-1")),
			inStats(logged(dana, actionApplicationDeleted, appStats)),
		}, []string{"| stats-night (all programs) | shop-data: what it offers on port 8080, out of: api, ledger | asked for by dana@example.com at 2025-03-03 12:00:00 (event 3), offered by ada",
			"| by ben@example.com with request stats-opens-1 of application stats at 2025-03-04 12:00:00 (event 4), and by ben@example.com with request shop-opens-1 of application shop at 2025-03-02 12:00:00 (event 2) |",
			"| by dana@example.com at 2025-03-05 12:00:00 (event 5), with the application stats |"}, nil},
		"nobody agreed": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataAlone, "")),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toData))),
		}, []string{"stats-night (all programs) to shop-data, port 8080: asked for by dana@example.com at 2025-03-02 12:00:00 (event 2)", "No link was opened or taken back"}, []string{"| stats-night"}},
		"approved while it asked for a login, which kept it closed": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")), inForce("shop-opens-1"),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toDataWithLogin))), inStats(inForce("stats-opens-1")),
		}, []string{"No link was opened or taken back"}, []string{"| stats-night"}},
		"approved again once links have no login": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")), inForce("shop-opens-1"),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toDataWithLogin))), inStats(inForce("stats-opens-1")),
			inStats(logged("", actionApplicationReread, appStats, "spec", spec(`{"name":"night"}`, toData))), inStats(inForce("stats-opens-2")),
		}, []string{"with request stats-opens-2 of application stats at 2025-03-06 12:00:00 (event 6)"}, []string{"stats-opens-1"}},
		"approved again before the period": {94, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")), inForce("shop-opens-1"),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toDataWithLogin))), inStats(inForce("stats-opens-1")),
			inStats(logged("", actionApplicationReread, appStats, "spec", spec(`{"name":"night"}`, toData))), inStats(inForce("stats-opens-2")),
			logged("chorister", "NothingElse", appShop),
		}, []string{"1 link was there before the period and stayed"}, nil},
		"there before the period": {97, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, ""), "changed", "policy"),
			logged("chorister", "NothingElse", appShop),
			logged(olga, changed, appShop, "spec", spec(dataSells+","+webAlone, "")),
		}, []string{"| before the period | by ben@example.com with request shop-opens-1 of application shop at 2025-03-02 12:00:00 (event 2) | by olga@example.com at 2025-03-05 12:00:00 (event 5) | from before the period to 2025-03-05 12:00:00 |"}, []string{"dana"}},
		"made again, and nothing in the period": {94, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone, "")), logged(ada, actionApplicationDeleted, appShop),
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, ""), "changed", "owners"),
			logged("chorister", "NothingElse", appShop),
		}, []string{"No link was opened or taken back", "1 link was there before the period and stayed"}, []string{"Waits for approval"}},
		"nothing in the period": {96, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged("chorister", "NothingElse", appShop), logged("chorister", "NothingElse", appShop), logged("chorister", "NothingElse", appShop),
		}, []string{"No link was opened or taken back", "1 link was there before the period and stayed"}, nil},
		"the log begins later": {200, []audit.Event{
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, "")),
		}, []string{"| not known: event 1 is the first that says what was declared |", "doesn't say what application shop declared before event 1"}, []string{"by dana"}},
		"too long for the log": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", `{"owners":[ [cut, was 9000 bytes]`, "spec.domains[web]", webAlone, "changed", "domains[web]"),
			logged(dana, changed, appShop, "spec", `{"owners":[ [cut, was 9000 bytes]`, "spec.domains[data]", `{"name [cut, was 9000 bytes]`, audit.DetailLinesMissing, "1 of its 3 lines"),
		}, []string{"| by olga@example.com at 2025-03-03 12:00:00 (event 3) |", "Event 3 doesn't say all that changed in application shop", "Event 4 (Application changed) about application shop: 1 of its 3 lines. Its links may have opened, closed or been approved then without being here."}, []string{"Event 4 doesn't say"}},
		"a line is missing, and what is left can be read": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, ""), audit.DetailLinesMissing, "1 of its 3 lines"),
		}, []string{"Event 1 (Application created) about application shop: 1 of its 3 lines. Its links may have opened, closed or been approved then without being here."}, nil},
		"parts that are only in a spec that nobody can read": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", `{"owners":["***`, "onlyInSpec", "1 of 2 changed parts", "changed", "owners, domains[web]"),
		}, []string{"Event 3 doesn't say all that changed in application shop"}, nil},
		"parts that are too long to be there twice": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", spec(webAlone+","+dataSells, ""), "onlyInSpec", "1 of 2 changed parts", "changed", "domains[web]"),
		}, []string{"| by olga@example.com at 2025-03-03 12:00:00 (event 3) |"}, []string{"doesn't say all"}},
		"nobody knows who": {200, []audit.Event{
			logged("unknown", actionApplicationCreated, appShop, actorUnknown, "the webhook was off", "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
		}, []string{"| by somebody whom chorister didn't see at 2025-03-01 12:00:00 or shortly before (event 1) |", "the webhooks were off"}, nil},
		"names of people": {200, []audit.Event{
			logged("eve|<b>", actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
		}, []string{`by eve\|&lt;b&gt; at`}, []string{"<b>"}},
		"waits, asked for before the period": {98, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(dana+", unknown", actionOpeningAsked, appShop, "request", "shop-opens-1", "remarks", "Written by a robot."),
			logged("NothingElse", "NothingElse", appShop),
		}, []string{"Waits for approval now, so it is closed:\n\n- In application shop: everything in shop/web may reach ledger in shop/data on port 5432; ",
			". Request shop-opens-1, asked for by dana@example.com, somebody whom chorister didn't see at 2025-03-03 12:00:00 (event 3). Written by a robot. Nobody approved it yet"},
			[]string{"| shop-web", "never opened"}},
		"one of two approved": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(ada, actionOpeningAsked, appShop, "request", "shop-opens-1"),
			logged("ben@example.com", actionOpeningApproved, appShop, "request", "shop-opens-1"),
		}, []string{"Approved by ben@example.com at 2025-03-03 12:00:00 (event 3), which isn't enough"}, []string{"Nobody approved it yet", "| shop-web"}},
		"rejected, and then taken back": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged("ben@example.com", actionOpeningRejected, appShop, "request", "shop-opens-1"),
			logged(ada, changed, appShop, "spec", spec(webAlone+","+dataAlone, "")),
		}, []string{"not approved at both before somebody took it back, so it never opened:\n\n- shop-web (all programs) to shop-data/ledger, port 5432: asked for by ada@example.com at 2025-03-01 12:00:00 (event 1), taken back by ada"},
			[]string{"Waits for approval now", "| shop-web"}},
		"declared again": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", spec(webAlone+","+dataSells, "")),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(dana, actionOpeningAsked, appShop, "request", "shop-opens-2"),
			logged("ben@example.com", actionOpeningRejected, appShop, "request", "shop-opens-2"),
		}, []string{"| from 2025-03-02 12:00:00 to 2025-03-03 12:00:00 |",
			"- In application shop: everything in shop/web may reach ledger in shop/data on port 5432. Request shop-opens-2, asked for by dana@example.com at 2025-03-05 12:00:00 (event 5). **Rejected** by ben@example.com at 2025-03-06"},
			[]string{"| no |"}},
		"closed and declared again in one event": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, actionApplicationEdited, appShop, "change", "spec", "editedAt", "2025-03-03T07:16:21Z", "takenBack", "2025-03-03T07:16:21Z everything in shop/web may reach ledger in shop/data on port 5432"),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, ""), "generation", "4", "previous.generation", "1", "edits", "2", "firstEditedAt", "2025-03-03T06:00:00Z", "editedAt", "2025-03-03T09:00:00Z", "inForce", closedAll),
			logged(dana, actionOpeningAsked, appShop, "request", "shop-opens-2"), inForce("shop-opens-2"),
		}, []string{"| by ada@example.com at 2025-03-01 12:00:00 (event 1) | by ben@example.com with request shop-opens-1 of application shop at 2025-03-02 12:00:00 (event 2) " +
			"| by olga@example.com at 2025-03-03 07:16:21 (event 3), and declared again before event 4 was written " +
			"| from 2025-03-02 12:00:00 to 2025-03-03 07:16:21 or shortly after, and not after 2025-03-04 12:00:00 |",
			"| by dana@example.com at 2025-03-03 09:00:00 (event 4) | by ben@example.com with request shop-opens-2 of application shop at 2025-03-06 12:00:00 (event 6) | no | since 2025-03-06 12:00:00 |"}, []string{"Waits for approval now"}},
		"closed twice in one event": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", spec(webReads+","+dataSells, ""), "generation", "5", "previous.generation", "1", "edits", "4", "firstEditedAt", "2025-03-03T06:00:00Z", "editedAt", "2025-03-03T09:00:00Z", "inForce", closedAll,
				"takenBack", "2025-03-03T07:00:00Z this; 2025-03-03T08:00:00Z that"),
		}, []string{"| in one of these changes, and declared again before event 3 was written: by olga@example.com at 2025-03-03 07:00:00 (event 3): this; by olga@example.com at 2025-03-03 08:00:00 (event 3): that " +
			"| from 2025-03-02 12:00:00 to between 2025-03-03 07:00:00 and 2025-03-03 08:00:00 or shortly after, and not after 2025-03-03 12:00:00 |", "Waits for approval now"}, nil},
		"several changes, and the log doesn't say what they closed": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", spec(webReads+","+dataSells, ""), "generation", "3", "previous.generation", "1", "inForce", `{"policy" [cut, was 9000 bytes]`),
		}, []string{"Event 3 stands for 2 changes of application shop, and doesn't say what was in force after them. A link that one of them took back and another one declared again was closed since then, and isn't in the table as closed"}, nil},
		"taken back while the log was full": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, changed, appShop, "spec", spec(webAlone+","+dataSells, ""), "editedAt", "2025-03-03T09:00:00Z", "takenBack", "2025-03-03T09:00:00Z everything"),
		}, []string{"| by olga@example.com at 2025-03-03 09:00:00 (event 3) | from 2025-03-02 12:00:00 to 2025-03-03 09:00:00 or shortly after, and not after 2025-03-03 12:00:00 |"}, nil},
		"isolated while the log was full": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged(olga, "DomainIsolated", appShop, "domain", "data", "edits", "2", "firstEditedAt", "2025-03-03T08:00:00Z", "editedAt", "2025-03-03T09:00:00Z"),
			logged(olga, "DomainRestored", appShop, "domain", "data", "editedAt", "2025-03-03T10:00:00Z"),
		}, []string{"but closed from 2025-03-03 08:00:00 to 2025-03-04 12:00:00, because a domain was isolated"}, nil},
		"no good seal": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), inForce("shop-opens-1"),
			logged("unknown", actionInForceRefused, appShop),
		}, []string{"| no, but chorister closed it at 2025-03-03 12:00:00 (event 3)", "Waits for approval now", "The log has no request for it yet"}, nil},
		"approved at one side only": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")), inForce("shop-opens-1"),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toData))),
		}, []string{"- In application stats: everything in stats/night may reach shop/data on port 8080, once shop lets it in too. That is all that is supplied there, also what shop adds later. The log has no request for it yet"}, []string{"| stats-night", "- In application shop"}},
		"less than before": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(strings.Replace(webCalls, `,"computes":["cart"]`, "", 1)+","+dataSells, "")), inForce("shop-opens-1"),
			logged(dana, changed, appShop, "spec", spec(webCalls+","+strings.Replace(dataSells, `"ledger",`, "", 1), "")),
		}, []string{"| shop-web/cart | shop-data: api, port 8080 | asked for by dana"}, []string{"Waits for approval"}},
	} {
		t.Run(name, func(t *testing.T) {
			expectText(t, strings.TrimSpace(linksOf(t, test.days, test.events...)), test.want, test.never)
		})
	}
}

// An event that nobody can read must not make an application look like one with nothing wrong.
func TestASpecThatNobodyCanReadIsSaid(t *testing.T) {
	for given, readable := range map[string]bool{
		spec(webReads+","+dataSells, ""):                           true,
		`{"owners":["***`:                                          false, // as older events were cut
		`{"owners":"ada@example.com","policy":{"compliance":"x"}}`: false,
		"": false,
	} {
		log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop, "spec", given))
		s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
		s.findingsSection()
		if said := strings.Contains(s.String(), "The audit log doesn't say what somebody declared**: event 1 about application shop"); said == readable {
			t.Errorf("%.40q: the first part of the summary says that nobody can read it: %t\n%s", given, said, s.String())
		}
	}
}

// found is a difference between what is declared and what is open. The paths are as access.Compare writes them.
func found(verdict access.Verdict, paths ...string) audit.Event {
	return logged("unknown", actionDiffers, "ChoApplication/shop", "difference", string(verdict), "cause", "x", "paths", strings.Join(paths, "; "))
}

// Two domains can have several links, and a difference is about the one whose program and port it names.
func TestADifferenceIsAboutTheLinkThatItNames(t *testing.T) {
	const (
		closed, open = "chorister found it closed all the same", "chorister found something open there afterwards"
		perhaps      = "names only some of what chorister found closed there"
		database     = "| shop-data: database ledger (may read), port 5432 |"
		api          = "| shop-data: api, port 8080 |"
		both         = `{"name":"web","consumes":[{"domain":"data","services":["ledger"],"port":5432},{"domain":"data","services":["api"],"port":8080,"computes":["cart"]}]}`
		sells        = `{"name":"data","supplies":{"services":["ledger","api"],"port":8080}}`
		why          = ": on the way in no policy allows it"
	)
	for name, test := range map[string]struct {
		over  bool // both links were taken back before
		event audit.Event
		says  string
		of    []string // the links that it is said of
	}{
		"closed, a database behind its pooler": {false, found(access.Closed, "shop-web/cart -> shop-data/data-ledger, TCP 6432"+why), closed, []string{database}},
		"closed, a program":                    {false, found(access.Closed, "shop-web/cart -> shop-data/api, TCP 8080"+why), closed, []string{api}},
		"closed, for all pods":                 {false, found(access.Closed, "shop-web (all pods) -> shop-data/api, TCP 8080"+why), closed, []string{api}},
		"closed, both":                         {false, found(access.Closed, "shop-web/cart -> shop-data (all pods), TCP 6432, TCP 8080"+why), closed, []string{database, api}},
		"closed, more than the event names": {false, found(access.Closed, "shop-web/cart -> shop-data/data-ledger, TCP 6432"+why, "and 3 more"),
			perhaps, []string{api}},
		"open, a program":               {true, found(access.NotDeclared, "shop-web/cart -> shop-data/api, TCP 8080"), open, []string{api}},
		"open, from another program":    {true, found(access.NotDeclared, "shop-web/till -> shop-data/api, TCP 8080"), open, nil},
		"open, to another program":      {true, found(access.NotDeclared, "shop-web/cart -> shop-data/admin, TCP 8080"), open, nil},
		"open, a port of nobody":        {true, found(access.NotDeclared, "shop-web/cart -> shop-data (all pods), TCP 9090"), open, nil},
		"open, a range":                 {true, found(access.NotDeclared, "shop-web/cart -> shop-data (all pods), UDP 5432, TCP 8000-9000"), open, []string{api}},
		"open, everything":              {true, found(access.NotDeclared, "shop-web (all pods) -> shop-data (all pods), everything"), open, []string{database, api}},
		"open, past the pooler as well": {true, found(access.NotDeclared, "shop-web/cart -> shop-data/data-ledger, TCP all"), open, []string{database}},
	} {
		t.Run(name, func(t *testing.T) {
			events := []audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", spec(both+","+sells, "")), inForce("shop-opens-1")}
			if test.over {
				events = append(events, logged(olga, actionApplicationChanged, appShop, "spec", spec(webAlone+","+sells, "")))
			}
			said := linksOf(t, 200, append(events, test.event)...)
			for _, link := range []string{database, api} {
				line := ""
				for l := range strings.Lines(said) {
					if strings.Contains(l, link) {
						line += l
					}
				}
				if want := slices.Contains(test.of, link); line == "" || strings.Contains(line, test.says) != want {
					t.Errorf("want %q: %t, got %s", test.says, want, line)
				}
			}
		})
	}
}

// A database that is offered at the port of something else opens nothing, but the approval of it is on record. The bundle
// said that whoever declared it had used chorister's own account, because it looked for the offer of a program.
func TestWhoDeclaredADatabaseAtAnotherPort(t *testing.T) {
	const reads = `{"name":"web","consumes":[{"domain":"data","services":["ledger"],"port":8080}]}`
	const sells = `{"name":"data","supplies":{"services":["ledger"],"port":8080,"databases":[{"name":"ledger","access":"write"}]}}`
	expectText(t, linksOf(t, 200, logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")),
		logged(ada, actionApplicationChanged, appShop, "spec", spec(reads+","+sells, "")), logged(edits.Controller, actionInForce, appShop, "approvedBy", "ben@example.com", "request", "r")),
		[]string{"| by ada@example.com at 2025-03-02 12:00:00 (event 2) | by ben@example.com"}, []string{"chorister's own account"})
}

// A link that closed and was approved again has a line for each time. The top must not count these as so many links.
func TestTheTopCountsLinksAndHowOftenTheyOpened(t *testing.T) {
	both := spec(webReads+","+dataWrite, "")
	log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop, "spec", both), inForce("a"), logged("unknown", actionInForceRefused, appShop), inForce("b"),
		logged(ada, actionApplicationChanged, appShop, "spec", spec(webAlone+","+dataAlone, "")), logged(ada, actionApplicationChanged, appShop, "spec", both), inForce("c"))
	s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
	s.sayChanges()
	expectText(t, s.String(), []string{"in the period: 1 link, opened 3 times in all (1 ended because somebody took it back or changed it; 1 ended because chorister closed it: what was approved counted no more; 1 not taken back). "}, nil)
}
