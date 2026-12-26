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
)

func inStats(e audit.Event) audit.Event {
	e.Application = "stats"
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

// A reader must not take the approvals of part 3 for approvals of links.
func TestNobodyApprovesALink(t *testing.T) {
	const alone = "**Nobody has to approve a link.** Whoever has the right to change an application can declare one or take it back alone"
	for _, name := range samples {
		expectText(t, string(bundleIn(t, name).Files[SummaryFile]), []string{alone, "What runs in production changes only by a promotion"}, []string{"\nProduction changes only"})
	}
	expectText(t, linksOf(t, 200, logged(ada, actionApplicationCreated, appShop)), []string{alone}, nil)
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
			logged("chorister", "DatabaseLoginMade", appShop, "database", "data/ledger", "consumer", "shop/web", "domain", "data"),
			logged(olga, "DomainIsolated", appShop, "domain", "data"),
			logged(olga, "DomainRestored", appShop, "domain", "data"),
			logged("chorister", "DatabaseLoginGone", appShop, "database", "data/ledger", "consumer", "shop/web", "domain", "data", "droppedAt", "2025-03-06T11:20:00Z"),
			logged(olga, changed, appShop, "spec", spec(webAlone+","+dataSells, "")),
		}, []string{"| shop-web (all programs) | shop-data: database ledger (may read), port 5432 " +
			"| asked for by dana@example.com at 2025-03-02 12:00:00 (event 2), offered by ada@example.com at 2025-03-01 12:00:00 (event 1) " +
			"| by olga@example.com at 2025-03-07 12:00:00 (event 7) " +
			"| from 2025-03-02 12:00:00 to 2025-03-07 12:00:00, but closed from 2025-03-04 12:00:00 to 2025-03-05 12:00:00, because a domain was isolated. " +
			"Login to the database made at 2025-03-03 12:00:00 (event 3), taken away at 2025-03-06 11:20:00 (event 6) |"}, nil},
		"only one program, and one side takes it back": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webCalls+","+dataSells, "")),
			logged(olga, changed, appShop, "spec", spec(webCalls+","+dataAlone, "")),
		}, []string{"| shop-web/cart | shop-data: api, port 8080 | by ada@example.com at 2025-03-01 12:00:00 (event 1) | by olga@example.com at 2025-03-02 12:00:00 (event 2) |"}, nil},
		"more rights in a database": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(olga, changed, appShop, "spec", spec(webReads+","+dataWrite, "")),
		}, []string{"(may read), port 5432 | by ada@example.com", "(may read and write), port 5432 | asked for by ada@example.com at 2025-03-01 12:00:00 (event 1), offered by olga@example.com at 2025-03-02 12:00:00 (event 2) | no |",
			"by olga@example.com at 2025-03-02 12:00:00 (event 2), who changed it to another line here"}, nil},
		"from another application that was deleted": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataSells, "")),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toData))),
			inStats(logged(dana, actionApplicationDeleted, appStats)),
		}, []string{"| stats-night (all programs) | shop-data: what it offers on port 8080, out of: api, ledger | asked for by dana@example.com at 2025-03-02 12:00:00 (event 2), offered by ada",
			"| by dana@example.com at 2025-03-03 12:00:00 (event 3), with the application stats |"}, nil},
		"nobody agreed": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(dataAlone, "")),
			inStats(logged(dana, actionApplicationCreated, appStats, "spec", spec(`{"name":"night"}`, toData))),
		}, []string{"stats-night (all programs) to shop-data, port 8080: asked for by dana@example.com at 2025-03-02 12:00:00 (event 2)", "No link was agreed on or taken back"}, []string{"| stats-night"}},
		"there before the period": {98, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, ""), "changed", "policy"),
			logged("chorister", "NothingElse", appShop),
			logged(olga, changed, appShop, "spec", spec(dataSells+","+webAlone, "")),
		}, []string{"| before the period | by olga@example.com at 2025-03-04 12:00:00 (event 4) | from before the period to 2025-03-04 12:00:00 |"}, []string{"dana"}},
		"nothing in the period": {97, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged("chorister", "NothingElse", appShop), logged("chorister", "NothingElse", appShop), logged("chorister", "NothingElse", appShop),
		}, []string{"No link was agreed on or taken back", "1 link was there before the period and stayed"}, nil},
		"the log begins later": {200, []audit.Event{
			logged(dana, changed, appShop, "spec", spec(webReads+","+dataSells, "")),
		}, []string{"| not known: event 1 is the first that says what was declared |", "doesn't say what application shop declared before event 1"}, []string{"by dana"}},
		"too long for the log": {200, []audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(olga, changed, appShop, "spec", `{"owners":[ [cut, was 9000 bytes]`, "spec.domains[web]", webAlone, "changed", "domains[web]"),
			logged(dana, changed, appShop, "spec", `{"owners":[ [cut, was 9000 bytes]`, "spec.domains[data]", `{"name [cut, was 9000 bytes]`, "partsNotShown", "1 of 2 changed parts had no room"),
		}, []string{"| by olga@example.com at 2025-03-02 12:00:00 (event 2) |", "Event 3 had no room for all that changed in application shop"}, nil},
		"nobody knows who": {200, []audit.Event{
			logged("unknown", actionApplicationCreated, appShop, actorUnknown, "the webhook was off", "spec", spec(webReads+","+dataSells, "")),
		}, []string{"| by somebody whom chorister didn't see at 2025-03-01 12:00:00 or shortly before (event 1) |", "the webhooks were off"}, nil},
		"names of people": {200, []audit.Event{
			logged("eve|<b>", actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
		}, []string{`by eve\|&lt;b&gt; at`}, []string{"<b>"}},
	} {
		t.Run(name, func(t *testing.T) {
			expectText(t, strings.TrimSpace(linksOf(t, test.days, test.events...)), test.want, test.never)
		})
	}
}

// found is a difference between what is declared and what is open. The paths are as access.Compare writes them.
func found(verdict access.Verdict, cause string, paths ...string) audit.Event {
	return logged("unknown", actionDiffers, "ChoApplication/shop", "difference", string(verdict), "cause", cause, "paths", strings.Join(paths, "; "))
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
		"closed, a database behind its pooler": {false, found(access.Closed, "x", "shop-web/cart -> shop-data/data-ledger, TCP 6432"+why), closed, []string{database}},
		"closed, a program":                    {false, found(access.Closed, "x", "shop-web/cart -> shop-data/api, TCP 8080"+why), closed, []string{api}},
		"closed, for all pods":                 {false, found(access.Closed, "x", "shop-web (all pods) -> shop-data/api, TCP 8080"+why), closed, []string{api}},
		"closed, both":                         {false, found(access.Closed, "x", "shop-web/cart -> shop-data (all pods), TCP 6432, TCP 8080"+why), closed, []string{database, api}},
		"closed, more than the event names": {false, found(access.Closed, "x", "shop-web/cart -> shop-data/data-ledger, TCP 6432"+why, "and 3 more"),
			perhaps, []string{api}},
		"open, a program":               {true, found(access.NotDeclared, "x", "shop-web/cart -> shop-data/api, TCP 8080"), open, []string{api}},
		"open, from another program":    {true, found(access.NotDeclared, "x", "shop-web/till -> shop-data/api, TCP 8080"), open, nil},
		"open, to another program":      {true, found(access.NotDeclared, "x", "shop-web/cart -> shop-data/admin, TCP 8080"), open, nil},
		"open, a port of nobody":        {true, found(access.NotDeclared, "x", "shop-web/cart -> shop-data (all pods), TCP 9090"), open, nil},
		"open, a range":                 {true, found(access.NotDeclared, "x", "shop-web/cart -> shop-data (all pods), UDP 5432, TCP 8000-9000"), open, []string{api}},
		"open, everything":              {true, found(access.NotDeclared, "x", "shop-web (all pods) -> shop-data (all pods), everything"), open, []string{database, api}},
		"open, past the pooler as well": {true, found(access.NotDeclared, "x", "shop-web/cart -> shop-data/data-ledger, TCP all"), open, []string{database}},
	} {
		t.Run(name, func(t *testing.T) {
			events := []audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", spec(both+","+sells, ""))}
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
