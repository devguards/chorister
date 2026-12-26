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

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
)

// A way to the world outside takes an approval in the application and one of a promotion, and the evidence names both.
func TestWhoApprovedAWayToTheWorldOutside(t *testing.T) {
	const (
		host, public = "a ChoNetwork of shop may open the way out to pay.example on port 443", "a ChoNetwork of shop may let in everybody without a login"
		out, in      = "shop/web to pay.example:443", "internet to shop/web:8080/cart without a login"
		wrong        = "because the application changed"
		byBen        = "In the application, ben@example.com approved this with request shop-opens-1 at 2025-03-02 12:00:00 (event 2): "
	)
	network := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, "ChoNetwork/out", details...)
	}
	approves := func(who, request, opens string) audit.Event {
		return logged("chorister", actionInForce, appShop, "approvedBy", who, "request", request, "opens", opens)
	}
	made := logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone, ""))
	const ben, eve = "ben@example.com", "eve@example.com"
	promoted := network(edits.Controller, "NetworkCreated", "opened", out, "promotion", "cho-system/shop-7", "requestedBy", dana, "approvedBy", "olga@example.com, "+eve)
	const byPromotion = "- opened " + out + ", by promotion cho-system/shop-7, which " + dana + " asked for and olga@example.com, " + eve + " approved, at 2025-03-0"
	for name, test := range map[string]struct {
		days        int
		events      []audit.Event
		want, never []string
	}{
		"a promotion": {200, []audit.Event{made, approves(ben, "shop-opens-1", host), promoted},
			[]string{byPromotion + "3 12:00:00 (event 3). " + byBen + host}, []string{wrong}},
		"approved in the application before the period": {99, []audit.Event{made, approves(ben, "shop-opens-1", host), promoted},
			[]string{byPromotion + "3 12:00:00 (event 3). " + byBen + host}, []string{wrong}},
		"two ways that different people approved": {200, []audit.Event{made, approves(ben, "shop-opens-1", host), approves(eve, "shop-opens-2", public),
			network(edits.Controller, "NetworkChanged", "closed", "shop/web to old.example:443", "opened", in+", "+out, "promotion", "cho-system/shop-7", "requestedBy", dana, "approvedBy", eve)},
			[]string{"closed shop/web to old.example:443, opened " + in + ", " + out + ", by promotion", "In the application, " + eve + " approved this with request shop-opens-2 at 2025-03-03 12:00:00 (event 3): " + public, byBen + host}, nil},
		"approved again later": {200, []audit.Event{made, approves(ben, "shop-opens-1", host), approves(eve, "shop-opens-2", "x; "+host+"; y"), promoted},
			[]string{eve + " approved this with request shop-opens-2"}, []string{ben}},
		"approved before what was approved counted no more": {200, []audit.Event{made, approves(ben, "shop-opens-1", host), logged("unknown", actionInForceRefused, appShop), promoted},
			[]string{"The events here don't say who approved this in the application: " + host}, []string{ben}},
		"approved before an older version was installed in between": {200, []audit.Event{made, approves(ben, "shop-opens-1", host), logged("unknown", actionInForceRefused, appShop), logged(edits.Controller, "InForceAgain", appShop), promoted},
			[]string{byBen + host}, []string{wrong}},
		"another port": {200, []audit.Event{made, approves(ben, "shop-opens-1", host+"0"), promoted}, []string{"The events here don't say"}, []string{ben}},
		"the application let it": {200, []audit.Event{made, network(edits.Controller, "NetworkCreated", "promotion", "cho-system/shop-7"), approves(ben, "shop-opens-1", host), network(edits.Controller, "NetworkPathsChanged", "opened", out)},
			[]string{"at 2025-03-04 12:00:00 (event 4), because the application or the ChoNetwork changed. Who changed it is in an event next to this one. In the application, " + ben + " approved this"}, []string{"by promotion"}},
		"by hand": {200, []audit.Event{made, approves(ben, "shop-opens-1", host), network(olga, "NetworkChanged", "opened", out)},
			[]string{"- opened " + out + ", by " + olga + " at 2025-03-03 12:00:00 (event 3). " + byBen + host}, []string{"by promotion"}},
		"a promotion that names no approver": {200, []audit.Event{made, network(edits.Controller, "NetworkDeleted", "closed", out, "promotion", "cho-system/shop-7", "requestedBy", dana)},
			[]string{"which " + dana + " asked for, at 2025-03-02 12:00:00 (event 2). The event names nobody who approved it"}, []string{"In the application"}},
		"in a sandbox": {200, []audit.Event{made, network(dana, "NetworkCreated", "opened", "sandbox alice of shop/web to pay.example:443")},
			[]string{"- opened sandbox alice of shop/web to pay.example:443, by " + dana + " at 2025-03-02 12:00:00 (event 2)\n"}, []string{"In the application"}},
	} {
		t.Run(name, func(t *testing.T) {
			expectText(t, strings.TrimSpace(linksOf(t, test.days, test.events...)), test.want, test.never)
		})
	}
}
