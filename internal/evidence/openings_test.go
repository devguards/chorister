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
	"github.com/chorister-dev/chorister/internal/opening"
)

// chorister lets nobody approve what they wrote. If it did all the same, the first part says so.
func TestALinkThatNobodyElseApproved(t *testing.T) {
	const ben, eve, robot, request = "ben@example.com", "Smith, Eve", "system:serviceaccount:argocd:argocd", "shop-opens-1"
	const own, noPerson, noEvent = "**Somebody approved a link that they declared**", "**No person approved a link**", "**A link is in force without an approval in the audit log**"
	about := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", request}, details...)...)
	}
	declares := func(who string) audit.Event {
		return logged(who, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, ""))
	}
	nothing := logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, ""))
	two := strings.Replace(spec(webAlone+","+dataAlone, ""), `"owners"`, `"policy":{"promotion":{"requiredApprovers":2,"allowedRoles":["org-admin"]}},"owners"`, 1)
	asked, approvedIt := about(dana, actionOpeningAsked), about(ben, actionOpeningApproved)
	for name, test := range map[string]struct {
		events      []audit.Event
		want, never []string
	}{
		"as it should be": {[]audit.Event{nothing, declares(dana), asked, approvedIt, about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)},
			nil, []string{own, noPerson, noEvent}},
		"a name with a comma": {[]audit.Event{nothing, declares(dana), asked, about(eve, actionOpeningApproved), about("chorister", actionInForce, "approvedBy", eve, "writtenBy", dana)},
			nil, []string{own, noPerson, noEvent}},
		"wrote it, says the approval": {[]audit.Event{nothing, declares(dana), asked, approvedIt, about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana+", "+ben, "opens", "a way")},
			[]string{own + ": request shop-opens-1 of application shop: ben@example.com approved it, and changed the application since the last approval. It opened: a way"}, []string{noEvent}},
		"wrote it, says only the log": {[]audit.Event{nothing, declares(ben), declares(dana), asked, approvedIt, about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)},
			[]string{own}, []string{noEvent}},
		"wrote it, and somebody else changed it before the event": {[]audit.Event{nothing, logged(ben, actionApplicationEdited, appShop, "change", "spec"), declares(dana), asked, approvedIt, about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)},
			[]string{own}, []string{noEvent}},
		"wrote what was approved before": {[]audit.Event{nothing, declares(ben), about("chorister", actionInForce, "approvedBy", dana, "writtenBy", ben), declares(dana),
			logged(dana, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells+`,{"name":"more","consumes":[{"domain":"data","services":["ledger"],"port":5432}]}`, "")),
			asked, approvedIt, about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)}, nil, []string{own}},
		"a service account": {[]audit.Event{nothing, declares(dana), asked, about(robot, actionOpeningApproved), about("chorister", actionInForce, "approvedBy", robot, "writtenBy", dana)},
			[]string{noPerson + ": request shop-opens-1 of application shop: the service account " + robot + " did"}, []string{own, noEvent}},
		"no event about it": {[]audit.Event{nothing, declares(dana), asked, about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)},
			[]string{noEvent + ": request shop-opens-1 of application shop: it says that ben@example.com approved it, but there is no event about that"}, []string{own}},
		"nobody": {[]audit.Event{nothing, declares(dana), asked, about("chorister", actionInForce, "writtenBy", dana)},
			[]string{noEvent + ": request shop-opens-1 of application shop: the log has 0 approvals of 1 that it took"}, nil},
		"one of two": {[]audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", two), logged(dana, actionApplicationChanged, appShop, "spec",
			strings.Replace(two, webAlone+","+dataAlone, webReads+","+dataSells, 1)), asked, approvedIt, about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)},
			[]string{"the log has 1 approval of 2 that it took"}, []string{own}},
		"refused": {[]audit.Event{nothing, declares(dana), asked, about("unknown", actionOpeningIgnored, "named", "eve", "reason", "no seal"), about("unknown", actionRejectionIgnored, "named", "zoe", "reason", "no seal"), logged("unknown", actionInForceRefused, appShop, "claims", "all of it", "reason", "no seal")},
			[]string{"**An approval that chorister did not count**: in the name of eve in request shop-opens-1. The reason: no seal",
				"**A rejection that chorister did not count**: in the name of zoe in request shop-opens-1. The reason: no seal",
				"**Nothing trustworthy said any more what was approved in an application**: The status of ChoApplication/shop said that this is approved: all of it. chorister closed all links of the application. The reason: no seal"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			log := chainOf(t, 200, test.events...)
			s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
			s.findingsSection()
			expectText(t, s.String(), test.want, test.never)
		})
	}
}

// An approval from before the period is needed to judge a link that came into force in it.
func TestAnApprovalFromBeforeThePeriod(t *testing.T) {
	for days, want := range map[int][]string{98: nil, 97: nil} {
		log := chainOf(t, days,
			logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")),
			logged(ada, actionOpeningAsked, appShop, "request", "shop-opens-1"),
			logged("ben@example.com", actionOpeningApproved, appShop, "request", "shop-opens-1"),
			logged("chorister", "NothingElse", appShop),
			logged("chorister", actionInForce, appShop, "request", "shop-opens-1", "approvedBy", "ben@example.com", "writtenBy", ada))
		log.Earlier = stillOpen(log, shop, nil)
		s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
		s.findingsSection()
		expectText(t, s.String(), want, []string{"without an approval", "can be from before the audit log"})
	}
}

// The status of the application isn't enough: chorister writes an event before it opens anything.
func TestWhatIsInForceIsInTheLog(t *testing.T) {
	const title = "**A link is in force without an approval in the audit log**: everything in shop/web may reach ledger in shop/data on port 5432; "
	log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")))
	app := choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: shop, Namespace: "cho-system", Generation: 1}}
	readSpec(&audit.Record{Event: audit.Event{Details: map[string]string{"spec": spec(webReads+","+dataSells, "")}}}, &app.Spec)
	since := metav1.NewTime(log.Read.Add(-time.Hour))
	app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(&app).Text(), Generation: 1, Request: "shop-opens-1", ApprovedBy: []string{"eve"}, Since: &since}
	says := func() string {
		s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log, declared: &declared{Application: app}})
		s.findingsSection()
		return s.String()
	}
	expectText(t, says(), []string{title, "The cluster says that it is approved by eve with request shop-opens-1"}, nil)
	since = metav1.NewTime(log.Read.Add(-time.Second))
	expectText(t, says(), []string{"**The audit log doesn't have the approval of a link yet**"}, []string{title})
	app.Status.InForce.Spec = opening.Wanted(&app).Rules().Text()
	expectText(t, says(), nil, []string{title, "doesn't have the approval"})
}

// Loki's retention can remove the last lines before the period while older ones are left. So if the line right before the period is gone, what the log
// lacks about an approval can be from before that. Nobody is accused, as if there were no older lines at all.
func TestAnApprovalThatRetentionMayHaveRemoved(t *testing.T) {
	whole := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop, "spec", spec(webReads+","+dataSells, "")), logged(ada, actionOpeningAsked, appShop, "request", "shop-opens-1"),
		logged("ben@example.com", actionOpeningApproved, appShop, "request", "shop-opens-1"), logged("chorister", actionInForce, appShop, "request", "shop-opens-1", "approvedBy", "ben@example.com", "writtenBy", ada))
	for name, before := range map[string]*audit.Before{"the one before": {Line: &whole.Lines[2]}, "an older one": {Line: &whole.Lines[0]}, "nothing": {}} {
		log := *whole
		log.From, log.Lines, log.Before = firstDay.AddDate(0, 0, 3), whole.Lines[3:], before
		f := foundIn(&log, &content{})
		if named(f.holds, "A link is in force without an approval in the audit log", "") || !named(f.unknown, "An approval of a link can be from before the audit log", "request shop-opens-1: it says that ben@example.com approved it") {
			t.Errorf("%s: want only a doubt, got %+v\nwrong %+v", name, f.unknown, f.holds)
		}
		if broken := named(f.holds, "The audit log is not intact", ""); broken != (name != "the one before") {
			t.Errorf("%s: want the gap to be a problem, got %+v", name, f.holds)
		}
	}
}
