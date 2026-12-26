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
)

// The summary says who changed the sandbox beside who asked and who approved, and what chorister checked about
// that. It says so of an application that is there, and of one that was deleted, and only what the events show.
func TestWhoApprovedAPromotionChangedNothingOfIt(t *testing.T) {
	const bob, ben, eve = "bob@example.com", "ben@example.com", "Smith, Eve"
	const remark = "ben@example.com may approve because of the membership shop-web-ben, which dana@example.com wrote, who also asked for this promotion."
	const start, checked = "Approvals of promotions, given in the period: ", "of them that whoever approved is a person, didn't ask for it and isn't on record as having changed the sandbox since the last promotion from it."
	event := func(who, action, editors string, details ...string) audit.Event {
		e := logged(who, action, "ChoPromotionRequest/shop-7", append(details, "domain", web, "sandbox", "try", "resources", "ChoCompute/api shop/api:1", "contentHash", "abc")...)
		if editors != "" {
			e.Details["editors"] = editors
		}
		return e
	}
	approves := func(who, editors, remark string) audit.Event {
		return event(who, approved, editors, "role", "org-admin", "remarks", remark)
	}
	for name, test := range map[string]struct {
		days        int
		events      []audit.Event
		want, never []string
	}{
		"checked": {200, []audit.Event{event(dana, requested, bob+", "+olga), approves(ben, bob+", "+olga, ""), approves(eve, bob+", "+olga, "")},
			[]string{start + "2. chorister checked for each " + checked + " None has a remark about the approver.\n",
				"| Asked by | Changed the sandbox | Decided |", "| dana@example.com (event 2) | bob@example.com, olga@example.com | approved by ben@example.com (org-admin) at "}, []string{"emark:", "don't show"}},
		"nobody changed anything": {200, []audit.Event{event(dana, requested, "nobody"), approves(ben, "nobody", "")},
			[]string{start + "1. chorister checked for each " + checked, "(event 2) | nobody | approved by"}, []string{"don't show"}},
		"a remark": {200, []audit.Event{event(dana, requested, bob), approves(ben, bob, remark), approves(eve, bob, "")},
			[]string{start + "2. chorister checked for each " + checked + " **1 of them has a remark about the approver**, for example that whoever asked also made them one. It stands beside the name in part 3.\n",
				"(event 3). Remark: " + remark + "; approved by Smith, Eve"}, nil},
		"somebody whom chorister didn't see": {200, []audit.Event{event(dana, requested, bob+", unknown"), approves(ben, bob+", unknown", "It doesn't know everybody.")},
			[]string{start + "1. **For 1 of them chorister doesn't know everybody who changed the sandbox**, because its webhooks were off, so whoever approved can be one of them. **1 of them has a remark"}, []string{"chorister checked"}},
		"from before the check": {200, []audit.Event{event(dana, requested, ""), approves(ben, "", "")},
			[]string{start + "1. **For 1 of them the events don't show whether chorister looked at who changed the sandbox**, as it does now. None has a remark",
				"(event 2) | the request doesn't say, see its authors below | approved by"}, []string{"chorister checked"}},
		"asked for before the check, and approved after it": {200, []audit.Event{event(dana, requested, ""), approves(ben, "nobody", "")},
			[]string{start + "1. **For 1 of them the events don't show"}, []string{"chorister checked"}},
		"asked for before the period": {99, []audit.Event{event(dana, requested, bob), approves(ben, bob, "")},
			[]string{start + "1. chorister checked for each " + checked}, []string{"don't show"}},
		"one of them did": {200, []audit.Event{event(dana, requested, bob), approves("Bob@example.com", bob, ""), approves(ben, bob, "")},
			[]string{start + "2. chorister checked for 1 " + checked + " **For 1 of them the events don't show"}, nil},
		"very many names": {200, []audit.Event{event(dana, requested, strings.Repeat(bob+", ", 2000)), approves(ben, strings.Repeat(bob+", ", 2000), "")},
			[]string{start + "1. chorister checked for each " + checked}, []string{"don't show"}},
		"a line of the approval is missing": {200, []audit.Event{event(dana, requested, bob), event(ben, approved, bob, "role", "org-admin", audit.DetailLinesMissing, "1 of its 2 lines")},
			[]string{start + "1. **For 1 of them the events don't show"}, []string{"chorister checked"}},
		"no approval": {200, []audit.Event{event(dana, requested, bob)}, []string{start + "0.\n"}, []string{"chorister checked", "emark"}},
	} {
		events := append([]audit.Event{logged(ada, actionApplicationCreated, appShop, "spec", "{}")}, test.events...)
		for i := range events {
			events[i] = audit.AsLogged(events[i])
		}
		t.Run(name, func(t *testing.T) {
			p := choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "shop-7", Namespace: "cho-system"}, Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: shop, Domain: "web", RequestedBy: dana}}
			for i, e := range test.events {
				if e.Action == approved {
					p.Status.Approvals = append(p.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: e.Actor, Role: "org-admin", ApprovedAt: metav1.NewTime(firstDay.Add(time.Duration(i+1) * 24 * time.Hour)), Remark: e.Details["remarks"]})
				}
			}
			expectText(t, headAndLinks(t, test.days, []choristerv1alpha1.ChoPromotionRequest{p}, events...), test.want, test.never)
		})
		t.Run(name+", application deleted", func(t *testing.T) {
			b := mustCollectDeleted(t, chainOf(t, test.days, append(events, logged(ada, actionApplicationDeleted, appShop))...), 0)
			summary, _, _ := strings.Cut(string(b.Files[SummaryFile]), "## 4")
			expectText(t, summary, test.want, append(test.never, "Links between domains that were opened or taken back in the period: 1"))
		})
	}
}

// chorister looks at who changed the sandbox itself. So nothing is open if the log of the period doesn't reach
// back to that, unless somebody was among them whom chorister didn't see.
func TestChoristerKnewTheAuthors(t *testing.T) {
	const bob, title = "bob@example.com", "**Whether somebody approved their own change to production**"
	for editors, open := range map[string]bool{"": true, bob: false, bob + ", unknown": true, "nobody": false} {
		ask := []string{"domain", web, "sandbox", "try", "resources", "ChoCompute/api shop/api:1"}
		if editors != "" {
			ask = append(ask, "editors", editors)
		}
		log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop), logged(dana, requested, "ChoPromotionRequest/first", ask...), logged(olga, approved, "ChoPromotionRequest/first", ask...))
		s := newSummary(&Manifest{Application: shop}, &content{log: log})
		s.findingsSection()
		if strings.Contains(s.String(), title) != open {
			t.Errorf("editors %q: open should be %v:\n%s", editors, open, s.String())
		}
	}
}

// An event that has no editors is from before chorister looked at them, so one after it says that there were none.
func TestAnEventSaysThatNobodyChangedTheSandbox(t *testing.T) {
	content := &choristerv1alpha1.PromotionContent{Hash: "abc", ReadAt: &metav1.MicroTime{Time: firstDay}}
	if got := content.Details()[choristerv1alpha1.EditorsDetail]; got != "nobody" {
		t.Errorf("the event has the editors %q", got)
	}
}

// That a promotion failed says little without the reason, and two of them in a row look like something hidden.
func TestAPromotionThatFailedSaysWhy(t *testing.T) {
	s := newSummary(&Manifest{Application: shop}, &content{promotions: []choristerv1alpha1.ChoPromotionRequest{{Status: choristerv1alpha1.ChoPromotionRequestStatus{
		Phase:      choristerv1alpha1.PromotionFailed,
		Conditions: []metav1.Condition{{Type: choristerv1alpha1.PromotionFailed, Status: metav1.ConditionTrue, Message: "host pay.example isn't allowed"}},
	}}}})
	s.promotionSection()
	expectText(t, s.String(), []string{"| Failed. The reason: host pay.example isn't allowed |"}, nil)
}
