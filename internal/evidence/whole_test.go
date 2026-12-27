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
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/edits"
)

// tryNamespace is where the sandbox try of the domain web of the application shop runs.
const tryNamespace = "shop-web-sandbox-try"

// elsewhere is a namespace that has nothing to do with the application of a test.
const elsewhere = "elsewhere"

const nobodyKnows = "**Whether somebody else approved a link**: request shop-opens-1 of application shop is in force"

// Somebody takes one line of the approval of a link out of Loki, or of the event that says it is in force, or changes one.
func TestAnApprovalWithAGapIsNone(t *testing.T) {
	const ben, request = "ben@example.com", "shop-opens-1"
	opens := strings.Repeat("a way; ", 20000)
	about := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", request, "opens", opens}, details...)...)
	}
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-1"}}).Build()
	loki := lokitest.New(t)
	logger := audit.NewChainLogger(c, audit.NewLokiLogger(loki.URL))
	for _, e := range []audit.Event{
		logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, "")),
		logged(dana, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, "")),
		about(dana, actionOpeningAsked), about(ben, actionOpeningApproved),
		about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)} {
		if err := logger.Log(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	head, err := audit.ReadHead(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(time.Second)
	for _, broken := range []string{"none", actionOpeningApproved, actionInForce} {
		for _, how := range []string{"gone", "changed"} {
			t.Run(broken+" "+how, func(t *testing.T) {
				log := &audit.Excerpt{From: now.Add(-time.Hour), Whole: true, Read: now, Head: head, After: head}
				for _, text := range loki.Texts() {
					if strings.Contains(text, `"part":2,`) && strings.Contains(text, `"action":"`+broken+`"`) {
						if how == "gone" {
							continue
						}
						text = strings.Replace(text, "a way", "no way", 1)
					}
					log.Lines = append(log.Lines, audit.Line{Time: now.Add(-time.Second), Text: text})
				}
				said := findingsOf(log, nil)
				if want := broken != "none"; strings.Contains(said, nobodyKnows) != want {
					t.Errorf("says that nobody knows who approved it: %v, want %v\n%.3000s", !want, want, said)
				}
				expectText(t, strings.ReplaceAll(said, opens, "OPENS"), nil, []string{"without an approval in the audit log"})
			})
		}
	}
}

func findingsOf(log *audit.Excerpt, c *content) string {
	if c == nil {
		c = &content{}
	}
	c.log = log
	s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, c)
	s.findingsSection()
	return s.String()
}

// changedLine is the log after somebody changed a line in Loki.
func changedLine(log *audit.Excerpt, event int, old, new string) *audit.Excerpt {
	log.Lines[event-1].Text = strings.Replace(log.Lines[event-1].Text, old, new, 1)
	return log
}

// Nothing good follows from an event that isn't whole, and no accusation from what it lacks.
func TestNothingFollowsFromAnEventThatIsNotWhole(t *testing.T) {
	const ben, eve = "ben@example.com", "eve@example.com"
	const gap = "a line is gone"
	// lacks is an event of which a line is gone, with what stood in it.
	lacks := func(e audit.Event) audit.Event {
		e.Details = maps.Clone(e.Details)
		e.Details[audit.DetailLinesMissing] = gap
		return e
	}
	about := func(actor, action string, details ...string) audit.Event {
		return logged(actor, action, appShop, append([]string{"request", "shop-opens-1"}, details...)...)
	}
	nothing := logged(ada, actionApplicationCreated, appShop, "spec", spec(webAlone+","+dataAlone, ""))
	declares := logged(dana, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, ""))
	asked, approves, inForce := about(dana, actionOpeningAsked), about(ben, actionOpeningApproved), about("chorister", actionInForce, "approvedBy", ben, "writtenBy", dana)
	all := []audit.Event{nothing, declares, asked, approves, inForce}

	t.Run("one line, changed", func(t *testing.T) {
		expectText(t, findingsOf(chainOf(t, 200, all...), nil), nil, []string{nobodyKnows, "that aren't whole"})
		for event, change := range map[int][2]string{4: {eve, ben}, 5: {"zoe", dana}} {
			list := []audit.Event{nothing, declares, asked, approves, inForce}
			if event == 4 {
				list[3] = about(eve, actionOpeningApproved)
			} else {
				list[4] = about("chorister", actionInForce, "approvedBy", ben, "writtenBy", "zoe")
			}
			expectText(t, findingsOf(changedLine(chainOf(t, 200, list...), event, change[0], change[1]), nil),
				[]string{nobodyKnows, "the log doesn't have it as chorister wrote it", "**What follows from events that aren't whole**"}, map[int][]string{5: {"without an approval"}}[event])
		}
	})
	// Whoever changes the one line that says who approved it must not get rid of what the others say: that there is no such event. But the
	// line can have said that before, and taking it out does the same. So it is a doubt, with the request and the name.
	t.Run("the approval was changed", func(t *testing.T) {
		said := findingsOf(changedLine(chainOf(t, 200, nothing, declares, asked, about(eve, actionOpeningApproved), inForce), 4, eve, ben), nil)
		expectText(t, said, []string{"**The audit log can't confirm the approval of a link**: request shop-opens-1 of application shop is in force",
			"it says that " + ben + " approved it, but no event about that is sure to be from chorister. But event 4 is missing in the log or changed"}, nil)
	})
	t.Run("an author", func(t *testing.T) { // Ben changed the application, and somebody put another name there.
		said := findingsOf(changedLine(chainOf(t, 200, nothing, logged(ben, actionApplicationChanged, appShop, "spec", spec(webReads+","+dataSells, "")), asked, approves, inForce), 2, ben, dana), nil)
		expectText(t, said, []string{nobodyKnows + ", see event 5, but the log can't show who approved what. Event 2 (Application changed)"}, nil)
	})
	t.Run("the table of links", func(t *testing.T) {
		expectText(t, linksOf(t, 200, nothing, declares, asked, lacks(approves), inForce), []string{ben + " (nothing shows it: event 4 (Opening approved): " + gap + ")"}, nil)
		expectText(t, linksOf(t, 200, nothing, declares, asked, approves, lacks(about("chorister", actionInForce))), []string{"by somebody (nothing shows it: event 5 (Opening in force): " + gap + ")",
			"Event 5 (Opening in force) about application shop: " + gap}, nil)
		expectText(t, linksOf(t, 200, append(all[:5:5], lacks(logged("unknown", actionInForceRefused, appShop)))...), []string{"Event 6 (In force refused) about application shop"}, []string{"never opened", "refused at"})
	})
	t.Run("the application is deleted, says a line that was changed", func(t *testing.T) {
		log := changedLine(chainOf(t, 200, append(all[:5:5], logged(olga, actionApplicationChanged, appShop))...), 6, actionApplicationChanged, actionApplicationDeleted)
		s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
		s.linksSection()
		expectText(t, s.String(), []string{"Event 6 (Application deleted) about application shop"}, []string{"was deleted"})
	})
	t.Run("a way to the world outside", func(t *testing.T) {
		const way = "a ChoNetwork of shop may open the way out to pay.example on port 443"
		expectText(t, linksOf(t, 200, nothing, lacks(about("chorister", actionInForce, "approvedBy", ben, "opens", way)),
			logged(edits.Controller, "NetworkCreated", "ChoNetwork/out", "opened", "shop/web to pay.example:443")),
			[]string{"Nothing shows who approved this in the application: " + way + ". Event 2 (Opening in force): " + gap}, []string{"approved this with"})
	})
	t.Run("the end of something wrong", func(t *testing.T) {
		stray := func(action string) audit.Event {
			return logged("chorister", action, appShop, "policy", "NetworkPolicy shop-web/emergency", "opens", "everything")
		}
		log := changedLine(chainOf(t, 200, nothing, stray("ForeignNetworkPolicyFound"), stray("ForeignNetworkPolicyFound")), 3, "PolicyFound", "PolicyGone")
		for _, e := range episodes(log.Records(), "ForeignNetworkPolicyFound", "ForeignNetworkPolicyGone", ofPolicy) {
			if e.end != nil {
				t.Errorf("event %d was changed, and ends it", e.end.Seq)
			}
		}
	})
	t.Run("access", func(t *testing.T) {
		m := choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "mia", Namespace: "cho-system"},
			Spec:   choristerv1alpha1.ChoDomainMembershipSpec{Application: shop, Domain: web, Identity: "mia@example.com", Role: "viewer"},
			Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: membershipActive}}
		gives := logged(ada, "MembershipGranted", "ChoDomainMembership/mia", "application", shop, "domain", web, "identity", "mia@example.com", "role", "viewer", "state", membershipActive)
		expectText(t, findingsOf(chainOf(t, 200, gives), &content{memberships: []choristerv1alpha1.ChoDomainMembership{m}}), nil, []string{"has this access"})
		for _, lost := range []string{"", "state"} {
			e := lacks(logged(ada, "MembershipGranted", "ChoDomainMembership/mia", "application", shop, "domain", web, "identity", "mia@example.com", "role", "viewer", "state", membershipActive))
			delete(e.Details, lost)
			expectText(t, findingsOf(chainOf(t, 200, e), &content{memberships: []choristerv1alpha1.ChoDomainMembership{m}}),
				[]string{"**Whether the audit log has this access**: mia@example.com as viewer in domain web. Event 1"}, []string{"not as the audit log says"})
		}
	})
	t.Run("promotions", func(t *testing.T) {
		of := func(who, action string, details ...string) audit.Event {
			return logged(who, action, "ChoPromotionRequest/shop-7", append(details, "domain", web, "sandbox", "try", "contentHash", "abc")...)
		}
		change := logged(ben, "SandboxComponentChanged", "ChoCompute/api", "domain", web)
		change.Namespace = tryNamespace
		made := logged(ada, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try")
		p := choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "shop-7", Namespace: "cho-system"},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: shop, Domain: web, Sandbox: "try", RequestedBy: dana}}
		p.Status.Phase = choristerv1alpha1.PromotionPending
		p.Status.Content = &choristerv1alpha1.PromotionContent{Hash: "abc"}
		p.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: ben, Role: "org-admin", ApprovedAt: metav1.NewTime(firstDay.AddDate(0, 0, 3))}}
		at := p.Status.Approvals[0].ApprovedAt.UTC().Format(time.RFC3339)
		of2 := func() *content { return &content{promotions: []choristerv1alpha1.ChoPromotionRequest{p}} }
		const own, differs, open = "Somebody approved their own change", "says something else than the audit log", "**Whether somebody approved their own change to production**"
		whole := []audit.Event{made, change, of(dana, requested), of(ben, approved, "role", "org-admin", "approvedAt", at)}
		expectText(t, findingsOf(chainOf(t, 200, whole...), of2()), []string{"Whoever approved a change to production also wrote it"}, []string{differs, open})
		// The role stood in a line that is gone.
		expectText(t, findingsOf(chainOf(t, 200, made, change, of(dana, requested), lacks(of(ben, approved))), of2()), []string{open, "**An event isn't whole**"}, []string{differs, own})
		// Somebody put another name into the change of the sandbox.
		log := changedLine(chainOf(t, 200, whole...), 2, ben, eve)
		expectText(t, findingsOf(log, of2()), []string{open, "Event 2 (Sandbox component changed)"}, nil)
	})
}
