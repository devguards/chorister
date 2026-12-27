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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
)

const (
	ada, dana, olga = "ada@example.com", "dana@example.com", "olga@example.com"
	appShop         = "ChoApplication/shop"
)

// firstDay is when the stories begin: one event a day.
var firstDay = time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)

// chainOf writes events the way chorister does, one a day, and returns a log that was read
// 100 days after the first. A period of so many days before that has the lines, and what
// was before is in Earlier, as when it is collected.
func chainOf(t *testing.T, days int, all ...audit.Event) *audit.Excerpt {
	t.Helper()
	read := firstDay.AddDate(0, 0, 100).Add(time.Hour)
	log := &audit.Excerpt{From: read.AddDate(0, 0, -days), Read: read}
	var steps audit.Steps
	head := &audit.Head{Chain: "cluster-1", Began: firstDay, Seq: uint64(len(all)), Delivered: true}
	for i, e := range all {
		if e.Timestamp.IsZero() {
			e.Timestamp = firstDay.AddDate(0, 0, i)
		}
		body, err := json.Marshal(struct {
			audit.Event
			Chain string `json:"chain"`
			Seq   int    `json:"seq"`
			Prev  string `json:"prev"`
		}{e, head.Chain, i + 1, head.Hash})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		head.Hash, head.Time = hex.EncodeToString(sum[:]), e.Timestamp
		line := audit.Line{Time: e.Timestamp, Text: strings.TrimSuffix(string(body), "}") + `,"hash":"` + head.Hash + `"}`}
		steps.Add(line.Text)
		if !line.Time.Before(log.From) {
			log.Lines = append(log.Lines, line)
		} else if slices.Contains(Beginnings(), e.Action) {
			log.Earlier = append(log.Earlier, line)
		}
	}
	log.Head, log.After = head, head
	log.Connect(&steps)
	return log
}

func logged(actor, action, resource string, details ...string) audit.Event {
	e := audit.Event{Actor: actor, Action: action, Resource: resource, Namespace: "cho-system", Application: shop, Result: "success", Details: map[string]string{}}
	for i := 0; i+1 < len(details); i += 2 {
		e.Details[details[i]] = details[i+1]
	}
	if e.Domain = e.Details["domain"]; strings.HasPrefix(resource, "ChoCluster/") {
		e.Application, e.Namespace = "", ""
	}
	return e
}

func membership(action, who, state string) audit.Event {
	return logged(ada, action, "ChoDomainMembership/"+strings.Split(who, "@")[0], "application", shop, "domain", web, "identity", who, "role", "developer", "state", state)
}

// aLife is an application from its beginning to its end, 14 days.
func aLife() []audit.Event {
	const request, name = "ChoPromotionRequest/first", "domain"
	image := "ChoCompute/api shop/api:1@sha256:" + strings.Repeat("ab", 32)
	return []audit.Event{
		logged(ada, actionApplicationCreated, appShop),
		membership("MembershipGranted", dana, membershipActive),
		membership("MembershipGranted", olga, membershipActive),
		logged(dana, requested, request, name, web, "resources", image),
		logged(olga, approved, request, name, web, "role", "org-admin", "resources", image),
		logged("chorister", "PromotionExecuting", request, name, web, "resources", image),
		logged("chorister", "PromotionCompleted", request, name, web, "resources", image),
		logged("unknown", "ForeignRoleBindingFound", appShop, "binding", "RoleBinding shop-web/helper", name, web),
		logged("chorister", "VulnerabilityFound", appShop, "critical", "2", name, web),
		logged("unknown", "AdmissionRulesMissing", "ChoCluster/main", "problems", "ValidatingAdmissionPolicyBinding chorister-rights is missing"),
		membership("MembershipRemoved", dana, ""),
		membership("MembershipRemoved", olga, ""),
		logged(ada, deleted, request, name, web, "reason", "application deleted"),
		logged(ada, actionApplicationDeleted, appShop),
	}
}

func founded(more ...[]audit.Event) []audit.Event {
	return append([]audit.Event{logged(ada, "ClusterCreated", "ChoCluster/main")}, slices.Concat(more...)...)
}

func collectDeleted(t *testing.T, log *audit.Excerpt, application string, event uint64) (*Bundle, error) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-1"}}).Build()
	return CollectDeleted(context.Background(), c, Request{Collector: "ada", Tool: "v1", Now: log.Read,
		AuditLog: func(context.Context) (*audit.Excerpt, error) { return log, nil }}, application, event)
}

func mustCollectDeleted(t *testing.T, log *audit.Excerpt, event uint64) *Bundle {
	t.Helper()
	b, err := collectDeleted(t, log, shop, event)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// It can take long until the application is gone, because its databases get a last backup first. Nobody shall take
// the time when chorister was done for the time when somebody deleted it.
func TestDeletionThatTookLong(t *testing.T) {
	for asked, want := range map[string]string{
		"2025-03-03T11:51:00Z": "deleted at 2025-03-03 12:00:00 by ada@example.com (event 3, asked for at 2025-03-03 11:51:00).",
		"2025-03-03T11:59:30Z": "deleted at 2025-03-03 12:00:00 by ada@example.com (event 3).",
	} {
		b := mustCollectDeleted(t, chainOf(t, 120, founded([]audit.Event{logged(ada, actionApplicationCreated, appShop),
			logged(ada, actionApplicationDeleted, appShop, "deletedAt", asked)})...), 0)
		if r := Verify(b.Files, Trust{Digest: b.Digest()}); len(r.Problems) > 0 {
			t.Fatalf("got %q", r.Problems)
		}
		expectText(t, string(b.Files[SummaryFile]), []string{want}, nil)
	}
}

func expectText(t *testing.T, text string, want []string, never []string) {
	t.Helper()
	for _, want := range want {
		if !strings.Contains(text, want) {
			t.Errorf("%q isn't there", want)
		}
	}
	for _, never := range never {
		if strings.Contains(text, never) {
			t.Errorf("%q is there", never)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}

// The log alone has who did what, and the bundle says what nobody can look at any more.
func TestDeletedApplication(t *testing.T) {
	b := mustCollectDeleted(t, chainOf(t, 120, founded(aLife(), []audit.Event{
		logged("unknown", "WebhooksMissing", "ChoCluster/main"), // when it was gone already
	})...), 0)
	r := Verify(b.Files, Trust{Digest: b.Digest()})
	if len(r.Problems) > 0 {
		t.Fatalf("got %q", r.Problems)
	}
	expectText(t, strings.Join(r.Shown, "\n"), []string{"the bundle of a deleted application: shop was deleted at 2025-03-15 12:00:00 by ada@example.com (event 15)"}, nil)
	expectText(t, strings.Join(r.NotShown, "\n"), []string{"application.json, access.json, policies.json, promotions.json, memberships.json, scans.json, compliance.json"}, nil)

	head, rest, _ := strings.Cut(string(b.Files[SummaryFile]), "## 1.")
	expectText(t, head, []string{"shop, which was deleted\n", "**The application was deleted at 2025-03-15 12:00:00 by ada@example.com (event 15).",
		"- The application was made at 2025-03-02 12:00:00 by ada@example.com (event 2).", "3 things were wrong in the period", "can't be shown any more"}, []string{"Everything else: as it was", "newer application"})
	expectText(t, rest, []string{
		"From 2025-03-09 12:00:00 to 2025-03-15 12:00:00: **Rights that no membership gives**",
		"were not all in force**: chorister-rights. It was still so when the application was deleted",
		"The application is gone, so nobody can look any more whether somebody did",
		"**Critical vulnerabilities**: domain web, a scan found 2",
		"| 2025-03-05 12:00:00 | web | dana@example.com (event 5) | the request doesn't say, see its authors below | approved by olga@example.com (org-admin) at 2025-03-06 12:00:00 (event 6) | Completed | ChoCompute/api shop/api:1@sha256:abababababab |",
		"| dana@example.com | web | developer | 2025-03-03 12:00:00 | ada@example.com (event 3) | 2025-03-12 12:00:00 | Removed, ada@example.com (event 12) |",
	}, []string{"Nothing was found wrong", "Wrong now", "What happened before", "Pass", "webhooks that check", "| Webhooks missing"})
	if n := strings.Count(rest, "Nothing can be shown here any more"); n != 3 {
		t.Errorf("parts 2, 5 and 6 have to say that the application is gone, got %d", n)
	}
}

// A quiet log is no proof that all was well, and a short period is said to be one.
func TestDeletedApplicationWithoutFindings(t *testing.T) {
	quiet := func(days int) *Bundle {
		return mustCollectDeleted(t, chainOf(t, days, founded([]audit.Event{
			logged(ada, actionApplicationCreated, appShop), logged(ada, "ApplicationChanged", appShop), logged(ada, actionApplicationDeleted, appShop)})...), 0)
	}
	expectText(t, string(quiet(120).Files[SummaryFile]), []string{"The audit log has nothing that was wrong in the period. Who could reach what, the results of the scans and the checks can't be shown"},
		[]string{"Nothing was found wrong", "**What happened before"})
	expectText(t, string(quiet(98).Files[SummaryFile]), []string{"**What happened before 2025-03-03 13:00:00**: the application was made at 2025-03-02 12:00:00", "--since 100d has all of it"}, nil)
}

// Whoever switches the rules off and then deletes the application is quicker than chorister.
func TestRulesOffNoticedAfterTheDeletion(t *testing.T) {
	missing := func(details ...string) *Bundle {
		return mustCollectDeleted(t, chainOf(t, 120, founded([]audit.Event{logged(ada, actionApplicationCreated, appShop), logged(ada, actionApplicationDeleted, appShop),
			logged("unknown", "AdmissionRulesMissing", "ChoCluster/main", append(details, "problems", "ValidatingAdmissionPolicyBinding chorister-rights is missing")...),
			logged("unknown", "AdmissionRulesRestored", "ChoCluster/main")})...), 0)
	}
	const off = "were not all in force"
	expectText(t, string(missing("from", "2025-03-03T11:00:00Z").Files[SummaryFile]), []string{"From 2025-03-03 11:00:00 to 12:00:00: **The rules that", off}, nil)
	expectText(t, string(missing("notBefore", "2025-03-03T11:00:00Z").Files[SummaryFile]), []string{off, "Nobody knows since when"}, nil)
	expectText(t, string(missing("from", "2025-03-03T13:00:00Z").Files[SummaryFile]), nil, []string{off})
}

// What the log alone can say about changes that nobody approved, and about access without an end.
func TestDeletedApplicationWithThingsWrong(t *testing.T) {
	all := slices.DeleteFunc(aLife(), func(e audit.Event) bool {
		return e.Action == approved || e.Action == "MembershipRemoved" && strings.HasSuffix(e.Resource, "dana")
	})
	given := membership("MembershipGranted", "eve@example.com", membershipActive)
	given.Actor, given.Details["account"] = edits.Controller, edits.OwnAccount
	given.Details[edits.WebhooksDetail] = "mesh"
	all = slices.Insert(all, 1, given)
	b := mustCollectDeleted(t, chainOf(t, 120, founded(all)...), 0)
	expectText(t, string(b.Files[SummaryFile]), []string{ownAccountLine, "with these mutating webhooks or policies: mesh (event ", "**Production was changed, and the audit log has no approval**: request first for domain web",
		"**no approval before it was carried out**", "**When access ended**: dana@example.com as developer in domain web, and no event says that it ended", "**no event says**"}, nil)
}

// "Isn't there" is not "was deleted": only the log can say that.
func TestOnlyTheLogShowsADeletion(t *testing.T) {
	life := aLife()
	other := logged(ada, actionApplicationDeleted, appShop)
	other.Namespace = "mine"
	for name, c := range map[string]struct {
		log         *audit.Excerpt
		application string
		want        string
	}{
		"a name with a typo": {chainOf(t, 120, founded(life)...), "shpo", "no application shpo now, and the audit log, which goes back to 2025-03-01 12:00:00, has no deletion of one"},
		"a typo, and the oldest events are gone": {func() *audit.Excerpt {
			log := chainOf(t, 120, founded(life)...)
			log.Lines = log.Lines[5:]
			return log
		}(), "shpo", "goes back to 2025-03-06 12:00:00"},
		"gone without an event":              {chainOf(t, 120, founded(life[:4])...), shop, "has no deletion of it either. The last event about it is event 2"},
		"one with its name elsewhere":        {chainOf(t, 120, founded(life[:4], []audit.Event{other})...), shop, "has no deletion of it either"},
		"deleted before the period":          {chainOf(t, 50, founded(life)...), shop, "was deleted at 2025-03-15 12:00:00 by ada@example.com (event 15). That is before the period, so this log doesn't show it safely. Use --since 100d"},
		"a log with a gap after it":          {beforeGap(t, founded(life)), shop, "The audit log is not intact either"},
		"deleted while the log was read":     {readTooEarly(chainOf(t, 120, founded(life)...)), shop, "event 15 is not checked yet. Collect again"},
		"made again, and gone without event": {chainOf(t, 120, founded(life, life[:1])...), shop, "has no deletion of it either. The last event about it is event 16"},
	} {
		if _, err := collectDeleted(t, c.log, c.application, 0); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
	if _, err := collectDeleted(t, chainOf(t, 120, founded(life)...), shop, 14); err == nil || !strings.Contains(err.Error(), "event 14 of the audit log doesn't say") {
		t.Errorf("another event: got %v", err)
	}
	// The second one was deleted after the gap, and the first one before it.
	twice := gapAfter(chainOf(t, 120, founded(life, life)...))
	if _, err := collectDeleted(t, twice, shop, 15); err == nil || !strings.Contains(err.Error(), "nothing shows that chorister wrote it") {
		t.Errorf("the one before the gap: got %v", err)
	}
	if _, err := collectDeleted(t, twice, shop, 29); err != nil {
		t.Errorf("the one after the gap: got %v", err)
	}
}

func gapAt(log *audit.Excerpt, event int) *audit.Excerpt {
	log.Lines = slices.Delete(log.Lines, event-1, event)
	return log
}

func gapAfter(log *audit.Excerpt) *audit.Excerpt {
	log.Lines = slices.Delete(log.Lines, 20, 21)
	return log
}

func readTooEarly(log *audit.Excerpt) *audit.Excerpt {
	before := *log.Head
	before.Seq--
	var c struct{ Hash string }
	if err := json.Unmarshal([]byte(log.Lines[before.Seq-1].Text), &c); err != nil {
		panic(err)
	}
	before.Hash = c.Hash
	log.Head = &before
	return log
}

// Without the log there is nothing to say, and the reason can hold a password.
func TestDeletedApplicationWithoutLog(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}}).Build()
	_, err := CollectDeleted(context.Background(), c, Request{AuditLog: func(context.Context) (*audit.Excerpt, error) {
		return nil, errors.New("Get http://me:" + secret + "@loki: refused")
	}}, shop, 0)
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "refused") {
		t.Errorf("got %v", err)
	}
}

// Two applications can have had the same name, and nobody may take one for the other.
func TestSameNameTwice(t *testing.T) {
	first, second := aLife(), aLife()[:4]
	const before = "Another application with this name was deleted in namespace cho-system at 2025-03-15 12:00:00 by ada@example.com (event 15)."

	t.Run("the live one", func(t *testing.T) {
		for _, days := range []int{120, 80} { // with the deletion in the period, and before it
			log := chainOf(t, days, founded(first, second)...)
			log.Earlier = stillOpen(log, shop, nil)
			s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{log.From, log.Read}}, &content{log: log, declared: &declared{}})
			s.head()
			s.logSection()
			expectText(t, s.String(), []string{before, "--deletion"}, []string{"which was deleted"})
		}
	})
	t.Run("the live one on its way out", func(t *testing.T) {
		app := choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: &metav1.Time{Time: firstDay}}}
		s := newSummary(&Manifest{Application: shop}, &content{log: chainOf(t, 120, founded(first)...), declared: &declared{Application: app}})
		s.head()
		expectText(t, s.String(), nil, []string{"Another application"})
	})
	t.Run("the old one", func(t *testing.T) {
		b := mustCollectDeleted(t, chainOf(t, 120, founded(first, second)...), 15)
		expectText(t, string(b.Files[SummaryFile]), []string{"There is a newer application with this name, made in namespace cho-system at 2025-03-16 12:00:00 by ada@example.com (event 16). This bundle says nothing about it.",
			"3 things were wrong in the period"}, []string{before, "event 17)"})
		// Whoever asked about the live one must not get this and think that it passed.
		expectRefused(t, b.Files, Trust{}, "there is a newer application shop, made at 2025-03-16 12:00:00 (event 16)")
		if r := Verify(b.Files, Trust{AllowPartial: true}); len(r.Problems) > 0 || !strings.Contains(strings.Join(r.NotShown, "\n"), "there is a newer application") {
			t.Errorf("got %q, not shown %q", r.Problems, r.NotShown)
		}
	})
	t.Run("both deleted", func(t *testing.T) {
		b := mustCollectDeleted(t, chainOf(t, 120, founded(first, aLife()[:3], aLife()[13:])...), 0)
		if r := Verify(b.Files, Trust{}); len(r.Problems) > 0 {
			t.Errorf("got %q", r.Problems)
		}
		// The new one has nothing to do with the rights and the changes of the old one.
		expectText(t, string(b.Files[SummaryFile]), []string{before + " This bundle is not about that one"},
			[]string{"Rights that no membership gives", "ChoPromotionRequest", "newer application"})
	})
}

// in puts the events of a namespace into another one.
func in(namespace string, events []audit.Event) []audit.Event {
	events = slices.Clone(events)
	for i := range events {
		if events[i].Namespace == "cho-system" {
			events[i].Namespace = namespace
		}
	}
	return events
}

// The next application with a name can be in another namespace than the one before. A second one, that came
// past the webhook while the first had the name, is neither of them.
func TestSameNameInAnotherNamespace(t *testing.T) {
	const before = "Another application with this name was deleted in namespace team-a at 2025-03-15 12:00:00 by ada@example.com (event 15)."
	first, second := in("team-a", aLife()), aLife()[:4]
	past := in("eve", []audit.Event{logged("eve", actionApplicationCreated, appShop), logged("eve", actionApplicationDeleted, appShop)})
	for _, days := range []int{120, 80} { // with the deletion in the period, and before it
		log := chainOf(t, days, founded(first, second, past)...)
		log.Earlier = stillOpen(log, shop, nil)
		s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{log.From, log.Read}}, &content{log: log, declared: &declared{}})
		s.head()
		expectText(t, s.String(), []string{before}, []string{"by eve"})
	}
	b := mustCollectDeleted(t, chainOf(t, 120, founded(first, second)...), 15)
	expectText(t, string(b.Files[SummaryFile]), []string{"There is a newer application with this name, made in namespace cho-system at 2025-03-16 12:00:00",
		"3 things were wrong in the period"}, nil)

	// Without the first one, the one from past the webhook gets the namespaces.
	b = mustCollectDeleted(t, chainOf(t, 120, founded(first[:1], past[:1], first[13:], past[1:])...), 4)
	expectText(t, string(b.Files[SummaryFile]), []string{"There was a newer application with this name, made in namespace eve"}, nil)
}

// takenAway is an application that somebody took away past chorister on day 12: the
// membership of olga goes on, and a right that somebody else made.
func takenAway() []audit.Event {
	return append(aLife()[:11], logged("unknown", actionApplicationGone, appShop, "goneAfter", "2025-03-12T11:58:00Z", "goneBefore", "2025-03-12T11:59:00Z", "uid", "one", "state", "is gone"))
}

func TestApplicationTakenAwayPastChorister(t *testing.T) {
	const gone = "deleted past chorister between 2025-03-12 11:58:00 and 2025-03-12 11:59:00, nobody knows by whom (event 13)"
	b := mustCollectDeleted(t, chainOf(t, 120, founded(takenAway())...), 0)
	text := string(b.Files[SummaryFile])
	expectText(t, text, []string{"The application was " + gone, "An application with this name was deleted, and not by chorister",
		"It went between 2025-03-12 11:58:00 and 2025-03-12 11:59:00", "only the log of the Kubernetes API server can", "Nobody knows whether it ended"},
		[]string{"when the application was deleted", "by unknown"})
	// chorister took no rights away, so nothing may say that they ended.
	holds, _, _ := strings.Cut(text[strings.Index(text, "Not over, as far"):], "Wrong for a while")
	if !strings.Contains(holds, "Rights that no membership gives") {
		t.Errorf("the right has to be among what isn't over, got %q", holds)
	}
	r := Verify(b.Files, Trust{})
	if len(r.Problems) > 0 || !strings.Contains(strings.Join(r.Shown, "\n"), gone) {
		t.Errorf("got %q, shown %q", r.Problems, r.Shown)
	}
	b.Manifest.Deleted.Gone = ""
	reseal(t, b)
	expectRefused(t, b.Files, Trust{AllowPartial: true}, "but the audit log says past chorister")

	b = mustCollectDeleted(t, chainOf(t, 120, founded(takenAway(), aLife())...), 0)
	expectText(t, string(b.Files[SummaryFile]), []string{"Another application with this name was " + strings.Replace(gone, "deleted", "deleted in namespace cho-system", 1)}, nil)
}

func TestChangedListOfApplications(t *testing.T) {
	for claimed, says := range map[string]string{
		"blog":       "the list had only the application blog",
		"blog, shop": "the list had only the applications blog, shop",
		"":           "the list of applications was empty",
	} {
		refused := logged("unknown", "ApplicationRecordRefused", "ConfigMap/chorister-audit-head", "claimed", claimed, "reason", "no seal")
		refused.Application = ""
		s := newSummary(&Manifest{Application: shop}, &content{log: chainOf(t, 120, founded(aLife()[:3], []audit.Event{refused})...), declared: &declared{}})
		s.findingsSection()
		expectText(t, s.String(), []string{"The end of the audit log that chorister keeps, with its list of applications, was changed, and not by chorister", says + ". chorister made", "The reason: no seal"}, nil)
	}
}

// Whoever may make applications in a namespace of their own can't end what is wrong here.
func TestDeletionElsewhereEndsNothing(t *testing.T) {
	elsewhere := logged("eve", actionApplicationDeleted, appShop)
	elsewhere.Namespace = "eve"
	log := chainOf(t, 120, founded([]audit.Event{logged("unknown", "ForeignRoleBindingFound", appShop, "binding", "RoleBinding shop-web/eve"), elsewhere})...)
	s := newSummary(&Manifest{Application: shop}, &content{log: log})
	if len(s.f.holds) != 1 || len(s.f.ended) != 0 {
		t.Errorf("got %+v and %+v", s.f.holds, s.f.ended)
	}
}

// Whoever has something to hide could say that the application is gone. Each of these makes
// the summary and the checksums again, so that only the log can give it away.
func TestVerifyRefusesFalseDeletions(t *testing.T) {
	bank := logged(ada, actionApplicationDeleted, "ChoApplication/bank")
	bank.Application = "bank"
	elsewhere := logged(ada, actionApplicationDeleted, appShop)
	elsewhere.Namespace = "eve"
	begin := aLife()[:11]
	live := founded(begin, []audit.Event{bank, elsewhere}) // bank is event 13, elsewhere is event 14
	gone := founded(aLife())                               // event 15
	again := founded(aLife(), begin)

	claim := func(event uint64) *Deletion {
		return &Deletion{Event: event, At: firstDay.AddDate(0, 0, int(event)-1), By: ada}
	}
	editLog := func(b *Bundle, edit func(*audit.Excerpt)) {
		log := &audit.Excerpt{}
		if err := json.Unmarshal(b.Files[auditLogFile], log); err != nil {
			t.Fatal(err)
		}
		edit(log)
		b.Files[auditLogFile], _ = encode(log)
	}
	lenient := Trust{AllowPartial: true, AcceptExpired: true}
	for name, c := range map[string]struct {
		events []audit.Event
		claim  *Deletion
		forge  func(*Bundle)
		trust  Trust
		want   string
	}{
		"no event says so":                          {live, claim(2), nil, lenient, "event 2 of the audit log doesn't say that an application shop was deleted"},
		"no event has the number":                   {live, claim(99), nil, lenient, "event 99 of the audit log doesn't say"},
		"no number at all":                          {live, &Deletion{At: firstDay, By: ada}, nil, lenient, "has no deletion of it either"},
		"no number, of one that was deleted":        {gone, &Deletion{At: claim(15).At, By: ada}, nil, lenient, "but the audit log says at 2025-03-15 12:00:00 by ada@example.com (event 15)"},
		"the event of another application":          {live, claim(13), nil, lenient, "event 13 of the audit log doesn't say"},
		"one with the same name somewhere else":     {live, claim(14), nil, lenient, "event 14 of the audit log doesn't say"},
		"a live one, with the deletion of an older": {again, claim(15), nil, Trust{AcceptExpired: true}, "there is a newer application shop"},
		"the same, and the log ends before the new one": {again, claim(15), func(b *Bundle) {
			editLog(b, func(log *audit.Excerpt) { log.Lines = log.Lines[:15] })
		}, lenient, "events 16 to 26 are not in the log"},
		"another person": {gone, &Deletion{Event: 15, At: claim(15).At, By: "bob"}, nil, lenient, "but the audit log says at 2025-03-15 12:00:00 by ada@example.com"},
		"another time":   {gone, &Deletion{Event: 15, At: firstDay, By: ada}, nil, lenient, "but the audit log says at 2025-03-15"},
		"a deletion that chorister never wrote": {live, claim(15), func(b *Bundle) {
			editLog(b, func(log *audit.Excerpt) { log.Lines = append(log.Lines, chainOf(t, 120, gone...).Lines[14]) })
		}, lenient, "the last one the cluster wrote is event 14"},
		"a deletion only among the events from before": {live, claim(15), func(b *Bundle) {
			editLog(b, func(log *audit.Excerpt) { log.Earlier = chainOf(t, 120, gone...).Lines[14:] })
		}, lenient, "the cluster wrote no event with that number"},
		"without the log": {gone, claim(15), func(b *Bundle) {
			delete(b.Files, auditLogFile)
			b.Manifest.Missing = append(b.Manifest.Missing, Missing{auditLogFile, goneReason})
		}, lenient, "everything but audit-log.json has to be missing"},
		"a file that is still there": {gone, claim(15), func(b *Bundle) {
			b.Files[scansFile] = []byte("[]\n")
			b.Manifest.Missing = slices.DeleteFunc(b.Manifest.Missing, func(m Missing) bool { return m.File == scansFile })
		}, lenient, "everything but audit-log.json has to be missing"},
		"a file that is missing for another reason": {gone, claim(15), func(b *Bundle) { b.Manifest.Missing[2].Reason = "forbidden" }, lenient, "everything but audit-log.json has to be missing"},
		"a file nobody lists":                       {gone, claim(15), func(b *Bundle) { b.Manifest.Missing = b.Manifest.Missing[1:] }, lenient, "has to list application.json either as a file or as missing"},
		"a bundle that doesn't say it is gone":      {gone, nil, nil, Trust{AcceptExpired: true}, "access.json could not be collected"},
	} {
		t.Run(name, func(t *testing.T) {
			log, err := encode(chainOf(t, 120, c.events...))
			if err != nil {
				t.Fatal(err)
			}
			read := firstDay.AddDate(0, 0, 100).Add(time.Hour)
			b := &Bundle{Files: map[string][]byte{auditLogFile: log}, Manifest: &Manifest{Format: format, Application: shop, Cluster: "cluster-1",
				CollectedAt: read, Period: Period{read.AddDate(0, 0, -120), read}, Deleted: c.claim, Missing: goneFiles()}}
			if c.forge != nil {
				c.forge(b)
			}
			reseal(t, b)
			expectRefused(t, b.Files, c.trust, c.want)
			if r := Verify(b.Files, c.trust); strings.Contains(strings.Join(r.Shown, "\n"), "the bundle of a deleted application") && c.trust.AllowPartial {
				t.Errorf("it says that the deletion is shown: %q", r.Shown)
			}
		})
	}
	t.Run("a summary that doesn't name the newer one", func(t *testing.T) {
		b := mustCollectDeleted(t, chainOf(t, 120, again...), 15)
		b.Files[SummaryFile] = []byte(strings.Replace(string(b.Files[SummaryFile]), "This bundle says nothing about it.", "", 1))
		b.Manifest.Files[1] = b.entry(SummaryFile, b.Manifest.Files[1].About)
		b.Files[ManifestFile], _ = encode(b.Manifest)
		expectRefused(t, b.Files, lenient, "doesn't say what the other files say")
	})
}

// Who changed the content of a promotion in the sandbox stands with the request, and an
// approver among them is a finding only if the application asks for two approvals.
func TestWhoMadeWhatWasPromoted(t *testing.T) {
	const ns, bob, erin, late = tryNamespace, "bob@example.com", "erin@example.com", "late@example.com"
	const api, cache, net = "ChoCompute/api", "ChoCache/hot", "ChoNetwork/in"
	policy := func(approvers string) string {
		return `{"policy":{"promotion":{"requiredApprovers":` + approvers + `}}}`
	}
	in := func(who, verb, component string, details ...string) audit.Event {
		e := logged(who, verb, component, append(details, "domain", web)...)
		e.Namespace = ns
		return e
	}
	request := func(name string, approvers ...string) []audit.Event {
		resource := "ChoPromotionRequest/" + name
		all := make([]audit.Event, 0, 5)
		all = append(all, logged(dana, requested, resource, "domain", web, "sandbox", "try", "resources", api+" shop/api:1, "+cache))
		for _, who := range approvers {
			all = append(all, logged(who, approved, resource, "domain", web, "role", "org-admin"))
		}
		return append(all, logged("chorister", "PromotionExecuting", resource, "domain", web), logged("chorister", "PromotionCompleted", resource, "domain", web))
	}
	first := request("first", bob)
	first[0].Details["readAt"] = firstDay.AddDate(0, 0, 5).Add(time.Hour).Format(metav1.RFC3339Micro)
	fifth, sixth := request("fifth", olga, ada), request("sixth", olga, ada) // asked for one after the other, then carried out
	events := founded([]audit.Event{
		logged(ada, actionApplicationCreated, appShop, "spec", policy("1")),
		in(erin, "SandboxComponentCreated", api), // in an older sandbox with this name
		logged(dana, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try"),
		in(bob, "SandboxComponentCreated", api),
		in(bob, "SandboxComponentChanged", api, "changedFields", `image, env["MODE"]`),
		in(late, "SandboxComponentChanged", api), // after the first request, but the log had it before that
	}, first, []audit.Event{
		in("system:chorister-controller", "SandboxComponentChanged", api, "changedFields", "args", "account", edits.OwnAccount),
		in(olga, "NetworkCreated", net, edits.WebhooksDetail, "mesh, sizes"),
		in("unknown", "SandboxComponentDeleted", cache),
		logged(ada, "ApplicationChanged", appShop, "spec", policy("2")),
	}, request("second", olga, bob), request("third", ada, bob), []audit.Event{
		in(olga, "SandboxComponentChanged", api),
	}, request("fourth", olga, ada, bob), []audit.Event{
		in(bob, "SandboxComponentChanged", api),
	}, fifth[:1], sixth[:1], fifth[1:], sixth[1:], []audit.Event{logged(ada, actionApplicationDeleted, appShop)})
	b := mustCollectDeleted(t, chainOf(t, 100, events...), 0)
	summary, _, _ := strings.Cut(string(b.Files[SummaryFile]), "## 4")
	expectText(t, summary, []string{
		"### Request first\n\n- Authors: bob@example.com made ChoCompute/api, changed ChoCompute/api (image, env",
		`the audit log of the period doesn't say who made ChoCache/hot; approved by bob@example.com, who changed it too, and by nobody else`,
		`; olga@example.com made ChoNetwork/in`,
		`unknown deleted ChoCache/hot`,
		"### Request third\n\n- Authors: nobody changed anything",
		"### Request fourth\n\n- Authors: olga@example.com changed ChoCompute/api",
		`and by 2 others`,
		"### Request fifth\n\n- Authors: bob@example.com changed ChoCompute/api",
		"### Request sixth\n\n- Authors: bob@example.com changed ChoCompute/api",
		`the application asks for 2 approvals. Request second for domain web has 1 approval by somebody who changed nothing of it in the sandbox. olga@example.com changed it and approved it`,
		"### Request second\n\n- Authors: late@example.com changed ChoCompute/api (event 7); system:chorister-controller changed ChoCompute/api (args) (event 12)",
		`"system:chorister-controller" is somebody who used chorister's own account`,
		`with these mutating webhooks or policies: mesh and sizes (event 13). chorister can't tell whether they did`,
		`Somebody used chorister's own account**: changed ChoCompute/api in shop-web-sandbox-try`,
	}, []string{erin, "second: bob", "Request first for", "Request third for", "Request fourth for"})
}

// Where the log can't say who made what was approved, the approver can be the one, and part 1 says that nobody knows.
func TestApproverMayBeTheAuthor(t *testing.T) {
	const bob, api = "bob@example.com", "ChoCompute/api"
	in := func(who, action string) audit.Event {
		e := logged(who, action, api, "domain", web)
		e.Namespace = tryNamespace
		return e
	}
	ask := func(name string, more ...audit.Event) []audit.Event {
		return append([]audit.Event{logged(dana, requested, "ChoPromotionRequest/"+name, "domain", web, "sandbox", "try", "resources", api+" shop/api:1")}, more...)
	}
	say := func(who, action, name string) audit.Event {
		return logged(who, action, "ChoPromotionRequest/"+name, "domain", web, "named", who)
	}
	sandbox := logged(ada, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try")
	const title, longer = "**Whether somebody approved their own change to production**", "A bundle over a longer period may show it"
	for name, test := range map[string]struct {
		events      []audit.Event
		days        int
		want, never []string
	}{
		"nobody knows who made it": {append([]audit.Event{sandbox}, ask("first", say(olga, approved, "first"))...), 101,
			[]string{title + ": the audit log of the period doesn't say who made ChoCompute/api in request first, which olga@example.com approved. ", "(see part 3)"}, []string{longer}},
		"the period begins later": {append([]audit.Event{sandbox, in(olga, "SandboxComponentCreated")}, ask("first", say(olga, approved, "first"))...), 97,
			[]string{title, "in request first, which olga@example.com approved", longer}, nil},
		"the webhooks were off": {append([]audit.Event{sandbox, in(bob, "SandboxComponentCreated"), in("unknown", "SandboxComponentChanged")}, ask("first", say(olga, approved, "first"), say(bob, approved, "first"))...), 101,
			[]string{title + ": chorister can't tell who changed ChoCompute/api in request first, which olga@example.com approved. "}, nil},
		"everybody is known":  {append([]audit.Event{sandbox, in(bob, "SandboxComponentCreated")}, ask("first", say(olga, approved, "first"))...), 101, nil, []string{title}},
		"nobody approved yet": {append([]audit.Event{sandbox}, ask("first", say(olga, approved, "first"), say(olga, ended, "first"))...), 101, nil, []string{title}},
	} {
		t.Run(name, func(t *testing.T) {
			events := founded([]audit.Event{logged(ada, actionApplicationCreated, appShop)}, test.events, []audit.Event{logged(ada, actionApplicationDeleted, appShop)})
			b := mustCollectDeleted(t, chainOf(t, test.days, events...), 0)
			part1, _, _ := strings.Cut(string(b.Files[SummaryFile]), "## 2")
			expectText(t, part1, test.want, test.never)
		})
	}
}

// One approval is enough by the rules, also by somebody who wrote the change. Part 1 has that where nobody
// overlooks it, and doesn't call it wrong.
func TestApproverIsTheAuthor(t *testing.T) {
	const title, look = "**Whoever approved a change to production also wrote it**", "\nAllowed, but look at it:\n"
	approve := func(rule string, who ...string) *summary {
		made := logged(olga, "SandboxComponentCreated", "ChoCompute/api", "domain", web)
		made.Namespace = tryNamespace
		events := founded([]audit.Event{
			logged(ada, actionApplicationCreated, appShop, "spec", rule),
			logged(ada, "SandboxCreated", "ChoSandbox/try", "domain", web, "name", "try"), made,
			logged(dana, requested, "ChoPromotionRequest/first", "domain", web, "sandbox", "try", "resources", "ChoCompute/api shop/api:1"),
		})
		for _, name := range who {
			events = append(events, logged(name, approved, "ChoPromotionRequest/first", "domain", web, "named", name))
		}
		s := newSummary(&Manifest{Application: shop}, &content{log: chainOf(t, 100, events...)})
		s.line("%s", s.f.verdict())
		s.findingsSection()
		return s
	}
	const one, two = `{"policy":{"promotion":{"requiredApprovers":1}}}`, `{"policy":{"promotion":{"requiredApprovers":2}}}`

	s := approve(one, olga)
	expectText(t, s.String(), []string{"1 thing is allowed, but should be looked at. ", look,
		title + ": olga@example.com in request first for domain web, which dana@example.com asked for. The application asked for 1 approval"}, nil)
	if len(s.f.holds) > 0 {
		t.Errorf("it counts as wrong: %v", s.f.holds)
	}
	expectText(t, approve(`{}`, olga).String(), []string{look, "The log doesn't say how many approvals the application asked for"}, nil)
	expectText(t, approve(one, olga, "bob@example.com").String(), nil, []string{title, look})
	expectText(t, approve(one, "bob@example.com").String(), nil, []string{title, look})
	expectText(t, approve(two, olga, "bob@example.com").String(), []string{"Somebody approved their own change to production"}, []string{title, look})
}

// Whoever ends a sandbox changed nothing of what the next one of that name promotes.
func TestAuthorsAfterTheEndOfASandbox(t *testing.T) {
	const cleaner, net, bob, erin = "system:serviceaccount:kube-system:namespace-controller", "ChoNetwork/out", "bob@example.com", "erin@example.com"
	in := func(who, action, resource string, details ...string) audit.Event {
		e := logged(who, action, resource, append(details, "domain", web)...)
		e.Namespace = tryNamespace
		return e
	}
	sandbox := func(action string) audit.Event {
		return logged(ada, action, "ChoSandbox/try", "domain", web, "name", "try")
	}
	ask := func(name string) audit.Event {
		return logged(dana, requested, "ChoPromotionRequest/"+name, "domain", web, "sandbox", "try")
	}
	early := firstDay.Format(time.RFC3339)
	b := mustCollectDeleted(t, chainOf(t, 100, founded([]audit.Event{
		logged(ada, actionApplicationCreated, appShop),
		sandbox("SandboxCreated"),
		in(bob, "NetworkCreated", net),
		ask("before"),
		sandbox("SandboxDestroyed"),
		in(cleaner, "NetworkDeleted", net, "deletedAt", early),
		ask("between"), // while the namespace went
		sandbox("SandboxCreated"),
		in(cleaner, "NetworkDeleted", "ChoNetwork/late", "deletedAt", early), // the log had it late
		in(erin, "NetworkCreated", net),
		ask("after"),
		sandbox("SandboxAutoDestroyed"),
		ask("last"),
		logged(ada, actionApplicationDeleted, appShop),
	})...), 0)
	summary, _, _ := strings.Cut(string(b.Files[SummaryFile]), "## 4")
	expectText(t, summary, []string{"### Request before\n\n- Authors: bob@example.com made ChoNetwork/out (event ", "### Request between\n\n- Authors: the sandbox had been deleted already\n",
		"### Request after\n\n- Authors: erin@example.com made ChoNetwork/out (event ", "### Request last\n\n- Authors: the sandbox had been deleted already\n"}, []string{cleaner})
}

// putInto adds the line of an event that somebody wrote into Loki, with this number and a hash that fits.
func putInto(t *testing.T, log *audit.Excerpt, number int, e audit.Event) *audit.Excerpt {
	t.Helper()
	e.Timestamp = firstDay.AddDate(0, 0, number)
	all := slices.Repeat([]audit.Event{e}, number)
	log.Lines = append(log.Lines, chainOf(t, 200, all...).Lines[number-1])
	return log
}

// Everybody who gets to Loki can write a line into it, and nobody can take it out again. The end of the log in the cluster shows which
// lines are real, so one that isn't must not stop the evidence about all applications that are gone.
func TestAnInventedLineDoesNotStopTheEvidenceOfADeletion(t *testing.T) {
	life := founded(aLife())
	for name, invented := range map[string]struct {
		number int
		event  audit.Event
	}{
		"a number that exists":          {9, logged(evil, "Invented", "ChoCluster/main")},
		"the number of the deletion":    {15, logged(evil, actionApplicationDeleted, appShop)},
		"it was made again":             {15, logged(evil, actionApplicationCreated, appShop)},
		"a number that was never given": {400, logged(evil, actionApplicationCreated, appShop)},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := collectDeleted(t, putInto(t, chainOf(t, 120, life...), invented.number, invented.event), shop, 0)
			if err != nil {
				t.Fatal(err)
			}
			expectText(t, string(b.Files[SummaryFile]), []string{"deleted at 2025-03-15 12:00:00 by ada@example.com (event 15)", "**The audit log is not intact**", "things were wrong in the period"},
				[]string{"newer application", "deleted at 2025-03-15 12:00:00 by eve"})
			// Whoever checks the bundle reads of the line, and that the deletion is real all the same.
			r := Verify(b.Files, Trust{Digest: b.Digest()})
			if len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "the audit log is not intact") {
				t.Errorf("want only that the log isn't intact, got %q", r.Problems)
			}
			expectText(t, strings.Join(r.Shown, "\n"), []string{"shop was deleted at 2025-03-15 12:00:00 by ada@example.com (event 15)"}, nil)
		})
	}
}

// Nothing that somebody writes into Loki makes evidence of an application that never was, and what isn't proven is no deletion.
func TestAnInventedDeletionGivesNoBundle(t *testing.T) {
	life := founded(aLife())
	other := func(action string) audit.Event {
		e := logged(evil, action, "ChoApplication/ghost")
		e.Application = "ghost"
		return e
	}
	added := putInto(t, putInto(t, chainOf(t, 120, life...), 3, other(actionApplicationCreated)), 9, other(actionApplicationDeleted))
	noHead := chainOf(t, 120, life...)
	noHead.Head, noHead.After = nil, nil
	for name, c := range map[string]struct {
		log         *audit.Excerpt
		application string
		want        []string
	}{
		"numbers that exist": {added, "ghost", []string{"no application ghost now", "has no deletion of one", "The audit log is not intact either", `"ApplicationDeleted" on "ChoApplication/ghost" by "eve@example.com"`}},
		"from before a gap": {beforeGap(t, slices.Concat(life[:3], []audit.Event{other(actionApplicationCreated), other(actionApplicationDeleted)})), "ghost",
			[]string{"event 5 says that an application ghost was deleted", "nothing shows that chorister wrote it"}},
		"the log has no end": {noHead, shop, []string{"event 15 says that an application shop was deleted", "nothing shows that chorister wrote it"}},
		"a gap after a true": {beforeGap(t, life), shop, []string{"event 15 says that an application shop was deleted", "nothing shows that chorister wrote it", "event 16 is not in the log"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := collectDeleted(t, c.log, c.application, 0)
			for _, want := range c.want {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("want %q, got %v", want, err)
				}
			}
		})
	}
}

// deletedAfterGap is the log of an application that was deleted, in which the line after the first events is gone.
func deletedAfterGap(t *testing.T, events ...audit.Event) *audit.Excerpt {
	return beforeGap(t, slices.Concat(founded(), events), logged(ada, actionApplicationDeleted, appShop))
}

// A gap before the deletion takes nothing from that, but nothing shows any more that the approvals before it are real. The bundle says so.
func TestDeletedApplicationWithAGapBefore(t *testing.T) {
	b := mustCollectDeleted(t, gapAt(chainOf(t, 120, slices.Insert(founded(aLife()), 6, logged("chorister", "Other", appShop))...), 7), 0)
	const only = "**Whether production was changed without an approval**: request first for domain web. Event 8 says that it was carried out, and event 6 that olga@example.com approved it. " +
		"But lines after that one are missing in the log or were changed, so nothing shows that chorister wrote it"
	expectText(t, string(b.Files[SummaryFile]), []string{"**The audit log is not intact**", "event 7 is not in the log", "approved by olga@example.com (org-admin) at 2025-03-06 12:00:00 (event 6, not proven)",
		"dana@example.com (event 5, not proven)", "ada@example.com (event 3, not proven)", only}, []string{"has no approval"})
}

// Whoever takes a line out can write before the gap that the application was deleted and made again. What was wrong before that is still named.
func TestAForgedLifeBeforeAGapHidesNothing(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	for name, test := range wrongs() {
		t.Run(name, func(t *testing.T) {
			find := func(log *audit.Excerpt) *findings {
				all, found, err := findDeletion(log, shop, 0)
				if err != nil {
					t.Fatal(err)
				}
				return newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{log.From, log.Read}, Deleted: all[found].deletion()}, &content{log: log}).f
			}
			at := func(f *findings) []finding { return slices.Concat(f.holds, f.ended, f.allowed) }
			about := test.person
			for _, one := range at(find(chainOf(t, 200, slices.Concat(founded(), test.events, []audit.Event{logged(ada, actionApplicationDeleted, appShop)})...))) {
				for _, subject := range []string{"RoleBinding shop-web/helper", "web/miner", "web/api", "chorister-rights", "zoe", "mia@example.com", "shop-opens-1"} {
					if one.title == test.title && about == "" && strings.Contains(one.detail+strings.Join(one.about, " "), subject) {
						about = subject
					}
				}
			}
			if about == "" {
				t.Skip("only the cluster shows this")
			}
			says := func(f *findings) bool {
				return slices.ContainsFunc(append(at(f), f.unknown...), func(f finding) bool { return strings.Contains(f.detail+strings.Join(f.about, " "), about) })
			}
			if !says(find(deletedAfterGap(t, test.events...))) {
				t.Skip("the gap alone hides this")
			}
			again := []audit.Event{logged(evil, actionApplicationDeleted, appShop), logged(evil, actionApplicationCreated, appShop)}
			tries := make([][]audit.Event, 0, 62)
			tries = append(tries, append(slices.Clone(test.events), again...), append(slices.Clone(test.events), again[1]))
			for range 60 {
				all := slices.Clone(test.events)
				for range 1 + r.Intn(3) {
					e := inventions(r, test.events)
					if e.Timestamp.Before(firstDay) {
						e.Timestamp = firstDay
					}
					all = slices.Insert(all, r.Intn(len(all)+1), e)
				}
				tries = append(tries, all)
			}
			for _, all := range tries {
				if f := find(deletedAfterGap(t, all...)); !says(f) {
					t.Fatalf("nothing says any more what was about %q because of %+v\nwrong %+v\nbefore %+v\nnot known %+v", about, all, at(f), f.earlier, f.unknown)
				}
			}
		})
	}
}
