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
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// The sample has one promotion, which dana asked for and olga approved.
func TestDecisionsAreComparedWithTheLog(t *testing.T) {
	type request = choristerv1alpha1.ChoPromotionRequest
	const nothing = "nothing"
	dropEvents := func(c *content, actions ...string) {
		c.log.Lines = slices.DeleteFunc(c.log.Lines, func(l audit.Line) bool {
			return slices.ContainsFunc(actions, func(action string) bool { return strings.Contains(l.Text, `"action":"`+action+`"`) })
		})
	}
	mallory := func(p *request, at time.Time) {
		p.Status.Approvals = append(p.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: "mallory", Role: "org-admin", ApprovedAt: metav1.Time{Time: at}})
	}
	old := func(c *content) { // everything about the request is from before the log
		c.log.From = c.promotions[0].CreationTimestamp.Add(time.Hour)
		dropEvents(c, "Promotion")
		c.log.Lines = slices.DeleteFunc(c.log.Lines, func(l audit.Line) bool { return strings.Contains(l.Text, "ChoPromotionRequest/") })
	}
	for name, test := range map[string]struct {
		change      func(m *Manifest, c *content, p *request)
		wrong, open string
	}{
		"as it was":     {func(*Manifest, *content, *request) {}, nothing, nothing},
		"no log":        {func(_ *Manifest, c *content, _ *request) { c.log = nil }, nothing, "the log is missing"},
		"somebody else": {func(_ *Manifest, _ *content, p *request) { p.Spec.RequestedBy = "mallory" }, "says that mallory asked for it, but there is no event", nothing},
		"nobody knows who asked": {func(_ *Manifest, c *content, _ *request) {
			for i, l := range c.log.Lines {
				if strings.Contains(l.Text, `"action":"PromotionRequested"`) {
					c.log.Lines[i].Text = strings.Replace(l.Text, `"actor":"dana@example.com"`, `"actor":"unknown"`, 1)
				}
			}
			chainAgain(c.log)
		}, "names dana@example.com, but chorister didn't see who made it, see event 16. So nobody could approve it", nothing},
		"another domain": {func(_ *Manifest, _ *content, p *request) { p.Spec.Domain = "auth" }, `the domain "auth", and event 16 has "payments"`, nothing},
		"another role":   {func(_ *Manifest, _ *content, p *request) { p.Status.Approvals[0].Role = "viewer" }, `the role of olga@example.com "viewer", and event 17 has "org-admin"`, nothing},
		"an approval of a later version": {func(_ *Manifest, _ *content, p *request) {
			mallory(p, p.Status.Approvals[0].ApprovedAt.Time)
			p.Status.Approvals[1].Seal = "v9:x"
		}, nothing, "has an approval in the name of mallory that names a later version than this one"},
		"a rejection of a later version": {func(_ *Manifest, _ *content, p *request) {
			p.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "mallory", RejectedAt: p.Status.Approvals[0].ApprovedAt, Seal: "v9:x"}
		}, nothing, "has a rejection in the name of mallory that names a later version than this one"},
		"another time": {func(_ *Manifest, _ *content, p *request) { p.Status.Approvals[0].ApprovedAt.Time = time.Unix(0, 0) },
			`the time of the approval "1970-01-01T00:00:00Z"`, nothing},
		"another checksum": {func(_ *Manifest, _ *content, p *request) { p.Status.Content.Hash = "x" }, `the checksum "x", and event 16 has`, nothing},
		"other changes": {func(_ *Manifest, _ *content, p *request) {
			p.Status.Content.Changes = []choristerv1alpha1.ComponentChange{{Kind: "ChoCompute", Name: "web"}}
		}, `as what it changes "adds ChoCompute/web"`, nothing},
		"another image": {func(_ *Manifest, _ *content, p *request) { p.Status.Content.Resources[0].Image = "evil:1" },
			`the images and components "ChoCompute/api evil:1", and event 16 has`, nothing},
		"something archived that nobody saw": {func(_ *Manifest, _ *content, p *request) {
			p.Status.Content.Archives = []choristerv1alpha1.ArchivedResource{{Kind: "ChoDatabase", Name: "ledger"}}
		}, `as what it archives "ChoDatabase/ledger", and event 16 has ""`, nothing},
		"old data that nobody saw": {func(_ *Manifest, _ *content, p *request) {
			p.Status.Content.StartsWith = []choristerv1alpha1.FoundClaim{{Component: "ChoCache/hot", Claim: "data-hot-0"}}
		}, `as the data that is there already "ChoCache/hot starts with what is on volume claim data-hot-0`, nothing},
		"a claim left behind that nobody saw": {func(_ *Manifest, _ *content, p *request) {
			p.Status.Content.Leaves = []choristerv1alpha1.LeftClaim{{Component: "ChoCache/hot", Claim: "data-hot-0"}}
		}, `as the volume claims that it leaves behind "ChoCache/hot: volume claim data-hot-0`, nothing},
		"an approval that nobody gave": {func(m *Manifest, _ *content, p *request) { mallory(p, p.CreationTimestamp.Time) },
			"says that mallory (org-admin) approved it at 2026-12-24 13:52:35, but there is no event", nothing},
		"with a time before the log, though the request is newer": {func(_ *Manifest, _ *content, p *request) { mallory(p, time.Unix(0, 0)) },
			"says that mallory (org-admin) approved it", nothing},
		"just now, but the controller went on": {func(m *Manifest, _ *content, p *request) { mallory(p, m.CollectedAt.Add(-time.Second)) },
			"says that mallory (org-admin) approved it", nothing},
		"just now": {func(m *Manifest, c *content, p *request) {
			dropEvents(c, "PromotionApproved", "PromotionExecuting", "PromotionCompleted")
			p.Status.Phase = choristerv1alpha1.PromotionPending
			mallory(p, m.CollectedAt.Add(-time.Second))
		}, nothing, "The audit log doesn't have this yet: request store-payments-hccbq for domain payments says that mallory"},
		"a rejection that nobody gave": {func(_ *Manifest, _ *content, p *request) {
			p.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "mallory"}
		}, "says that mallory rejected it", nothing},
		"an approval taken away": {func(_ *Manifest, _ *content, p *request) { p.Status.Approvals = nil }, "doesn't show that olga@example.com approved it, see event 17", nothing},
		"an approval that ended with the role": {func(_ *Manifest, c *content, p *request) {
			approval := p.Status.Approvals[0]
			p.Status.Approvals = nil
			happened(c.log, `{"action":"PromotionApprovalEnded","application":"store","namespace":"cho-system","resource":"ChoPromotionRequest/store-payments-hccbq",`+
				`"details":{"named":"olga@example.com","approvedAt":"`+approval.ApprovedAt.UTC().Format(time.RFC3339)+`"}}`)
		}, nothing, nothing},
		"another state": {func(_ *Manifest, _ *content, p *request) { p.Status.Phase = "Failed" }, "doesn't show that it got to the state Completed, see event 20", nothing},
		"a state that nobody recorded": {func(_ *Manifest, c *content, _ *request) {
			dropEvents(c, "PromotionApproved", "PromotionExecuting", "PromotionCompleted")
		}, "has the state Completed, but there is no event", "dana@example.com asked for it (event 16), olga@example.com approved it (event 17)"},
		"from before the log": {func(_ *Manifest, c *content, _ *request) { old(c) }, nothing, "is not shown: store-payments-hccbq"},
		"from before the first event in Loki": {func(_ *Manifest, c *content, _ *request) {
			c.log.Head.StdoutOnly = 20
			c.log.Lines = slices.DeleteFunc(c.log.Lines, func(l audit.Line) bool {
				return !strings.Contains(l.Text, `"seq":21,`) && !strings.Contains(l.Text, `"seq":22,`)
			})
		}, nothing, "the log begins at 2026-12-24 13:52:46"},
		"from before what Loki still keeps": {func(_ *Manifest, c *content, _ *request) {
			c.log.Head.Began = c.log.Head.Began.Add(-48 * time.Hour) // Loki keeps at least a day.
			c.log.From = c.log.Head.Began.Add(-time.Hour)
			c.log.Lines = slices.DeleteFunc(c.log.Lines, func(l audit.Line) bool {
				return !slices.ContainsFunc([]string{`"seq":21,`, `"seq":22,`, `"seq":23,`, `"seq":24,`, `"seq":25,`, `"seq":26,`, `"seq":27,`, `"seq":28,`, `"seq":29,`, `"seq":30,`}, func(seq string) bool { return strings.Contains(l.Text, seq) })
			})
			c.promotions[0].Status.Phase = choristerv1alpha1.PromotionPending
		}, nothing, "the log begins at 2026-12-24 13:52:46"},
		"a request that is gone": {func(_ *Manifest, c *content, _ *request) { c.promotions = c.promotions[:0] },
			"request store-payments-hccbq for domain payments is in the audit log, see event 16, but not in the cluster", nothing},
		"a request made while this was collected": {func(m *Manifest, c *content, p *request) {
			m.CollectedAt = p.CreationTimestamp.Add(time.Minute)
			c.promotions = c.promotions[:0]
		}, nothing, "was made while this was collected, see event 16"},
		"a request of another application": {func(_ *Manifest, c *content, _ *request) {
			happened(c.log, `{"action":"PromotionRequested","application":"bank","namespace":"cho-system","resource":"ChoPromotionRequest/x"}`)
		}, nothing, nothing},
		"an event without a number": {func(_ *Manifest, c *content, p *request) { // Everybody who reaches Loki can add one.
			mallory(p, p.CreationTimestamp.Time)
			c.log.Lines[0].Text = `{"action":"PromotionApprovalGiven","actor":"mallory","application":"store","namespace":"cho-system","resource":"ChoPromotionRequest/store-payments-hccbq"}`
		}, "says that mallory (org-admin) approved it", "dana@example.com asked for it (event 16), olga@example.com approved it (event 17)"},
		"a request that somebody deleted": {func(_ *Manifest, c *content, _ *request) {
			c.promotions = c.promotions[:0]
			happened(c.log, `{"action":"PromotionDeleted","application":"store","namespace":"cho-system","resource":"ChoPromotionRequest/store-payments-hccbq"}`)
		}, nothing, nothing},
		"a new request with the name of a deleted one": {func(_ *Manifest, c *content, _ *request) {
			happened(c.log, `{"action":"PromotionDeleted","application":"store","namespace":"cho-system","resource":"ChoPromotionRequest/store-payments-hccbq"}`)
		}, "says that dana@example.com asked for it, but there is no event", nothing},
		"an approval while the log was off": {func(_ *Manifest, c *content, p *request) {
			mallory(p, p.CreationTimestamp.Time)
			c.log.Head.Without = p.CreationTimestamp.Time
		}, "approved it at 2026-12-24 13:52:35, but there is no event about it. chorister ran without its audit log then", nothing},
	} {
		t.Run(name, func(t *testing.T) {
			b := sample(t)
			c, err := read(b.Files)
			if err != nil {
				t.Fatal(err)
			}
			if c.promotions[0].Namespace != "cho-system" {
				t.Fatalf("the events in this test are about another namespace: %s", c.promotions[0].Namespace)
			}
			b.Manifest.CollectedAt = b.Manifest.CollectedAt.Add(time.Hour) // It was made just after the promotion.
			test.change(b.Manifest, c, &c.promotions[0])
			d := newSummary(b.Manifest, c).d
			for _, side := range []struct {
				name, want string
				got        []remark
			}{{"wrong", test.wrong, d.wrong}, {"not checked", test.open, d.unknown}} {
				all := make([]string, 0, len(side.got))
				for _, r := range side.got {
					all = append(all, r.String())
				}
				got := strings.Join(all, "\n")
				if side.want == nothing && got != "" || side.want != nothing && !strings.Contains(got, side.want) {
					t.Errorf("%s: want %q, got\n%s", side.name, side.want, got)
				}
			}
		})
	}
}

func TestReplacedPromotion(t *testing.T) {
	const message = "Request p2 put its own content into production before chorister had seen everything of this one run"
	s := &summary{m: &Manifest{}, d: &decisions{}, c: &content{promotions: []choristerv1alpha1.ChoPromotionRequest{{Status: choristerv1alpha1.ChoPromotionRequestStatus{
		Phase:      choristerv1alpha1.PromotionReplaced,
		Conditions: []metav1.Condition{{Type: choristerv1alpha1.PromotionReplaced, Status: metav1.ConditionTrue, Message: message}}}}}}}
	s.promotionSection()
	expectText(t, s.String(), []string{"| Replaced. " + message + " |"}, nil)
}

// An approver sees what a request takes out of production, and the evidence says it too, also when
// it does nothing else, and after the application is gone.
func TestWhatARequestTakesAway(t *testing.T) {
	until := metav1.NewTime(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	takes := &choristerv1alpha1.PromotionContent{Hash: "h",
		Archives:   []choristerv1alpha1.ArchivedResource{{Kind: "ChoCache", Name: "hot", DeletableAfter: &until}, {Kind: "ChoStorage", Name: "files", DeletableAfter: &until}},
		Removes:    []choristerv1alpha1.PromotedResource{{Kind: "ChoCompute", Name: "old"}},
		Leaves:     []choristerv1alpha1.LeftClaim{{Component: "ChoCache/shards", Claim: "data-shards-1", DeletableAfter: until}},
		StartsWith: []choristerv1alpha1.FoundClaim{{Component: "ChoQueue/jobs", Claim: "data-jobs-0", CreatedAt: until, DataOf: "ChoQueue/jobs"}},
		Warnings:   []string{"ChoDatabase/ledger gets no backups", "Production will run whatever these tags stand for"}}
	want := []string{
		"- Archives ChoCache/hot, kept at least until 2027-01-02; ChoStorage/files, kept at least until 2027-01-02\n",
		"- Removes ChoCompute/old\n",
		"- Doesn't use any more: ChoCache/shards: volume claim data-shards-1, kept at least until 2027-01-02\n",
		"- ChoQueue/jobs starts with the data of ChoQueue/jobs on volume claim data-jobs-0 of 2027-01-02\n",
	}
	const warnings = ": ChoDatabase/ledger gets no backups; Production will run whatever these tags stand for\n"
	approvers, nobody := append(want, "- The approvers were warned"+warnings), append(want[:len(want):len(want)], "- The request warned"+warnings)
	content := &content{promotions: []choristerv1alpha1.ChoPromotionRequest{{ObjectMeta: metav1.ObjectMeta{Name: "first"},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{Content: takes}}}}
	live := func() string {
		s := newSummary(&Manifest{}, content)
		s.promotionSection()
		return s.String()
	}
	const heading = "What these requests change in production if they are carried out, as they show it to those who decide."
	expectText(t, live(), append(nobody, heading), []string{"The approvers were"})
	content.promotions[0].Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "bea"}}
	expectText(t, live(), append(approvers, heading), nil)

	life := aLife()
	for i := range life {
		if life[i].Action == approved {
			life[i].Details = takes.Details()
		}
	}
	gone := func() string {
		return string(mustCollectDeleted(t, chainOf(t, 120, founded(life)...), 0).Files[SummaryFile])
	}
	const loggedHeading = "What these requests restore in production, take out of it or leave there if they are carried out, and what they warned of."
	expectText(t, gone(), append(approvers, loggedHeading), nil)
	for i := range life {
		if life[i].Action == approved {
			life[i].Action = requested
		}
	}
	expectText(t, gone(), append(nobody, loggedHeading), []string{"The approvers were"})
}

// That production begins with an old backup is said before all else, however much changes, and after the application is gone.
func TestRequestNamesTheBackup(t *testing.T) {
	compute := choristerv1alpha1.ComponentChange{Kind: "ChoCompute", Name: "web"}
	for i := range 2 * maxShownChanges {
		compute.Fields = append(compute.Fields, choristerv1alpha1.FieldChange{Path: fmt.Sprintf("env[A%03d]", i), To: "1"})
	}
	const backup = "s3://safe/sgbackups.stackgres.io/bank-pay/bank-pay-ledger/16/1"
	restores := &choristerv1alpha1.PromotionContent{Hash: "h", Changes: []choristerv1alpha1.ComponentChange{compute,
		{Kind: "ChoDatabase", Name: "ledger", Fields: []choristerv1alpha1.FieldChange{{Path: "engine", To: `"postgres"`}, {Path: "restoreFrom", To: strconv.Quote(backup)}}},
		{Kind: "ChoDatabase", Name: "other", Replaces: "h", Fields: []choristerv1alpha1.FieldChange{{Path: "restoreFrom", From: strconv.Quote(backup)}}}}}
	const says = "\n\n- ChoDatabase/ledger begins with the backup " + backup + "\n"
	s := newSummary(&Manifest{}, &content{promotions: []choristerv1alpha1.ChoPromotionRequest{{ObjectMeta: metav1.ObjectMeta{Name: "first"},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{Content: restores}}}})
	s.promotionSection()
	expectText(t, s.String(), []string{says}, []string{"ChoDatabase/other begins"})

	life := aLife()
	for i := range life {
		if life[i].Action == approved {
			life[i].Details = restores.Details()
		}
	}
	// The bucket was away when somebody asked, so only the event that comes later says which backup it was.
	began := logged("chorister", databaseRestored, "ChoApplication/shop", "domain", web, "database", web+"/ledger", "backup", backup,
		"asItWasAt", "2025-03-04T11:00:00Z", "tookBackup", "base_000000010000000000000004", "request", "first")
	other := began
	other.Details = maps.Clone(began.Details)
	other.Details["request"], other.Details["tookBackup"] = "second", "base_2"
	end := slices.IndexFunc(life, func(e audit.Event) bool { return e.Action == "PromotionCompleted" })
	life = slices.Insert(life, end, began, other)
	const took = "- ChoDatabase/ledger began as it was at 2025-03-04T11:00:00Z with base_000000010000000000000004 in " + backup + " (event "
	expectText(t, string(mustCollectDeleted(t, chainOf(t, 120, founded(life)...), 0).Files[SummaryFile]), []string{says, "\n" + took}, []string{"with base_2"})

	s = newSummary(&Manifest{Application: shop}, &content{log: chainOf(t, 100, founded(life)...), promotions: []choristerv1alpha1.ChoPromotionRequest{{ObjectMeta: metav1.ObjectMeta{Name: "first"},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{Content: restores}}}})
	s.promotionSection()
	expectText(t, s.String(), []string{says + took}, []string{"with base_2"})
}

// What changed in a membership without an edit goes on as long as its record says so.
func TestMembershipChangedWithoutEdit(t *testing.T) {
	m := choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "dana", Namespace: "cho-system"}}
	m.Status.Audited = &choristerv1alpha1.AuditedState{Unedited: map[string]string{"expiresAt": ""}}
	c := &content{declared: &declared{}, memberships: []choristerv1alpha1.ChoDomainMembership{m}}
	c.declared.Application.Status.Rules = &choristerv1alpha1.NetworkRules{}
	if got := newSummary(&Manifest{}, c).foreignNow()[ofObject]; !slices.Equal(got, []string{"ChoDomainMembership cho-system/dana"}) {
		t.Errorf("got %q", got)
	}
}

// chainAgain is for a test that wants chorister to have written something else: it makes the hashes anew.
func chainAgain(log *audit.Excerpt) {
	slices.SortFunc(log.Lines, func(a, b audit.Line) int { return cmp.Compare(audit.NumberOf(a.Text), audit.NumberOf(b.Text)) })
	last := ""
	for i, line := range log.Lines {
		body := line.Text[:strings.LastIndex(line.Text, `,"prev":"`)] + `,"prev":"` + last + `"}`
		sum := sha256.Sum256([]byte(body))
		last = hex.EncodeToString(sum[:])
		log.Lines[i].Text = strings.TrimSuffix(body, "}") + `,"hash":"` + last + `"}`
	}
	head := *log.Head
	head.Seq, head.Hash, head.Pending = audit.NumberOf(log.Lines[len(log.Lines)-1].Text), last, nil
	log.Head, log.After = &head, &head
}

// happened adds an event that chorister wrote as the last one.
func happened(log *audit.Excerpt, event string) {
	log.Lines = append(log.Lines, audit.Line{Time: log.Read,
		Text: fmt.Sprintf(`%s,"chain":"%s","seq":%d,"prev":"","hash":""}`, strings.TrimSuffix(event, "}"), log.Head.Chain, log.Head.Seq+1)})
	chainAgain(log)
}
