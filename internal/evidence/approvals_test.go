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
	"slices"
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
		"as it was":      {func(*Manifest, *content, *request) {}, nothing, nothing},
		"no log":         {func(_ *Manifest, c *content, _ *request) { c.log = nil }, nothing, "the log is missing"},
		"somebody else":  {func(_ *Manifest, _ *content, p *request) { p.Spec.RequestedBy = "mallory" }, "says that mallory asked for it, but there is no event", nothing},
		"another domain": {func(_ *Manifest, _ *content, p *request) { p.Spec.Domain = "auth" }, `the domain "auth", and event 11 has "payments"`, nothing},
		"another role":   {func(_ *Manifest, _ *content, p *request) { p.Status.Approvals[0].Role = "viewer" }, `the role of olga@example.com "viewer", and event 12 has "org-admin"`, nothing},
		"another time": {func(_ *Manifest, _ *content, p *request) { p.Status.Approvals[0].ApprovedAt.Time = time.Unix(0, 0) },
			`the time of the approval "1970-01-01T00:00:00Z"`, nothing},
		"another checksum": {func(_ *Manifest, _ *content, p *request) { p.Status.Content.Hash = "x" }, `the checksum "x", and event 11 has`, nothing},
		"another image": {func(_ *Manifest, _ *content, p *request) { p.Status.Content.Resources[0].Image = "evil:1" },
			`the images and components "ChoCompute/api evil:1", and event 11 has`, nothing},
		"an approval that nobody gave": {func(m *Manifest, _ *content, p *request) { mallory(p, p.CreationTimestamp.Time) },
			"says that mallory (org-admin) approved it at 2026-12-24 12:30:35, but there is no event", nothing},
		"with a time before the log, though the request is newer": {func(_ *Manifest, _ *content, p *request) { mallory(p, time.Unix(0, 0)) },
			"says that mallory (org-admin) approved it", nothing},
		"just now, but the controller went on": {func(m *Manifest, _ *content, p *request) { mallory(p, m.CollectedAt.Add(-time.Second)) },
			"says that mallory (org-admin) approved it", nothing},
		"just now": {func(m *Manifest, c *content, p *request) {
			dropEvents(c, "PromotionApproved", "PromotionExecuting", "PromotionCompleted")
			p.Status.Phase = choristerv1alpha1.PromotionPending
			mallory(p, m.CollectedAt.Add(-time.Second))
		}, nothing, "The audit log doesn't have this yet: request store-payments-cwmzm for domain payments says that mallory"},
		"a rejection that nobody gave": {func(_ *Manifest, _ *content, p *request) {
			p.Status.Rejection = &choristerv1alpha1.PromotionRejection{RejectedBy: "mallory"}
		}, "says that mallory rejected it", nothing},
		"an approval taken away": {func(_ *Manifest, _ *content, p *request) { p.Status.Approvals = nil }, "doesn't show that olga@example.com approved it, see event 12", nothing},
		"another state":          {func(_ *Manifest, _ *content, p *request) { p.Status.Phase = "Failed" }, "doesn't show that it got to the state Completed, see event 19", nothing},
		"a state that nobody recorded": {func(_ *Manifest, c *content, _ *request) {
			dropEvents(c, "PromotionApproved", "PromotionExecuting", "PromotionCompleted")
		}, "has the state Completed, but there is no event", nothing},
		"from before the log": {func(_ *Manifest, c *content, _ *request) { old(c) }, nothing, "is not shown: store-payments-cwmzm"},
		"from before the first event in Loki": {func(_ *Manifest, c *content, _ *request) {
			c.log.Head.StdoutOnly = 14
			c.log.Lines = slices.DeleteFunc(c.log.Lines, func(l audit.Line) bool {
				return !strings.Contains(l.Text, `"seq":15,`) && !strings.Contains(l.Text, `"seq":16,`)
			})
		}, nothing, "the log begins at 2026-12-24 12:32:02"},
		"from before what Loki still keeps": {func(_ *Manifest, c *content, _ *request) {
			c.log.Head.Began = c.log.Head.Began.Add(-48 * time.Hour) // Loki keeps at least a day.
			c.log.From = c.log.Head.Began.Add(-time.Hour)
			c.log.Lines = slices.DeleteFunc(c.log.Lines, func(l audit.Line) bool {
				return !slices.ContainsFunc([]string{`"seq":15,`, `"seq":16,`, `"seq":17,`, `"seq":18,`, `"seq":20,`}, func(seq string) bool { return strings.Contains(l.Text, seq) })
			})
			c.promotions[0].Status.Phase = choristerv1alpha1.PromotionPending
		}, nothing, "the log begins at 2026-12-24 12:32:02"},
		"a request that is gone": {func(_ *Manifest, c *content, _ *request) { c.promotions = c.promotions[:0] },
			"request store-payments-cwmzm for domain payments is in the audit log, see event 11, but not in the cluster", nothing},
		"a request made while this was collected": {func(m *Manifest, c *content, p *request) {
			m.CollectedAt = p.CreationTimestamp.Add(time.Minute)
			c.promotions = c.promotions[:0]
		}, nothing, "was made while this was collected, see event 11"},
		"a request of another application": {func(_ *Manifest, c *content, _ *request) {
			c.log.Lines[0].Text = `{"seq":99,"action":"PromotionRequested","application":"bank","namespace":"cho-system","resource":"ChoPromotionRequest/x"}`
		}, nothing, nothing},
		"an event without a number": {func(_ *Manifest, c *content, p *request) { // Everybody who reaches Loki can add one.
			mallory(p, p.CreationTimestamp.Time)
			c.log.Lines[0].Text = `{"action":"PromotionApprovalGiven","actor":"mallory","application":"store","namespace":"cho-system","resource":"ChoPromotionRequest/store-payments-cwmzm"}`
		}, "says that mallory (org-admin) approved it", nothing},
		"a request that somebody deleted": {func(_ *Manifest, c *content, _ *request) {
			c.promotions = c.promotions[:0]
			c.log.Lines[0].Text = `{"seq":99,"action":"PromotionDeleted","application":"store","namespace":"cho-system","resource":"ChoPromotionRequest/store-payments-cwmzm"}`
		}, nothing, nothing},
		"a new request with the name of a deleted one": {func(_ *Manifest, c *content, _ *request) {
			c.log.Lines[0].Text = `{"seq":99,"action":"PromotionDeleted","application":"store","namespace":"cho-system","resource":"ChoPromotionRequest/store-payments-cwmzm"}`
		}, "says that dana@example.com asked for it, but there is no event", nothing},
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
