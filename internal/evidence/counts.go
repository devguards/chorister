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

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// What an approval is worth: what chorister remarked about whoever gave it, and since when it counts no more.

// sayRemarks says at the top how many approvals have a remark about the approver.
func (s *summary) sayRemarks() {
	given, remarked, promotions := 0, 0, 0
	for _, e := range s.events() {
		if e.Seq > 0 && e.Action == actionOpeningApproved {
			given++
			if e.Details["remarks"] != "" {
				remarked++
			}
		}
	}
	for i := range s.c.promotions {
		for _, a := range s.c.promotions[i].Status.Approvals {
			if a.Remark != "" {
				promotions++
			}
		}
	}
	const example = ", for example that somebody who changed the application also made them one"
	said := fmt.Sprint(given)
	switch {
	case remarked > 0:
		said += fmt.Sprintf(". **%s a remark about the approver**%s. It stands beside the name in part 2", number(remarked, "of them has", "of them have"), example)
	case given > 0:
		said += ". None has a remark about the approver"
	}
	if promotions > 0 {
		said += fmt.Sprintf(". **%s a remark about the approver** too, see part 3", number(promotions, "approval of a promotion has", "approvals of promotions have"))
	}
	s.line("Approvals of what the application opens, given in the period: %s.\n", said)
}

// approversOf names those who approved what came into force with e, each with what chorister remarked
// about them when they did. rest is what else it remarked about the request.
func (s *summary) approversOf(e *audit.Record) (who, rest string) {
	who, rest = ", "+e.Details["approvedBy"]+", ", e.Details["remarks"]
	for _, a := range append(s.c.log.EarlierRecords(), s.c.log.Records()...) {
		remark := a.Details["remarks"]
		if a.Seq == 0 || a.Seq > e.Seq || a.Action != actionOpeningApproved || a.Application != e.Application || a.Details[ofRequest] != e.Details[ofRequest] || remark == "" {
			continue
		}
		who = strings.Replace(who, ", "+a.Actor+", ", ", "+a.Actor+" (remark: "+remark+"), ", 1)
		rest = strings.Replace(rest, remark, "", 1)
	}
	return text(strings.TrimSuffix(strings.TrimPrefix(who, ", "), ", ")), text(strings.Join(strings.Fields(rest), " "))
}

// lapse is about approvals that count no more since an event.
type lapse struct {
	since *audit.Record
	// what isn't approved any more, as requests say it.
	what []string
	// over is the event after which none of it waits, or it waits because of yet another application.
	over *audit.Record
}

// lapses plays the log, and returns when approvals ended that count for links of the application.
func (s *summary) lapses() (all []*lapse) {
	apps := map[string]*declaration{}
	events := s.linkEvents()
	for i := range events {
		e := &events[i]
		if e.Seq == 0 || !about(e, e.Application) || !slices.Contains(declaring, e.Action) && !isEnd(e.Action) {
			continue
		}
		app := apps[e.Application]
		var before, now []choristerv1alpha1.Opening
		if app != nil {
			_, before = app.inForce()
		}
		if app, _ = app.play(e); app != nil {
			_, now = app.inForce()
		}
		apps[e.Application] = app
		for _, l := range all {
			if l.over != nil || l.since.Application != e.Application {
				continue
			}
			again := e.Action == actionOtherReplaced && e.Details["otherApplication"] == l.since.Details["otherApplication"]
			if again || !slices.ContainsFunc(now, func(o choristerv1alpha1.Opening) bool { return slices.Contains(l.what, o.Text) }) {
				l.over = e
			}
		}
		if e.Action != actionOtherReplaced || e.Application != s.m.Application && e.Details["otherApplication"] != s.m.Application {
			continue
		}
		l := &lapse{since: e}
		for _, o := range now {
			if !slices.Contains(before, o) {
				l.what = append(l.what, o.Text)
			}
		}
		all = append(all, l)
	}
	return all
}

// sayReplaced lists the links that closed because another application has the name of the one they were approved for.
func (s *summary) sayReplaced(first uint64) {
	var items []string
	for _, l := range s.lapses() {
		e := l.since
		if e.Seq < first || l.over != nil && s.before(l.over) {
			continue
		}
		said := []string{fmt.Sprintf("In application %s, what was approved for links with %s counts no more since %s (event %d), so they are closed. %s",
			text(e.Application), text(e.Details["otherApplication"]), at(e.Timestamp), e.Seq, text(strings.TrimSuffix(whoseName(e), ".")))}
		if len(l.what) == 0 {
			said = append(said, "The events don't say what was approved")
		} else {
			said = append(said, "This isn't approved any more: "+text(strings.Join(l.what, "; ")))
		}
		switch over := l.over; {
		case len(l.what) == 0:
		case over == nil:
			said = append(said, "Nobody has approved it for this one since then")
		case over.Action == actionInForce:
			who, _ := s.approversOf(over)
			said = append(said, fmt.Sprintf("%s approved it for this one with request %s at %s (event %d)", who, text(over.Details[ofRequest]), at(over.Timestamp), over.Seq))
		case over.Action == actionOtherReplaced:
			said = append(said, fmt.Sprintf("Nobody approved it for this one before yet another one had its name (event %d)", over.Seq))
		case isEnd(over.Action):
			said = append(said, "Nobody approved it for this one before the application "+text(over.Application)+" was deleted "+by(over))
		default:
			said = append(said, "Nobody approved it for this one before it was taken out "+by(over))
		}
		items = append(items, strings.Join(said, ". "))
	}
	if len(items) > 0 {
		s.line("Links that closed because another application has the name of the one that they were approved for:\n")
		s.list(items)
	}
}

// whoseName says which application has the name of the one that a link was approved for, and who made it.
func whoseName(e *audit.Record) string {
	if reason := e.Details["reason"]; reason != "" {
		return reason
	}
	return fmt.Sprintf("The application %s isn't the one that a link was approved for. This one was made by %s.", e.Details["otherApplication"], e.Details["writtenBy"])
}
