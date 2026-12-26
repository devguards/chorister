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
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/opening"
)

// What an approval is worth: what chorister remarked about whoever gave it, and since when it counts no more.

// sayRemarks says at the top how many approvals have a remark about the approver.
func (s *summary) sayRemarks() {
	given, remarked := 0, 0
	for _, e := range s.events() {
		if e.Seq > 0 && e.Action == actionOpeningApproved {
			given++
			if e.Details["remarks"] != "" {
				remarked++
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
	s.line("Approvals of what the application opens, given in the period: %s.\n", said)
}

// remarkOn returns what chorister remarked about the approver in e. That names a membership and who wrote it, which is
// nothing for the readers of the evidence of another application.
func (s *summary) remarkOn(e *audit.Record) string {
	if e.Application != s.m.Application {
		return fmt.Sprintf("in the evidence of application %s, event %d", e.Application, e.Seq)
	}
	return e.Details["remarks"]
}

// approversOf names those who approved what came into force with e, each with what chorister remarked
// about them when they did. rest is what else it remarked about the request. Remarks about the approvers of another
// application stay in its own evidence, see remarkOn.
func (s *summary) approversOf(e *audit.Record) (who, rest string) {
	who, rest = ", "+e.Details["approvedBy"]+", ", e.Details["remarks"]
	var broken []*audit.Record
	if notWhole(e) != "" {
		broken = append(broken, e)
	}
	records := append(s.c.log.EarlierRecords(), s.c.log.Records()...)
	// One that anybody can have added says nothing if there is one from chorister.
	isAbout := func(a *audit.Record) bool {
		return a.Seq > 0 && a.Seq <= e.Seq && a.Action == actionOpeningApproved && a.Application == e.Application && a.Details[ofRequest] == e.Details[ofRequest]
	}
	added := func(a *audit.Record) bool {
		return a.Unsure && slices.ContainsFunc(records, func(b audit.Record) bool { return !b.Unsure && isAbout(&b) && b.Actor == a.Actor })
	}
	for _, a := range records {
		remark := a.Details["remarks"]
		if !isAbout(&a) || added(&a) {
			continue
		}
		if notWhole(&a) != "" {
			broken = append(broken, &a)
		}
		if remark == "" {
			continue
		}
		who = strings.Replace(who, ", "+a.Actor+", ", ", "+a.Actor+" (remark: "+s.remarkOn(&a)+"), ", 1)
		if a.Application != s.m.Application {
			rest = "" // It can name the membership too, in other words if somebody changed it since.
		}
		rest = strings.Replace(rest, remark, "", 1)
	}
	who = strings.TrimSuffix(strings.TrimPrefix(who, ", "), ", ")
	if len(broken) > 0 {
		who = fmt.Sprintf("%s (nothing shows it: %s)", cmp.Or(who, "somebody"), arentWhole(broken))
	}
	return text(who), text(strings.Join(strings.Fields(rest), " "))
}

// lapse is about approvals that count no more since an event: those of links with an application that isn't the
// same any more, or after a refusal all of them.
type lapse struct {
	since *audit.Record
	// what waits for approval because of it, as requests say it. After a refusal that are the rules only.
	what []string
	// over is the event after which none of it waits, or it waits because of something that happened later.
	over *audit.Record
}

// easier returns the rules of what d declares that aren't in force, because they are easier than those that are.
func (d *declaration) easier() []choristerv1alpha1.Opening {
	rules := d.DeepCopy()
	rules.Spec.Links, rules.Spec.Policy.Network = nil, nil
	for i := range rules.Spec.Domains {
		rules.Spec.Domains[i].Consumes, rules.Spec.Domains[i].Supplies = nil, nil
	}
	_, missing := opening.Within(rules, d.approved)
	return missing
}

// lapses plays events, the oldest first, and returns when approvals ended that count for application.
func lapses(events []audit.Record, application string) (all []*lapse) {
	apps, where := map[string]*declaration{}, homes{}
	for i := range events {
		e := &events[i]
		if e.Seq == 0 || e.Unsure || !where.about(e, e.Application) || !slices.Contains(declaring, e.Action) && !isEnd(e.Action) {
			continue
		}
		app := apps[e.Application]
		var before, now, eased, easier []choristerv1alpha1.Opening
		if app != nil {
			_, before = app.inForce()
			eased = app.easier()
		}
		if app, _ = app.play(e); app != nil {
			_, now = app.inForce()
			easier = app.easier()
		}
		apps[e.Application] = app
		for _, l := range all {
			if l.over != nil || l.since.Application != e.Application {
				continue
			}
			again := e.Action == l.since.Action && e.Details["otherApplication"] == l.since.Details["otherApplication"]
			if l.since.Action == actionInForceRefused { // Taking out what is easier doesn't end the rules that hold.
				if again || isEnd(e.Action) || e.Action == actionInForceAgain || e.Action == actionInForce && len(eased) > 0 {
					l.over = e
				} else {
					l.what = nil
					for _, o := range easier {
						l.what = append(l.what, o.Text)
					}
				}
			} else if again || !slices.ContainsFunc(now, func(o choristerv1alpha1.Opening) bool { return slices.Contains(l.what, o.Text) }) {
				l.over = e
			}
		}
		l := &lapse{since: e}
		switch {
		case e.Action == actionInForceRefused && e.Application == application:
			for _, o := range easier {
				l.what = append(l.what, o.Text)
			}
		case e.Action == actionOtherReplaced && (e.Application == application || e.Details["otherApplication"] == application):
			for _, o := range now {
				if !slices.Contains(before, o) {
					l.what = append(l.what, o.Text)
				}
			}
		default:
			continue
		}
		all = append(all, l)
	}
	return all
}

// lapsesBefore returns the events in log.Earlier since when approvals counted no more when the period began.
func lapsesBefore(log *audit.Excerpt, application string) (needed []uint64) {
	for _, l := range lapses(append(log.EarlierRecords(), log.Records()...), application) {
		if l.over == nil || !l.over.Timestamp.Before(log.From) {
			needed = append(needed, l.since.Seq)
		}
	}
	return needed
}

// rulesText says which rules are in content, and whether these are the strictest ones there are.
func rulesText(c opening.Content) (said string, strictest bool) {
	rules := c.Policy.Promotion
	parts := []string{fmt.Sprintf("%s for each domain, by somebody with one of these roles: %s", number(max(rules.RequiredApprovers, 1), "approval", "approvals"), strings.Join(rules.AllowedRoles, ", "))}
	if rules.RequireSecurityScan {
		parts = append(parts, "a scan before each promotion")
	}
	if c.Policy.Compliance != "" {
		parts = append(parts, "compliance "+c.Policy.Compliance)
	}
	strictest = rules.RequiredApprovers > 1 && slices.Equal(rules.AllowedRoles, []string{"org-admin"}) && rules.RequireSecurityScan && c.Policy.Compliance == "regulated"
	var restricted []string
	for _, d := range c.Domains {
		if d.Sensitivity == "restricted" {
			restricted = append(restricted, d.Name)
		}
	}
	if len(restricted) > 0 {
		parts = append(parts, "restricted: "+strings.Join(restricted, ", "))
	}
	return strings.Join(parts, "; "), strictest && len(restricted) == len(c.Domains)
}

// sayRefused says which rules held after chorister refused what was said to be approved, and who approved easier ones.
func (s *summary) sayRefused(first uint64) {
	var items []string
	for _, l := range lapses(s.linkEvents(), s.m.Application) {
		e := l.since
		if e.Action != actionInForceRefused || e.Seq < first || l.over != nil && s.before(l.over) {
			continue
		}
		said := fmt.Sprintf("In application %s, nothing trustworthy said any more at %s (event %d) what was approved. chorister closed all of its ways then, and ",
			text(e.Application), at(e.Timestamp), e.Seq)
		held := "hold since then"
		if l.over != nil {
			held = "held from then on"
		}
		if rules, err := opening.Parse(e.Details["inForce"]); err != nil {
			said += "the event doesn't show which rules " + held
		} else if rules, strictest := rulesText(rules); strictest {
			said += "the strictest rules " + held + ": " + text(rules)
		} else {
			said += "these rules " + held + ": " + text(rules)
		}
		what := text(strings.Join(l.what, "; "))
		switch over := l.over; {
		case over == nil && what == "":
			said += ". Nobody has approved easier ones since then, and the application asks for none"
		case over == nil:
			said += ". Nobody has approved easier ones since then. These wait for approval: " + what
		case over.Action == actionInForce:
			who, _ := s.approversOf(over)
			said += fmt.Sprintf(". They held until %s (event %d). Then %s had approved easier ones with request %s", at(over.Timestamp), over.Seq, who, text(over.Details[ofRequest]))
			if rules := over.Details["rules"]; rules != "" {
				said += `, by the rules "` + text(rules) + `"`
			}
			said += ": " + what
		case over.Action == actionInForceAgain:
			said += fmt.Sprintf(". They held until %s (event %d). Then what was approved before counted again, because %s", at(over.Timestamp), over.Seq, text(over.Details["reason"]))
		case isEnd(over.Action):
			said += ". They held until the application was deleted " + by(over)
		default:
			said += fmt.Sprintf(". They held until %s (event %d), when it happened again", at(over.Timestamp), over.Seq)
		}
		if why := s.whyRefused(e); why != "" {
			said += ". " + why
		}
		items = append(items, said)
	}
	if len(items) > 0 {
		s.line("**When what was approved counted no more**: chorister keeps in the status of the application what was approved, under a seal that only chorister can make. " +
			"If no seal fits, nobody can rely on it: somebody changed it or took it out, or the key for the seals was lost, or a new version of chorister seals more than the old one did, or an older one was installed again. " +
			"chorister then closes all links and asks for the approval of everything again.\n")
		s.list(items)
	}
}

var keyMade = regexp.MustCompile(`the key for the seals was lost\. The key was new then, made at (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC`)

// updateNoted is how long after its start a new version may need to note that it is one: it looks at applications first.
const updateNoted = 5 * time.Minute

// whyRefused says what the log knows about the reason why no seal fitted at e, which is about an application. chorister
// itself only knows that a new key can be the reason, or a new version.
func (s *summary) whyRefused(e *audit.Record) string {
	var sealed, updated *audit.Record
	records := append(s.c.log.EarlierRecords(), s.c.log.Records()...)
	for i := range records {
		a := &records[i]
		switch {
		case a.Seq == 0 || a.Unsure || a.Seq == e.Seq || a.Timestamp.After(e.Timestamp.Add(updateNoted)):
		case strings.HasPrefix(a.Details["reason"], "this is another version of chorister"):
			updated = a
		case a.Seq > e.Seq:
		case a.Application == e.Application && (a.Action == actionInForce || a.Action == actionInForceRefused):
			sealed, updated = a, nil
		}
	}
	if sealed == nil {
		return ""
	}
	key := keyMade.FindStringSubmatch(e.Details["reason"])
	lost := false
	if key != nil {
		made, err := time.Parse(time.DateTime, key[1])
		lost = err != nil || !sealed.Timestamp.After(made)
	}
	switch {
	case updated != nil:
		return fmt.Sprintf("chorister noted at %s (event %d) that it is another version, which can be the reason. Then it was the same for every application", at(updated.Timestamp), updated.Seq)
	case key != nil && !lost:
		return fmt.Sprintf("A lost key isn't the reason here: chorister sealed what was approved with the new key already, at %s (event %d). That leaves somebody who changed that or took it out, or who changed the application while the webhooks were off, or a new version of chorister", at(sealed.Timestamp), sealed.Seq)
	}
	return ""
}

// sayReplaced lists the links that closed because another application has the name of the one they were approved for.
func (s *summary) sayReplaced(first uint64) {
	var items []string
	for _, l := range lapses(s.linkEvents(), s.m.Application) {
		e := l.since
		if e.Action != actionOtherReplaced || e.Seq < first || l.over != nil && s.before(l.over) {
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
	return fmt.Sprintf("The application %s isn't the one that a link was approved for. This one was made or changed by %s.", e.Details["otherApplication"], e.Details["writtenBy"])
}
