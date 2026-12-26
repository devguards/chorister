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
	"maps"
	"slices"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
)

// Whoever may write the status of a promotion request can put an approval there that
// nobody gave. The audit log can't be changed without a trace, so the two are compared.

// justNow is how long before the collection something can have happened that is in the
// request and not yet in the log, or the other way round: they are read one after the other.
const justNow = 5 * time.Minute

// remark is something about the bundle in words, not yet safe for Markdown.
type remark struct{ title, detail string }

// decisions is what the comparison of the requests with the log found.
type decisions struct {
	wrong, unknown []remark
	// events are those about the decisions, by decisionKey.
	events map[string]*audit.Record
	// unproven are the requests that are as the log says only by events from before a gap.
	unproven []claim
	// differ says where one says something else than such an event. Somebody can have written that so, and then nothing is wrong with the request.
	differ []claim
}

// claim is something that nothing speaks against, because of an event from before a gap in the log. chorister can have written that, or
// whoever could take a line out. In a log that lost a line it is true, so it is no accusation. But somebody has to look, so the summary names it.
type claim struct {
	what string
	seq  uint64 // the last event that says so
}

// claims joins them, what stands right before the gap first: what somebody wrote has to be there.
func claims(all []claim) string {
	const most = 10
	slices.SortStableFunc(all, func(a, b claim) int { return cmp.Compare(b.seq, a.seq) })
	said := make([]string, 0, most+1)
	for _, c := range all[:min(len(all), most)] {
		said = append(said, c.what)
	}
	if more := len(all) - most; more > 0 {
		said = append(said, fmt.Sprintf("and %d more, which the table there has as %q", more, notProven))
	}
	return strings.Join(said, "; ") + ". Lines after these events are missing in the log or were changed. So chorister may have written them, or whoever could take a line out. Ask the people themselves"
}

func (r remark) String() string { return r.title + ": " + r.detail }

func (r remark) markdown() string { return "**" + r.title + "**: " + text(r.detail) }

// event names the event about a decision, if there is one.
func (d *decisions) event(p *choristerv1alpha1.ChoPromotionRequest, action, who string) string {
	if e := d.events[decisionKey(p, action, who)]; e != nil {
		return fmt.Sprintf(" (event %s)", numberOf(e))
	}
	return ""
}

func decisionKey(p *choristerv1alpha1.ChoPromotionRequest, action, who string) string {
	return strings.Join([]string{p.Namespace, p.Name, action, who}, "\x00")
}

const (
	requested = "PromotionRequested"
	approved  = "PromotionApprovalGiven"
	ended     = "PromotionApprovalEnded" // the approver lost the role
	rejected  = "PromotionRejected"
	deleted   = "PromotionDeleted"
	completed = "PromotionCompleted"
)

// phaseEvents are written when a request gets into the phase in their name.
var phaseEvents = map[string]string{
	"PromotionApproved": choristerv1alpha1.PromotionApproved, "PromotionExecuting": choristerv1alpha1.PromotionExecuting,
	completed: choristerv1alpha1.PromotionCompleted, "PromotionFailed": choristerv1alpha1.PromotionFailed,
	rejected: choristerv1alpha1.PromotionRejected, "PromotionReplaced": choristerv1alpha1.PromotionReplaced,
}

func (s *summary) decisions() *decisions {
	d := &decisions{events: map[string]*audit.Record{}}
	if s.c.promotions == nil {
		return d
	}
	if s.c.log == nil {
		if len(s.c.promotions) > 0 {
			d.unknown = append(d.unknown, remark{"Approvals were not compared with the audit log", "the log is missing"})
		}
		return d
	}

	// By request: its events since it was made. An older one can have had the same name.
	events, gone := map[string][]audit.Record{}, map[string]uint64{}
	for _, e := range s.c.log.Records() {
		if kind, name, _ := strings.Cut(e.Resource, "/"); kind == "ChoPromotionRequest" && e.Application == s.m.Application && e.Seq > 0 {
			key := e.Namespace + "/" + name
			events[key] = append(events[key], e)
			switch {
			case e.Action == deleted && e.Unproven && !e.Unsure:
				gone[key] = e.Seq // Whoever took a line out can have written it.
			case e.Action == deleted && !e.Unsure:
				delete(events, key)
				delete(gone, key)
			case e.Action == requested && !e.Unsure && gone[key] > 0:
				events[key] = []audit.Record{e} // the next one with this name
				delete(gone, key)
			}
		}
	}
	from := s.logFrom()
	var older []string
	for i := range s.c.promotions {
		p := &s.c.promotions[i]
		key := p.Namespace + "/" + p.Name
		c := &comparison{decisions: d, s: s, log: s.c.log, p: p, events: events[key], from: from, collected: s.m.CollectedAt}
		c.compare()
		if len(c.leans) > 0 {
			d.unproven = append(d.unproven, claim{fmt.Sprintf("request %s for domain %s: %s", p.Name, p.Spec.Domain, strings.Join(c.leans, ", ")), c.last})
		}
		if c.older {
			older = append(older, p.Name)
		}
		delete(events, key)
	}
	if len(older) > 0 {
		text := fmt.Sprintf("the log begins at %s. Whether somebody really asked for or approved these then is not shown: %s", at(from), strings.Join(older, ", "))
		if head := s.c.log.Head; head != nil && head.Began.Before(from) {
			text += ". A bundle over a longer period may show it"
		}
		d.unknown = append(d.unknown, remark{"Requests from before the audit log of this bundle were not compared with it", text})
	}
	if len(d.unproven) > 0 {
		d.unknown = append(d.unknown, remark{"Whether people decided about requests as the audit log says", claims(d.unproven)})
	}
	if len(d.differ) > 0 {
		d.unknown = append(d.unknown, remark{"Whether a request says something else than the audit log", claims(d.differ)})
	}
	for _, key := range slices.Sorted(maps.Keys(events)) {
		first, sure := events[key][0], true
		if at := slices.IndexFunc(events[key], func(e audit.Record) bool { return !e.Unsure }); at >= 0 {
			first = events[key][at]
		} else {
			sure = false
		}
		name := first.Resource[strings.Index(first.Resource, "/")+1:]
		if s.m.CollectedAt.Sub(first.Timestamp) < justNow {
			d.unknown = append(d.unknown, remark{"A request for production is in the audit log only",
				fmt.Sprintf("request %s for domain %s was made while this was collected, see event %d", name, first.Domain, first.Seq)})
			continue
		}
		said := fmt.Sprintf("request %s for domain %s is in the audit log, see event %d, but not in the cluster", name, first.Domain, first.Seq)
		if !sure { // Then there may never have been one.
			d.unknown = append(d.unknown, remark{"Whether there was a request for production", said + ". Nothing shows whether chorister wrote that event or somebody else"})
			continue
		}
		if seq := gone[key]; seq > 0 {
			said += fmt.Sprintf(". Event %d says who deleted it, but a line after that one is missing in the log or was changed, so nothing shows that chorister wrote it", seq)
		}
		d.wrong = append(d.wrong, remark{"A request for production is gone, and nothing says who deleted it", said})
	}
	return d
}

// logFrom is the time since when every event has to be in the log.
func (s *summary) logFrom() time.Time {
	log := s.c.log
	from := log.From
	if log.Head == nil {
		return log.Read // Verify says that there is no log.
	}
	if log.Head.Began.After(from) {
		from = log.Head.Began
	}
	expired := slices.ContainsFunc(log.Verify().Problems, func(p audit.ChainProblem) bool { return p.Kind == audit.KindExpired })
	if log.Head.StdoutOnly == 0 && !expired {
		return from
	}
	// The first events are missing for a reason that is known, see unrecorded and Verify.
	first := log.Read
	for _, e := range log.Records() {
		if e.Seq > log.Head.StdoutOnly && !e.Unsure {
			if e.Timestamp.Before(first) {
				first = e.Timestamp
			}
			if !e.Unproven { // Whoever took a line out can have written those before with a later time.
				break
			}
		}
	}
	if first.After(from) {
		return first
	}
	return from
}

// comparison is about one request.
type comparison struct {
	*decisions
	s               *summary
	log             *audit.Excerpt
	p               *choristerv1alpha1.ChoPromotionRequest
	events          []audit.Record
	from, collected time.Time
	older           bool // something about it is from before the log
	// leans says what only events from before a gap show, and last is the last of those.
	leans []string
	last  uint64
}

// lean remembers what an event says if that is from before a gap.
func (c *comparison) lean(e *audit.Record, format string, args ...any) {
	if e.Unproven {
		c.leans, c.last = append(c.leans, fmt.Sprintf(format, args...)+fmt.Sprintf(" (event %d)", e.Seq)), max(c.last, e.Seq)
	}
}

// about names the request in front of what there is to say about it.
func (c *comparison) about(format string, args ...any) string {
	return fmt.Sprintf("request %s for domain %s ", c.p.Name, c.p.Spec.Domain) + fmt.Sprintf(format, args...)
}

func (c *comparison) justNow(t time.Time) bool { return c.collected.Sub(t).Abs() < justNow }

// missing is about something that the request says and the log doesn't. The time in the
// request can be made up, but not to before the API server created the request. lost says which lines are missing where the event could be.
func (c *comparison) missing(t time.Time, what, lost string) {
	if created := c.p.CreationTimestamp.Time; t.Before(created) {
		t = created
	}
	switch {
	case t.Before(c.from):
		c.older = true
	case c.mayWait() && c.justNow(t):
		c.unknown = append(c.unknown, remark{"The audit log doesn't have this yet", c.about("%s. That was only just before this was collected, so chorister may not have written the event yet. Collect again to know", what)})
	case lost != "":
		c.unknown = append(c.unknown, remark{"The audit log can't confirm what a request says", c.about("%s, but there is no event about it. But %s, and can have said it", what, lost)})
	default:
		why := "chorister writes one for everything that people do to a request, so this may not have come through chorister"
		if off := offAt(c.log, t); off != "" {
			why = off
		}
		if added := slices.DeleteFunc(slices.Clone(c.events), func(e audit.Record) bool { return !e.Unsure }); len(added) > 0 {
			why += fmt.Sprintf(". Event %d doesn't count: nothing shows whether chorister wrote it or somebody else", added[0].Seq)
		}
		c.wrong = append(c.wrong, remark{"The audit log knows nothing of this", c.about("%s, but there is no event about it. %s", what, why)})
	}
}

// mayWait says whether the controller may not have seen what people did last. It goes on
// with a request only when that is in the log.
func (c *comparison) mayWait() bool {
	switch c.p.Status.Phase {
	case "", choristerv1alpha1.PromotionPending, choristerv1alpha1.PromotionRejected:
		return true
	}
	return c.p.Status.Audited != nil && len(c.p.Status.Audited.Pending) > 0
}

// find returns the last event with this action by this person, and remembers its number.
func (c *comparison) find(action, who string) *audit.Record {
	for i, e := range slices.Backward(c.events) {
		if e.Action == action && !e.Unsure && asLogged(e.Actor) == asLogged(who) {
			c.decisions.events[decisionKey(c.p, action, who)] = &c.events[i]
			return &c.events[i]
		}
	}
	return nil
}

// same reports a difference between the request and an event. Both sides are names and
// values that people know from the summary.
func (c *comparison) same(e *audit.Record, what, inRequest, inEvent string) {
	if notWhole(e) != "" {
		return // What it lacks can be in a line that is gone, see compareContent.
	}
	if inRequest = asLogged(inRequest); inRequest != asLogged(inEvent) {
		c.not(e, "A request says something else than the audit log", c.about("has %s %q, and event %d has %q", what, inRequest, e.Seq, inEvent))
	}
}

// not says what is wrong with the request because of an event. One from before a gap accuses nobody.
func (c *comparison) not(e *audit.Record, title, detail string) {
	if e.Unproven {
		c.differ = append(c.differ, claim{detail, e.Seq})
		return
	}
	c.wrong = append(c.wrong, remark{title, detail})
}

// asLogged is how a text is in the log, which has no secrets.
func asLogged(value string) string {
	return audit.AsLogged(audit.Event{Details: map[string]string{"": value}}).Details[""]
}

func (c *comparison) compare() {
	p := c.p
	e := c.find(requested, p.Spec.RequestedBy)
	if e == nil {
		if e = c.find(requested, choristerv1alpha1.UnknownEditor); e != nil {
			c.not(e, "Nobody knows who asked for this", c.about("names %s, but chorister didn't see who made it, see event %d. So nobody could approve it", p.Spec.RequestedBy, e.Seq))
		}
	}
	if e == nil {
		c.missing(p.CreationTimestamp.Time, "says that "+p.Spec.RequestedBy+" asked for it", c.s.lacksAt(p.CreationTimestamp.Time))
	} else {
		c.lean(e, "%s asked for it", e.Actor)
		c.same(e, "the domain", p.Spec.Domain, e.Domain)
		c.same(e, "the sandbox", p.Spec.Sandbox, e.Details["sandbox"])
	}
	for _, a := range p.Status.Approvals {
		if approval.OfLater(p, a) {
			c.unknown = append(c.unknown, remark{"A request has an approval of a later version of chorister", c.about("has an approval in the name of %s that names a later version than this one, or somebody wrote that number. "+
				"It didn't count, and the audit log doesn't have it", a.Approver)})
			continue
		}
		if e := c.find(approved, a.Approver); e == nil {
			c.missing(a.ApprovedAt.Time, fmt.Sprintf("says that %s (%s) approved it at %s", a.Approver, a.Role, when(&a.ApprovedAt)), c.s.lacksAt(a.ApprovedAt.Time))
		} else {
			c.lean(e, "%s approved it", e.Actor)
			c.same(e, "the role of "+a.Approver, a.Role, e.Details["role"])
			c.same(e, "the time of the approval", a.ApprovedAt.UTC().Format(time.RFC3339), e.Details["approvedAt"])
		}
	}
	if r := p.Status.Rejection; r != nil && approval.RejectionOfLater(p) {
		c.unknown = append(c.unknown, remark{"A request has a rejection of a later version of chorister", c.about("has a rejection in the name of %s that names a later version than this one, or somebody wrote that number. "+
			"The audit log doesn't have it", r.RejectedBy)})
	} else if r != nil {
		if e := c.find(rejected, r.RejectedBy); e == nil {
			c.missing(r.RejectedAt.Time, fmt.Sprintf("says that %s rejected it at %s", r.RejectedBy, when(&r.RejectedAt)), c.s.lacksAt(r.RejectedAt.Time))
		} else {
			c.lean(e, "%s rejected it", e.Actor)
			c.same(e, "the role of "+r.RejectedBy, r.Role, e.Details["role"])
		}
	}
	c.compareContent()
	c.compareLog()
}

// compareContent compares what each event says that the request is about.
func (c *comparison) compareContent() {
	content := c.p.Status.Content
	if content == nil {
		content = &choristerv1alpha1.PromotionContent{}
	}
	says, differs := content.Details(), false
	for i := range c.events {
		e := &c.events[i]
		if missing := cmp.Or(e.Details[audit.DetailLinesMissing], e.Details[audit.DetailOmitted]); missing != "" {
			c.unknown = append(c.unknown, remark{"An event isn't whole", c.about("is in event %d, but %s", e.Seq, missing)})
			continue
		}
		if e.Details["contentHash"] == "" {
			continue // Before the controller had looked into the sandbox, or a rejection.
		}
		if e.Unproven && differs {
			continue // It is the same for the others from before the gap.
		}
		before, doubts := len(c.wrong), len(c.differ)
		c.same(e, "the checksum", content.Hash, e.Details["contentHash"])
		c.same(e, "the images and components", says["resources"], e.Details["resources"])
		c.same(e, "as the backups that databases begin with", says["restores"], e.Details["restores"])
		c.same(e, "as what it changes", says["changes"], e.Details["changes"])
		c.same(e, "as what it archives", says["archives"], e.Details["archives"])
		c.same(e, "as what it removes", says["removes"], e.Details["removes"])
		c.same(e, "as the volume claims that it leaves behind", says["leaves"], e.Details["leaves"])
		c.same(e, "as the data that is there already", says["startsWith"], e.Details["startsWith"])
		c.same(e, "as what approvers were warned of", says["warnings"], e.Details["warnings"])
		if editors := e.Details[choristerv1alpha1.EditorsDetail]; editors != "" {
			c.same(e, "as those who changed the sandbox", says[choristerv1alpha1.EditorsDetail], editors)
		}
		if len(c.wrong) > before {
			return // It is the same for the other events.
		}
		differs = len(c.differ) > doubts
	}
}

// compareLog looks for what the log says and the request doesn't.
func (c *comparison) compareLog() {
	report := func(e *audit.Record, what string) {
		detail := c.about("doesn't show that %s, see event %d", what, e.Seq)
		if c.justNow(e.Timestamp) {
			c.unknown = append(c.unknown, remark{"A request changed while this was collected", detail})
		} else {
			c.not(e, "A request says something else than the audit log", detail)
		}
	}
	var last *audit.Record
	for i := range c.events {
		e := &c.events[i]
		isAbout := func(a choristerv1alpha1.PromotionApproval) bool { return asLogged(a.Approver) == asLogged(e.Actor) }
		endedLater := func(later audit.Record) bool {
			// What is gone from an event can say anything, and compareContent says that. What is there counts.
			same := func(said, of string, broken bool) bool { return said == of || broken && (said == "" || of == "") }
			broken := notWhole(&later) != "" || notWhole(e) != ""
			return later.Action == ended && !later.Unsure && same(later.Details["named"], asLogged(e.Actor), notWhole(&later) != "") && same(later.Details["approvedAt"], e.Details["approvedAt"], broken)
		}
		if e.Unsure {
			continue // Anybody can have added it.
		}
		if e.Action == approved && !slices.ContainsFunc(c.p.Status.Approvals, isAbout) {
			if end := slices.IndexFunc(c.events[i:], endedLater); end < 0 {
				report(e, e.Actor+" approved it")
			} else {
				c.lean(&c.events[i+end], "the approval by %s ended", e.Actor)
			}
		}
		if phaseEvents[e.Action] != "" {
			last = e
		}
	}
	phase := c.p.Status.Phase
	switch {
	case last != nil && phaseEvents[last.Action] != phase:
		report(last, "it got to the state "+phaseEvents[last.Action])
	case last != nil && last.Action != rejected: // see Rejection
		c.lean(last, "it got to the state %s", phase)
	case last == nil && phase != "" && phase != choristerv1alpha1.PromotionPending && phase != choristerv1alpha1.PromotionRejected: // see Rejection
		// Nobody knows when it got there, only that it was after all that the log has about it.
		after, lost := uint64(0), c.s.lacksAt(c.p.CreationTimestamp.Time)
		if n := len(c.events); n > 0 {
			after = c.events[n-1].Seq
		}
		c.missing(c.p.CreationTimestamp.Time, "has the state "+phase, cmp.Or(c.s.lacks(after, 0), lost))
	}
}
