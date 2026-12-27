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
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Those who ask for a promotion and approve it need not be those who wrote what it copies. The
// audit log has who changed something in the sandbox, so this puts the two together. It goes
// by the log alone: the sandbox may be gone.

// author is somebody who changed what a request copies.
type author struct {
	name    string
	changes []string
	events  []uint64
	loose   bool // only events from before a gap say so
}

// last is the number of the last change.
func (w *author) last() uint64 { return slices.Max(w.events) }

// authorship is who made the content of a request what it is.
type authorship struct {
	request *loggedRequest
	authors []author
	// before is set if some of it can be from before the log, and unsaid is what the
	// log has no beginning of.
	before bool
	unsaid []string
	// ended is set if the sandbox had been deleted by then, and there was no new one.
	ended bool
	// broken are the events it rests on that aren't whole.
	broken []*audit.Record
	// lacks says which lines are missing between the beginning of the content and the request. One can say who else changed it.
	lacks string
	// by says which events this goes by.
	by reading
	// perhaps is the same by other readings, which nothing shows to be right or wrong. These have only the names of the authors.
	perhaps []*authorship
}

// reading says which events count. Somebody who can write into the log can add events to it, and one who can also take out a
// line can write other ones below that gap. What such an event says must not make anything better than it is by the others.
type reading int

const (
	// bySure leaves out the events that anybody can have added. An accusation goes by this one.
	bySure reading = iota
	// byAll has those too.
	byAll
	// byProven is bySure, but what makes something better counts only if the end of the log leads to it: that a sandbox was
	// new, that a promotion was complete, that an approval ended, that somebody else approved.
	byProven
)

func (by reading) counts(e *audit.Record) bool { return by == byAll || !e.Unsure }

// excuses says the same about an event that makes something better.
func (by reading) excuses(e *audit.Record) bool {
	return by.counts(e) && (by != byProven || !e.Unproven)
}

var componentVerbs = map[string]string{
	"SandboxComponentCreated": "made", "SandboxComponentChanged": "changed", "SandboxComponentDeleted": "deleted",
	"NetworkCreated": "made", "NetworkChanged": "changed", "NetworkEdited": "changed", "NetworkDeleted": "deleted",
}

// authorships returns that for each request the log has the beginning of, the oldest first.
func (s *summary) authorships() []*authorship {
	if s.made == nil {
		s.made = s.findAuthors()
	}
	return s.made
}

func (s *summary) findAuthors() []*authorship {
	all := []*authorship{}
	requests := s.requests()
	copies := func(r *loggedRequest) bool {
		return r.asked != nil && (r.asked.Details["sandbox"] != "" || notWhole(r.asked) != "")
	}
	of, followed := map[*loggedRequest]*authorship{}, map[*loggedRequest]bool{} // by one that may be the same
	for _, r := range requests {
		followed[r.older] = true
		if !copies(r) {
			continue
		}
		by, others := bySure, []reading{byAll, byProven}
		if r.asked.Unsure {
			by, others = byAll, nil
		}
		a := s.authorsOf(r, by)
		for _, other := range others {
			a.perhaps = append(a.perhaps, s.namesOf(r, other))
		}
		of[r], all = a, append(all, a)
	}
	for _, r := range requests {
		if r.older == nil || followed[r] {
			continue
		}
		last := r
		for last != nil && of[last] == nil {
			last = last.older
		}
		for _, one := range r.asOne() {
			if last != nil && copies(one) {
				of[last].perhaps = append(of[last].perhaps, s.namesOf(one, byProven))
			}
		}
	}
	return all
}

// has tells whether what the event says was done by the time chorister read the sandbox for
// the request. The log had everything that the request copies before the request itself. What
// came later can be before the request in the log too, if chorister couldn't write that at once.
func (r *loggedRequest) has(e *audit.Record) bool {
	readAt, err := time.Parse(time.RFC3339, r.asked.Details["readAt"])
	return e.Seq < r.asked.Seq && (err != nil || !e.Timestamp.After(readAt))
}

func isSandboxEnd(e *audit.Record) bool {
	return e.Action == "SandboxDestroyed" || e.Action == "SandboxAutoDestroyed"
}

// ofEarlierSandbox tells whether a change was in a sandbox that was there before the one that starts.
// What goes with a sandbox is in the log after its end, under the name of whoever cleans up.
func ofEarlierSandbox(e, start *audit.Record) bool {
	if e.Seq < start.Seq || isSandboxEnd(start) {
		return true
	}
	deletedAt, err := time.Parse(time.RFC3339, e.Details["deletedAt"])
	return err == nil && deletedAt.Before(start.Timestamp)
}

// authorsOf returns who changed what a request copies, by one reading of the log.
func (s *summary) authorsOf(r *loggedRequest, by reading) *authorship {
	last, start, begins := s.contentBegins(r, by)
	a := &authorship{request: r, by: by, before: last == nil && start == nil, ended: start != nil && isSandboxEnd(start), broken: s.brokenFor(r)}
	if begins > 0 {
		a.lacks = s.lacks(begins, r.asked.Seq)
	}
	made := map[string]bool{}
	for _, e := range s.basis().changesIn(s.sandboxOf(r)).since(start, last, r) {
		if !s.copied(e, start, last, r, by) {
			continue
		}
		verb := componentVerbs[e.Action]
		made[e.Resource] = made[e.Resource] || verb == "made"
		a.add(verb, e)
	}
	if last == nil || start != nil {
		for resource := range strings.SplitSeq(r.asked.Details["resources"], ", ") {
			name, _, _ := strings.Cut(resource, " ")
			if strings.HasPrefix(name, "Cho") && !made[name] {
				a.unsaid = append(a.unsaid, name)
			}
		}
	}
	return a
}

// namesOf returns only who changed what a request copies, for the readings in perhaps. By those the content can begin with the log,
// for every request after that. So this takes one change by each person, and doesn't go through all of them.
func (s *summary) namesOf(r *loggedRequest, by reading) *authorship {
	last, start, _ := s.contentBegins(r, by)
	a := &authorship{request: r, by: by}
	for name, changes := range s.basis().changesIn(s.sandboxOf(r)).by {
		if slices.ContainsFunc(changes.since(start, last, r), func(e *audit.Record) bool { return s.copied(e, start, last, r, by) }) {
			a.authors = append(a.authors, author{name: name})
		}
	}
	return a
}

// sandboxOf returns the namespace of the sandbox that a request copies.
func (s *summary) sandboxOf(r *loggedRequest) string {
	return ownership.SandboxNamespace(s.m.Application, r.asked.Domain, r.asked.Details["sandbox"])
}

// copied says whether a request copies what this event says that somebody did in the sandbox. start and last are where the content begins.
func (s *summary) copied(e, start *audit.Record, last, r *loggedRequest, by reading) bool {
	return by.counts(e) && r.has(e) && (last == nil || !last.has(e)) && (start == nil || !ofEarlierSandbox(e, start))
}

// add takes what an event says that somebody did.
func (a *authorship) add(verb string, e *audit.Record) {
	change := verb + " " + e.Resource
	if fields := e.Details["changedFields"]; fields != "" {
		change += " (" + fields + ")"
	}
	i := slices.IndexFunc(a.authors, func(w author) bool { return w.name == e.Actor })
	if i < 0 {
		i, a.authors = len(a.authors), append(a.authors, author{name: e.Actor, loose: true})
	}
	w := &a.authors[i]
	if !slices.Contains(w.changes, change) {
		w.changes = append(w.changes, change)
	}
	w.events, w.loose = append(w.events, e.Seq), w.loose && e.Unproven
}

// contentBegins returns where that begins what a request copies: the last request that was carried out before it, or the
// event that the sandbox starts with, or was gone with. Both can be nil, and both can be there. begins is the number of the later one, or 0.
func (s *summary) contentBegins(r *loggedRequest, by reading) (last *loggedRequest, start *audit.Record, begins uint64) {
	// It begins with the last request from this sandbox that was carried out before somebody asked
	// for this one, or with the sandbox: there can have been others of this name. One that was still open then doesn't count: this request
	// was for the same changes.
	last, begins = s.basis().lastDone(r, by)
	start, seq := s.basis().lastStart(r, last, by)
	return last, start, max(begins, seq)
}

// brokenFor returns the events that the content of a request rests on and that aren't whole.
func (s *summary) brokenFor(r *loggedRequest) (broken []*audit.Record) {
	domain, namespace := r.asked.Domain, s.sandboxOf(r)
	for _, e := range s.basis().broken {
		if r.has(e) && (e.Namespace == namespace || e.Resource == "ChoApplication/"+s.m.Application ||
			e.Domain == domain && (e.Action == actionSandboxCreated || isSandboxEnd(e))) {
			broken = append(broken, e)
		}
	}
	for i := range r.events {
		if notWhole(&r.events[i]) != "" {
			broken = append(broken, &r.events[i])
		}
	}
	return broken
}

// unknown says what the log doesn't have about who made the content, or nothing.
func (a *authorship) unknown() string {
	if len(a.broken) > 0 {
		return arentWhole(a.broken)
	}
	if len(a.unsaid) > 0 {
		return "the audit log of the period doesn't say who made " + strings.Join(a.unsaid, ", ")
	} else if a.before {
		return "earlier changes are not in the audit log of the period"
	} else if a.lacks != "" {
		return a.lacks + ", so somebody else can have changed something"
	}
	return ""
}

// cleared says that chorister wrote for sure that somebody who approved had changed nothing, and only events from before a gap say
// something else. Somebody can have written those to accuse them, so that is a doubt, see worse.
func (a *authorship) cleared(w author) bool {
	return a.by == bySure && w.loose && slices.ContainsFunc(a.request.events, func(e audit.Record) bool {
		return e.Action == approved && e.Actor == w.name && a.request.check(&e) == approverChecked
	})
}

// ownApprovers returns who approved the request and is also one of its authors, and who else
// approved it.
func (a *authorship) ownApprovers() (own, others []string) {
	var approvers []string
	for _, e := range a.request.events {
		isAuthor := func(name string) bool {
			return slices.ContainsFunc(a.authors, func(w author) bool { return w.name == name && !a.cleared(w) })
		}
		switch {
		case e.Action == approved && (isAuthor(e.Actor) && a.by.counts(&e) || a.by.excuses(&e)):
			approvers = append(approvers, e.Actor)
		case e.Action == ended && a.by.excuses(&e):
			approvers = slices.DeleteFunc(approvers, func(name string) bool { return name == e.Details["named"] })
		}
	}
	slices.Sort(approvers)
	for _, name := range slices.Compact(approvers) {
		if slices.ContainsFunc(a.authors, func(w author) bool { return w.name == name && !a.cleared(w) }) {
			own = append(own, name)
		} else {
			others = append(others, name)
		}
	}
	return own, others
}

// approversAt returns how many approvals the application needed at a time, or 0 if the log
// doesn't say.
func (s *summary) approversAt(t time.Time) int {
	rules, needed, declared, later := s.basis().rules, 0, 0, false
	some, none := s.basis().upTo(t)
	if some > 0 {
		needed, declared = rules[some-1].needed, rules[some-1].declared
	}
	for i := some; i < none; i++ {
		if r := &rules[i]; r.Timestamp.After(t) {
			later = later || r.Details["spec"] != ""
		} else {
			needed, declared = r.next(needed, declared)
		}
	}
	later = later || none < len(rules) && rules[none].spec
	if needed == 0 && !later && s.c.declared != nil {
		return opening.InForceUnverified(&s.c.declared.Application).Spec.Policy.Promotion.RequiredApprovers // as nobody changed it since
	}
	return needed
}

// approversIn returns how many approvals an event says that the application wants, if it says that.
func approversIn(e *audit.Record) (wanted int, ok bool) {
	type policy struct {
		Promotion struct {
			RequiredApprovers int `json:"requiredApprovers"`
		} `json:"promotion"`
	}
	var spec struct {
		Policy policy `json:"policy"`
	}
	if json.Unmarshal([]byte(e.Details["spec"]), &spec) == nil {
		return spec.Policy.Promotion.RequiredApprovers, true
	}
	var part policy
	if json.Unmarshal([]byte(e.Details["spec.policy"]), &part) == nil {
		return part.Promotion.RequiredApprovers, true
	}
	return 0, false
}

// unprovenRules returns how many approvals the application wanted by the events that stand before a gap, up to the last approval of the request.
// One of them can have been written by whoever could take a line out: with fewer, somebody's own approval would be enough, and with more,
// it would look as if the request had never got enough of them. So each of them is as good as the other.
func (s *summary) unprovenRules(r *loggedRequest) (wanted []int) {
	var last time.Time
	for _, e := range r.events {
		if e.Action == approved && !e.Unsure && e.Timestamp.After(last) {
			last = e.Timestamp
		}
	}
	for _, l := range s.basis().loose {
		if !l.Timestamp.After(last) && !slices.Contains(wanted, l.wanted) {
			wanted = append(wanted, l.wanted)
		}
	}
	return wanted
}

// worse returns another reading by which it is worse that somebody approved what they had changed, or nil. needed is how many
// approvals the request needed by that.
func (s *summary) worse(a *authorship, than ownVerdict) (worse *authorship, needed int) {
	for _, other := range append([]*authorship{a}, a.perhaps...) {
		counts, _ := s.judge(other)
		own, _ := other.ownApprovers()
		others := map[string]bool{} // and whether that is proven: somebody can have written the approvals of any of the rest
		for _, e := range other.request.events {
			if e.Action == approved && !e.Unsure && !slices.ContainsFunc(other.authors, func(w author) bool { return w.name == e.Actor }) {
				others[e.Actor] = others[e.Actor] || !e.Unproven
			}
		}
		proven := 0
		for _, sure := range others {
			if sure {
				proven++
			}
		}
		for _, n := range append([]int{counts}, s.unprovenRules(other.request)...) {
			for some := proven; some <= len(others); some++ {
				if verdict := verdictOf(len(own), some, n); verdict > than {
					worse, needed, than = other, n, verdict
				}
			}
		}
	}
	return worse, needed
}

// authorSection adds who changed what the requests copy.
func (s *summary) authorSection(about *aboutRequests) {
	all := s.authorships()
	for _, a := range all {
		var parts []string
		for _, w := range a.authors {
			parts = append(parts, fmt.Sprintf("%s %s (%s)", w.name, strings.Join(w.changes, ", "), eventNumbers(w.events)))
		}
		if a.ended {
			parts = append(parts, "the sandbox had been deleted already")
		} else if len(a.authors) == 0 && len(a.unsaid) == 0 && !a.before {
			parts = append(parts, "nobody changed anything")
		}
		if unknown := a.unknown(); unknown != "" {
			parts = append(parts, unknown)
		}
		own, others := a.ownApprovers()
		sure, open, why := s.sureOf(a, own)
		if len(sure) == 0 && len(open) > 0 {
			parts = append(parts, fmt.Sprintf("approved by %s, who may have changed it too: %s", strings.Join(open, ", "), why))
		} else if len(own) > 0 {
			rest := "nobody else"
			if len(others) > 0 {
				rest = number(len(others), "other", "others")
			}
			parts = append(parts, fmt.Sprintf("approved by %s, who changed it too, and by %s", strings.Join(own, ", "), rest))
		}
		about.add(nameIn(a.request.asked), text("Authors: "+strings.Join(parts, "; ")))
	}
	if len(all) > 0 {
		if slices.ContainsFunc(all, func(a *authorship) bool {
			return slices.ContainsFunc(a.authors, func(w author) bool { return w.name == edits.Controller })
		}) {
			s.line(ownAccountLine)
		}
		events := make([]uint64, 0, len(all))
		for _, a := range all {
			for _, w := range a.authors {
				events = append(events, w.events...)
			}
		}
		s.sayWebhooks(events)
	}
}

// sayWebhooks says which programs may have changed what the people of these events wrote. They
// stand there with the result, and it can be another than what they sent.
func (s *summary) sayWebhooks(events []uint64) {
	var names []string
	var with []uint64
	meant := map[uint64]bool{}
	for _, seq := range events {
		meant[seq] = true
	}
	for _, e := range s.history() {
		if webhooks := e.Details[edits.WebhooksDetail]; webhooks != "" && meant[e.Seq] {
			names, with = append(names, strings.Split(webhooks, ", ")...), append(with, e.Seq)
		}
	}
	if len(with) == 0 {
		return
	}
	slices.Sort(names)
	s.line("Other programs could change what these people wrote before it was stored, with these mutating webhooks or policies: %s (%s). "+
		"chorister can't tell whether they did, so what they changed has the name of the person here.\n", text(some(slices.Compact(names), 10)), eventNumbers(with))
}

// rulesSince returns the last event by which approversAt knows how many approvals it took at a time, or 0 if there is none.
func (s *summary) rulesSince(t time.Time) (seq uint64) {
	rules := s.basis().rules
	_, none := s.basis().upTo(t)
	for i := none - 1; i >= 0; i-- {
		if r := &rules[i]; !r.Timestamp.After(t) && (r.says || r.Action == actionInForce || r.Action == actionApplicationCreated) {
			return r.Seq
		}
	}
	return 0
}

// sureOf says which of those who approved a request and are among its authors did so for sure. If a line is missing after the last change
// of somebody and before the last approval, it can have said that this change went to production before, or that the sandbox was a new one.
// Then they are open, and why says which line it is.
func (s *summary) sureOf(a *authorship, own []string) (sure, open []string, why string) {
	_, last := s.judge(a)
	for _, w := range a.authors {
		if !slices.Contains(own, w.name) {
			continue
		}
		if lost := s.lacks(w.last(), last.Seq); lost != "" {
			open, why = append(open, w.name), lost
		} else {
			sure = append(sure, w.name)
		}
	}
	slices.Sort(sure)
	slices.Sort(open)
	return sure, open, why
}

// lostAbout says which people may have approved their own change in a request, if only lines that are missing could tell, or nothing.
func (s *summary) lostAbout(a *authorship, needed int, last *audit.Record) string {
	own, others := a.ownApprovers()
	until, r := uint64(0), a.request
	if r.began != nil && !r.began.Unsure {
		until = r.began.Seq
	}
	if len(own) == 0 {
		// It was carried out with fewer than it took. The one that is missing can be by any of those who changed it.
		if lost := s.lacks(r.asked.Seq, until); until > 0 && lost != "" && len(others) < max(1, needed) && len(a.authors) > 0 {
			names := make([]string, 0, len(a.authors))
			for _, w := range a.authors {
				names = append(names, w.name)
			}
			return fmt.Sprintf("%s changed it, and the log has only %s before it was carried out. %s, and can be about another one",
				some(names, 5), number(len(others), "approval", "approvals"), begin(lost))
		}
		return ""
	}
	_, open, lost := s.sureOf(a, own)
	switch rules := s.lacks(s.rulesSince(last.Timestamp), last.Seq); {
	case len(open) > 0:
		return fmt.Sprintf("%s changed the sandbox (event %d) and approved the request, but %s. It can have said that this change was in production before, or that the sandbox was a new one",
			some(open, 5), slices.Max(a.eventsOf(open)), lost)
	case rules != "" || needed == 0:
		return fmt.Sprintf("%s changed it and approved it, and so did %s. How many approvals it took isn't sure: %s", some(own, 5), number(len(others), "other", "others"),
			cmp.Or(rules, "the log doesn't say"))
	case len(own)+len(others) < needed && until > 0:
		if lost = s.lacks(r.asked.Seq, until); lost != "" {
			return fmt.Sprintf("%s changed it and approved it, and the log has %d of the %d approvals that it took. %s", some(own, 5), len(own)+len(others), needed, begin(lost))
		}
	}
	return ""
}

// eventsOf returns the changes by these people.
func (a *authorship) eventsOf(names []string) (events []uint64) {
	for _, w := range a.authors {
		if slices.Contains(names, w.name) {
			events = append(events, w.events...)
		}
	}
	return events
}

// findOwnApprovals finds requests that fewer people approved than the application asked for, if
// those who changed the content themselves don't count. With one approval the rules ask for
// nobody besides the one who asks and the one who approves, so that isn't wrong, but somebody should look at it.
// chorister refuses such an approval if it has who changed the sandbox on record, so these are from before it had.
func (s *summary) findOwnApprovals(f *findings) {
	if s.c.log == nil {
		return
	}
	var allowed, unproven, lost []string
	var events []uint64
	for _, a := range s.authorships() {
		own, others := a.ownApprovers()
		needed, last := s.judge(a)
		request := fmt.Sprintf("%s for domain %s", nameIn(a.request.asked), a.request.asked.Domain)
		// What is wrong stays wrong if events about it aren't whole: somebody can have made them so.
		beside := ""
		if len(own) > 0 && len(a.broken) > 0 {
			if gaps := onlySure(a.broken); len(gaps) > 0 {
				beside = ". Not all of it is in the log as chorister wrote it: " + arentWhole(gaps)
			}
			f.doubt("Whether somebody approved their own change to production", fmt.Sprintf("%s in request %s. %s", strings.Join(own, ", "),
				request, begin(arentWhole(a.broken))), "part 3", "part 7")
		}
		if last.Unproven {
			beside += besideGap
		}
		// Only those count of whom the log shows that nothing is missing in between.
		verdict := a.verdict(needed)
		sure, open, _ := s.sureOf(a, own)
		counts, rules := verdictOf(len(sure), len(others)+len(open), needed), s.lacks(s.rulesSince(last.Timestamp), last.Seq)
		if counts == ownWrong && rules != "" {
			counts = ownNothing
		}
		if counts != verdict || verdict == ownNothing {
			if about := s.lostAbout(a, needed, &last); about != "" && !a.request.asked.Unsure {
				lost = append(lost, "request "+request+": "+about)
			}
		}
		if verdict = counts; verdict != ownNothing {
			own, others = sure, append(others, open...)
		}
		other, otherNeeded := s.worse(a, verdict)
		switch {
		case a.request.asked.Unsure: // Nothing shows that there was such a request.
		case verdict == ownAllowed:
			rule := "The application asked for 1 approval"
			if needed == 0 {
				rule = "The log doesn't say how many approvals the application asked for"
			}
			if rules != "" {
				rule += ", but " + rules + ", and can have said something else"
			}
			if other != nil && slices.Contains(s.unprovenRules(a.request), otherNeeded) && otherNeeded != needed {
				rule += fmt.Sprintf(", but that is from before a gap in the log, where another event asks for %d", otherNeeded)
			}
			allowed = append(allowed, fmt.Sprintf("%s in request %s, which %s asked for. %s%s", some(own, 5), request, a.request.asked.Actor, rule, beside))
			events = append(events, last.Seq)
		case verdict == ownWrong:
			f.add(finding{rank: notApproved, title: "Somebody approved their own change to production",
				detail: fmt.Sprintf("the application asks for %d approvals. Request %s has %s by somebody who changed nothing of it in the sandbox. %s changed it and approved it%s",
					needed, request, number(len(others), "approval", "approvals"), strings.Join(own, ", "), beside),
				from: last.Timestamp, look: []string{"part 3"}, events: []uint64{last.Seq}})
		}
		if other != nil {
			own, _ := other.ownApprovers()
			unproven = append(unproven, fmt.Sprintf("%s in request %s may have: that depends on events of which nothing shows that chorister wrote them", some(own, 5), request))
		}
	}
	if len(lost) > 0 {
		f.doubt("Whether somebody approved their own change to production", firstOf(lost), "part 3", "part 7")
	}
	if len(unproven) > 0 {
		f.doubt("Whether somebody approved their own change to production", firstOf(unproven), "part 3", "part 7")
	}
	if len(allowed) > 0 {
		f.allowed = append(f.allowed, finding{title: "Whoever approved a change to production also wrote it", detail: firstOf(allowed),
			advice: "No other approver saw the change. Let somebody who didn't write it look at what it did in production, which part 3 lists. " +
				"chorister now refuses the approval of anybody whom it has on record as having changed the sandbox",
			look: []string{"part 3"}, events: events})
	}
}

// ownVerdict is what it means that somebody approved what they had changed, the worst last.
type ownVerdict int

const (
	ownNothing ownVerdict = iota
	ownAllowed
	ownWrong
)

func (a *authorship) verdict(needed int) ownVerdict {
	own, others := a.ownApprovers()
	return verdictOf(len(own), len(others), needed)
}

// verdictOf is the same by how many approved what they had changed, how many others approved, and how many approvals it needed.
func verdictOf(own, others, needed int) ownVerdict {
	switch {
	case own > 0 && others == 0 && needed < 2:
		return ownAllowed
	case own == 0 || needed < 2 || others >= needed || own+others < needed:
		return ownNothing
	}
	return ownWrong
}

// judge returns how many approvals the request needed, and the last one it got.
func (s *summary) judge(a *authorship) (needed int, last audit.Record) {
	for _, e := range a.request.events {
		if e.Action == approved && a.by.counts(&e) {
			last = e
		}
	}
	return s.approversAt(last.Timestamp), last
}

// firstOf joins what is said about the first requests, and says how many more there are.
func firstOf(requests []string) string {
	detail := strings.Join(requests[:min(len(requests), 5)], "; ")
	if more := len(requests) - 5; more > 0 {
		detail += fmt.Sprintf("; and %s, see there", number(more, "more request", "more requests"))
	}
	return detail
}

// findUnknownAuthors finds approved requests of which the log can't say who made what they copy:
// an approver can be the one. If chorister looked at that itself when they approved, that is an answer.
func (s *summary) findUnknownAuthors(f *findings) {
	if s.c.log == nil {
		return
	}
	var requests []string
	for _, a := range s.authorships() {
		why := a.unknown()
		if !slices.ContainsFunc(a.request.events, func(e audit.Record) bool {
			return e.Action == approved && a.by.counts(&e) && a.request.check(&e) != approverChecked
		}) {
			why = ""
		}
		for _, w := range a.authors {
			if why == "" && (w.name == actorNobody || w.name == edits.Controller) {
				why = "chorister can't tell who " + strings.Join(w.changes, ", ")
			}
		}
		if _, approvers := a.ownApprovers(); why != "" && len(approvers) > 0 {
			requests = append(requests, fmt.Sprintf("%s in request %s, which %s approved", why, nameIn(a.request.asked), some(approvers, 5)))
		}
	}
	for _, r := range s.requests() { // Those of which the log doesn't have the beginning, so it doesn't say which sandbox it is about.
		if r.asked != nil {
			continue
		}
		var approvers []string
		for i := range r.events {
			if e := &r.events[i]; e.Action == approved && !e.Unsure && r.check(e) != approverChecked && !slices.Contains(approvers, e.Actor) {
				approvers = append(approvers, e.Actor)
			}
		}
		if len(approvers) > 0 {
			requests = append(requests, fmt.Sprintf("the audit log of the period doesn't have who asked for request %s, and for which sandbox. %s approved it", nameIn(&r.events[0]), some(approvers, 5)))
		}
	}
	if len(requests) == 0 {
		return
	}
	detail := firstOf(requests) + ". Whoever approved may have made it. Ask them, and those who could change the sandbox then. The log of the Kubernetes API server can say it too, if it is turned on"
	if head := s.c.log.Head; head != nil && head.Began.Before(s.logFrom()) {
		detail += ". A bundle over a longer period may show it"
	}
	f.doubt("Whether somebody approved their own change to production", detail, "part 3")
}
