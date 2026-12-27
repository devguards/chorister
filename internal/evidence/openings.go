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

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
)

// What an application opens waits for the approval of somebody else. chorister lets nobody approve what they
// wrote. Whether it kept to that is looked up here in the events themselves, and what waits now is said.

const (
	actionOpeningAsked     = "OpeningRequested"
	actionOpeningApproved  = "OpeningApproved"
	actionOpeningIgnored   = "OpeningApprovalIgnored"
	actionRejectionIgnored = "OpeningRejectionIgnored"
	actionOpeningRejected  = "OpeningRejected"
	actionOpeningReplaced  = "OpeningReplaced"
	actionOpeningDeleted   = "OpeningRequestDeleted"

	ofRequest = "request" // names the request in the events above and in actionInForce
)

// asking are the events about a request that still waits, and ending those after which it doesn't.
var (
	asking = []string{actionOpeningAsked, actionOpeningApproved, actionOpeningRejected}
	ending = []string{actionInForce, actionOpeningReplaced, actionOpeningDeleted}
)

// openingRequest is what the log says about one request to open something.
type openingRequest struct {
	name, application string
	asked, rejected   *audit.Record
	approvals         []*audit.Record
	// before are approvals from before an event that says that somebody asked for it again. That is from before a gap, so
	// somebody can have written it to make them look like those of another request.
	before []*audit.Record
	ended  *audit.Record
	// authors are those who changed the application since nothing waited, going by the events about it.
	authors []string
	// wrote is the number of the last event for each of them.
	wrote map[string]uint64
	// perhaps are those who may have, going by events that somebody can have added, or taken out.
	perhaps []string
	needed  int           // approvals, by the rules in force when it ended
	rules   *audit.Record // the event that says which these are
	// broken are the events that this rests on, and that aren't in the log as chorister wrote them.
	broken []*audit.Record
	since  uint64 // the event after which nothing waited any more, the last one before this
	// next is an event that shows that this one doesn't wait any more, although it is about another one, and changes are those of the
	// application up to there, or to the end of this one.
	next    *audit.Record
	changes []authored
	// goesOn says that events after its end are about it, too, and wasInForce that this is the rest of one that came into force.
	goesOn, wasInForce bool
	// added are approvals that somebody can have added. They count for nothing, and are named if its end is lost.
	added []*audit.Record
	// shaky says that no line of the events about it shows that chorister wrote them.
	shaky bool
}

// authored is one change of an application.
type authored struct {
	name string
	seq  uint64
}

// notWhole says why nothing may rely on what an event says, or nothing.
func notWhole(e *audit.Record) string { return e.Details[audit.DetailLinesMissing] }

// arentWhole says it of several.
func arentWhole(events []*audit.Record) string {
	all := make([]string, 0, len(events))
	for _, e := range events {
		all = append(all, fmt.Sprintf("event %d (%s): %s", e.Seq, words(e.Action), notWhole(e)))
	}
	return some(all, 3)
}

// onlySure returns those that chorister wrote, as far as the log shows it: not the ones that anybody can have added.
func onlySure(events []*audit.Record) []*audit.Record {
	return slices.DeleteFunc(slices.Clone(events), func(e *audit.Record) bool { return e.Unsure })
}

// take notes an event about a request that waits, and says whether it is one.
func (r *openingRequest) take(e *audit.Record) bool {
	switch e.Action {
	case actionOpeningAsked:
		r.asked = e
	case actionOpeningApproved:
		r.approvals = append(r.approvals, e)
	case actionOpeningRejected:
		r.rejected = e
	default:
		return false
	}
	return true
}

// openingRequests plays events, the oldest first, and returns the requests in the order in which they began.
func openingRequests(events []audit.Record) (all []*openingRequest) {
	current := map[string]*openingRequest{}
	apps, authors, where := map[string]*declaration{}, map[string][]string{}, homes{}
	perhaps, last := map[string][]string{}, map[string]map[string]uint64{}
	loose := map[string][]string{} // authors, by events from before a gap only
	changes := map[string][]authored{}
	wrote := func(e *audit.Record, names ...string) {
		if last[e.Application] == nil {
			last[e.Application] = map[string]uint64{}
		}
		for _, name := range names {
			last[e.Application][name] = e.Seq
		}
		if !e.Unsure {
			for _, name := range names {
				changes[e.Application] = append(changes[e.Application], authored{name, e.Seq})
			}
		}
		switch {
		case e.Unsure:
			perhaps[e.Application] = append(perhaps[e.Application], names...)
		case e.Unproven:
			loose[e.Application] = append(loose[e.Application], names...)
		default:
			authors[e.Application] = append(authors[e.Application], names...)
		}
	}
	// done forgets who changed the application, unless nothing shows that e, which says that it was approved or deleted, is
	// from chorister.
	quiet, open := map[string]uint64{}, map[string][]*openingRequest{}
	done := func(e *audit.Record) {
		quiet[e.Application] = e.Seq
		for _, r := range open[e.Application] {
			r.changes = append(r.changes, changes[e.Application]...)
		}
		if e.Unproven {
			perhaps[e.Application] = slices.Concat(perhaps[e.Application], authors[e.Application], loose[e.Application])
		} else {
			for _, r := range open[e.Application] {
				r.perhaps = append(r.perhaps, perhaps[e.Application]...)
			}
			delete(perhaps, e.Application)
		}
		delete(authors, e.Application)
		delete(loose, e.Application)
		delete(changes, e.Application)
	}
	// open are the requests of each application that wait. One at a time does. So if another one is asked for or comes into force, or
	// the application is gone, those before it don't wait any more, whether or not the log says so.
	note := func(r *openingRequest) {
		r.changes = append(r.changes, changes[r.application]...)
		r.perhaps = append(r.perhaps, perhaps[r.application]...)
	}
	noneWaits := func(e *audit.Record) {
		if e.Unsure {
			return
		}
		open[e.Application] = slices.DeleteFunc(open[e.Application], func(r *openingRequest) bool {
			over := r.name != e.Details[ofRequest] || e.Action == actionOpeningAsked
			if over {
				note(r)
				r.next = e
			}
			return over
		})
	}
	broken := map[string][]*audit.Record{} // of each application, since nothing waited
	shaky := map[string]*openingRequest{}
	rules := map[string]*audit.Record{} // since which event those of each application are in force
	for i := range events {
		e := &events[i]
		if e.Seq == 0 || !where.about(e, e.Application) {
			continue
		}
		app := apps[e.Application]
		if notWhole(e) != "" && (e.Unsure || isEnd(e.Action) || e.Action == actionApplicationEdited || slices.Contains(slices.Concat(declaring, asking, ending), e.Action)) {
			broken[e.Application] = append(broken[e.Application], e)
			if e.Unsure && (slices.Contains(ending, e.Action) || slices.Contains(asking, e.Action)) {
				if e.Action == actionInForce { // Nothing shows that this one is in force, and it takes nothing from another one.
					all = append(all, &openingRequest{name: e.Details[ofRequest], application: e.Application, ended: e, broken: slices.Clone(broken[e.Application])})
				}
				name := e.Details[ofRequest]
				key := e.Application + "/" + name
				if r := current[key]; r != nil && r.ended == nil {
					if e.Action == actionOpeningApproved {
						r.added = append(r.added, e)
					}
				} else if name != "" && slices.Contains(asking, e.Action) {
					if shaky[key] == nil || e.Action == actionOpeningAsked {
						shaky[key] = &openingRequest{name: name, application: e.Application, shaky: true}
						all, open[e.Application] = append(all, shaky[key]), append(open[e.Application], shaky[key])
					}
					shaky[key].take(e)
				}
				continue // It may wait still, and nobody asked for it, or approved it.
			}
		}
		if name := e.Details[ofRequest]; slices.Contains(asking, e.Action) || slices.Contains(ending, e.Action) {
			if e.Action == actionOpeningAsked || e.Action == actionInForce {
				noneWaits(e)
			}
			key := e.Application + "/" + name
			r := current[key]
			if r == nil || r.ended != nil || e.Action == actionOpeningAsked {
				next := &openingRequest{name: name, application: e.Application}
				if r != nil && e.Action != actionOpeningAsked { // It goes on, so whoever said that it was over may not be chorister.
					next.asked, next.rejected, next.approvals, next.before = r.asked, r.rejected, slices.Clone(r.approvals), r.before
					next.added = r.added
					// Nobody approves what is in force. So if that follows, nothing is sure about what said so.
					forged := r.ended != nil && r.ended.Unproven && slices.Contains(asking, e.Action)
					r.goesOn, next.wasInForce = true, r.wasInForce || r.ended != nil && r.ended.Action == actionInForce && !forged
				} else if r != nil && e.Unproven {
					next.before = slices.Concat(r.before, onlySure(r.approvals))
				}
				r = next
				current[key], all = r, append(all, r)
				open[e.Application] = append(open[e.Application], r)
			}
			if !r.take(e) {
				open[e.Application] = slices.DeleteFunc(open[e.Application], func(o *openingRequest) bool { return o == r })
				if e.Action != actionInForce && r.next == nil {
					note(r)
				}
				r.ended, r.authors, r.broken = e, slices.Clone(authors[e.Application]), slices.Clone(broken[e.Application])
				r.perhaps, r.wrote = slices.Clone(perhaps[e.Application]), maps.Clone(last[e.Application])
				if e.Unproven || e.Details["writtenBy"] == "" {
					r.authors = append(r.authors, loose[e.Application]...)
				} else { // chorister wrote for sure who it was. Somebody can have added others to accuse them.
					r.perhaps = append(r.perhaps, loose[e.Application]...)
				}
				if app != nil {
					r.needed, r.rules = app.approved.Needed(app.ChoApplication), rules[e.Application]
				}
				r.since = quiet[e.Application]
				if !e.Unproven {
					delete(current, key)
				}
			}
		}
		if e.Action == actionApplicationEdited && e.Details["change"] == edits.Spec {
			wrote(e, e.Actor)
		}
		if !slices.Contains(declaring, e.Action) && !isEnd(e.Action) {
			continue
		}
		if app, _ = app.play(e); app == nil {
			delete(apps, e.Application)
			if !e.Unsure {
				noneWaits(e)
				done(e)
				delete(broken, e.Application)
			} else if e.Action == actionApplicationCreated || e.Action == actionApplicationChanged { // It says nothing about the application, and all the same who may have changed it.
				wrote(e, e.Actor)
			}
			continue
		}
		apps[e.Application] = app
		if !e.Unsure && (e.Action == actionApplicationCreated || e.Action == actionInForce || e.Action == actionInForceAgain || e.Action == actionInForceRefused) {
			rules[e.Application] = e
		}
		if e.Action == actionApplicationCreated || e.Action == actionApplicationChanged {
			wrote(e, e.Actor)
		} else if e.Action == actionOtherReplaced { // Who made it wrote what waits because of that.
			wrote(e, strings.Split(e.Details["writtenBy"], ", ")...)
		}
		if _, waits := app.inForce(); len(waits) == 0 && notWhole(e) == "" {
			done(e)
			delete(broken, e.Application)
		}
	}
	for _, waiting := range open {
		for _, r := range waiting {
			note(r)
		}
	}
	return all
}

// waitingBefore returns the events in log.Earlier about requests that had no end when the period began.
func waitingBefore(log *audit.Excerpt) (needed []uint64) {
	for _, r := range openingRequests(log.EarlierRecords()) {
		if r.ended != nil {
			continue
		}
		for _, e := range append(slices.Clone(r.approvals), r.asked, r.rejected) {
			if e != nil {
				needed = append(needed, e.Seq)
			}
		}
	}
	return needed
}

// has says whether name is in a detail that joins several.
func has(names, name string) bool { return strings.Contains(", "+names+", ", ", "+name+", ") }

// besideGap stands beside an accusation that only events from before a gap show.
const besideGap = ". Lines after the events that say so are missing in the log or were changed, so nothing shows that chorister wrote them"

// unproven says what of a request that is in force only events from before a gap show, or nil.
func (r *openingRequest) unproven() *claim {
	c := &claim{}
	var said []string
	add := func(e *audit.Record, what string) {
		if e != nil && e.Unproven {
			said, c.seq = append(said, fmt.Sprintf("%s (event %d)", what, e.Seq)), max(c.seq, e.Seq)
		}
	}
	for _, a := range onlySure(r.approvals) {
		add(a, a.Actor+" approved it")
	}
	add(r.rules, fmt.Sprintf("it took %s", number(max(1, r.needed), "approval", "approvals")))
	add(r.ended, "it came into force")
	c.what = fmt.Sprintf("request %s of application %s: %s", r.name, r.application, strings.Join(said, ", "))
	if len(said) == 0 {
		return nil
	}
	return c
}

// howEnded says in words what the log has about the end of a request, over is the event that says so, if there is one, and known tells
// that this leaves nothing open. Nothing shows that chorister wrote a loose one.
func (r *openingRequest) howEnded() (says string, over *audit.Record, loose, known bool) {
	over = cmp.Or(r.ended, r.rejected)
	switch {
	case over == nil:
		return "The log doesn't say how it ended", nil, false, false
	case over.Unproven || over.Unsure:
		return fmt.Sprintf("Event %d (%s) says that it was over, but nothing shows that chorister wrote that", over.Seq, words(over.Action)), over, true, false
	case over.Action != actionOpeningDeleted:
		return "", over, false, true
	}
	switch phase := over.Details["phase"]; phase {
	case choristerv1alpha1.OpeningPending, choristerv1alpha1.OpeningReplaced, choristerv1alpha1.OpeningRejected:
		return "", over, false, true
	case "":
		return fmt.Sprintf("Event %d says only that somebody deleted it", over.Seq), over, false, false
	default:
		return fmt.Sprintf("Event %d says that it was %s when somebody deleted it", over.Seq, phase), over, false, false
	}
}

// approvedBy says who approved a request, and who of them had a part in what it was about, going by these changes.
func (r *openingRequest) approvedBy(changes []authored) (said string, own bool) {
	approvals := slices.Concat(r.approvals, r.added)
	all := make([]string, 0, len(approvals))
	for _, a := range approvals {
		one := fmt.Sprintf("%s approved it (event %d)", a.Actor, a.Seq)
		if i := slices.IndexFunc(changes, func(c authored) bool { return c.name == a.Actor }); i >= 0 {
			own, one = true, one+fmt.Sprintf(" and changed the application (event %d)", changes[i].seq)
		} else if r.asked != nil && has(r.asked.Actor, a.Actor) {
			own, one = true, one+" and declared it"
		} else if slices.Contains(r.perhaps, a.Actor) {
			own, one = true, one+" and may have changed the application"
		}
		all = append(all, one)
	}
	if len(all) == 0 {
		return "the log has no approval of it", false
	}
	return strings.Join(all, ", "), own
}

// findLostEnds names the requests that can have come into force without that being in the log any more. As long as nothing else is in
// force, the cluster has it, see findUnrecordedOpenings. After the next one only the request is left to say it.
func (s *summary) findLostEnds(f *findings, requests []*openingRequest) {
	for _, r := range requests {
		events := slices.Concat(r.approvals, r.added)
		if r.asked != nil {
			events = append(events, r.asked)
		}
		if r.application != s.m.Application || r.goesOn || r.wasInForce || len(events) == 0 || r.ended != nil && r.ended.Action == actionInForce {
			continue
		}
		says, over, loose, known := r.howEnded()
		if known {
			continue
		}
		last, until := uint64(0), uint64(0)
		var unsure []string
		for _, e := range events {
			last = max(last, e.Seq)
			if e.Unsure {
				unsure = append(unsure, fmt.Sprintf("event %d", e.Seq))
			}
		}
		if over != nil {
			until = over.Seq
		}
		if r.next != nil && (until == 0 || r.next.Seq < until) {
			until = r.next.Seq
		}
		lost := slices.DeleteFunc(s.lost(last, until), func(g audit.Gap) bool { return !g.Until.IsZero() && g.Until.Before(s.c.log.From) })
		if len(lost) == 0 && over == nil && r.next != nil && r.next.Unproven {
			// Whoever took out the line about its end can have written the one beside that anew. So this one shows no more than one that says
			// how it ended, see howEnded.
			loose, says = true, fmt.Sprintf("Event %d (%s) would show that it was over by then, but nothing shows that chorister wrote that", r.next.Seq, words(r.next.Action))
		}
		changes := r.changes
		if n := len(lost); n > 0 {
			// Who changed it after that had no part in what came into force.
			changes = slices.DeleteFunc(slices.Clone(changes), func(c authored) bool { return c.seq > lost[n-1].Last })
			says += ", but " + lostLines(lost) + ", and can have said that it came into force"
		}
		approved, own := r.approvedBy(changes)
		if len(lost) == 0 && (!loose || !own) {
			continue
		}
		title := "Whether a link came into force, and who approved it"
		if own {
			title = "Whether somebody approved a link that they declared"
		}
		detail := fmt.Sprintf("request %s of application %s: %s", r.name, r.application, approved)
		if r.asked != nil {
			detail += fmt.Sprintf(". Declared by %s (event %d)", r.asked.Actor, r.asked.Seq)
		}
		detail += ". " + says
		if len(unsure) > 0 {
			detail += ". Nothing shows that chorister wrote " + some(unsure, 3)
		}
		if r.asked != nil && r.asked.Details["opens"] != "" {
			detail += ". It was to open: " + r.asked.Details["opens"]
		}
		f.doubt(title, detail, "part 2", "part 7")
	}
}

// findOpenings finds what is in force without the approval of somebody else.
func (s *summary) findOpenings(f *findings) {
	if s.c.log == nil {
		return
	}
	mine := func(r *openingRequest) bool { return r.application == s.m.Application }
	requests := openingRequests(s.history())
	s.findLostEnds(f, requests)
	var unproven []claim
	for i, r := range requests {
		if !mine(r) || r.ended == nil || r.ended.Action != actionInForce || s.before(r.ended) {
			continue
		}
		e, by := r.ended, r.ended.Details["approvedBy"]
		found := finding{rank: notApproved, from: e.Timestamp, look: []string{"part 2"}, events: []uint64{e.Seq}, about: []string{"request " + r.name},
			advice: "Take back what nobody else approved, declare it again, and find out how it came into force: chorister counts no such approval"}
		// The next one that came into force was approved as a whole.
		after := ""
		if next := slices.IndexFunc(requests[i+1:], func(o *openingRequest) bool {
			return mine(o) && o.ended != nil && o.ended.Action == actionInForce && o.ended.Seq > e.Seq
		}); next >= 0 && requests[i+1+next].ended.Unproven { // Whoever took a line out can have written that, so it ends nothing.
			after = fmt.Sprintf(". Event %d says that the next one came into force, but lines after it are missing in the log or were changed, so nothing shows that this one is over", requests[i+1+next].ended.Seq)
		} else if next >= 0 {
			found.until = requests[i+1+next].ended.Timestamp
		}
		add := func(title, format string, args ...any) {
			found.title, found.detail = title, fmt.Sprintf("request %s of application %s: ", r.name, r.application)+fmt.Sprintf(format, args...)+after+". It opened: "+e.Details["opens"]
			f.add(found)
		}
		// Each line of an event says who did what. So one that has a gap still shows that somebody approved something, even
		// if the name of the request is gone.
		approvals := slices.Clone(r.approvals)
		for _, b := range r.broken {
			if b.Action == actionOpeningApproved && b.Details[ofRequest] == "" && !b.Unsure {
				approvals = append(approvals, b)
			}
		}
		if notWhole(e) != "" {
			by = ""
			for _, a := range approvals {
				if !has(by, a.Actor) {
					by = strings.TrimPrefix(by+", "+a.Actor, ", ")
				}
			}
		}
		unseen, count := ", "+by+", ", 0
		for _, a := range approvals {
			if !has(by, a.Actor) {
				// chorister takes no approval by somebody who changed the application before. If the log has one all the same, and only a line
				// beside a gap says that others approved it, somebody can have written that line to hide them.
				if at := r.wrote[a.Actor]; e.Unproven && notWhole(e) == "" && at > 0 && at < a.Seq && slices.Contains(slices.Concat(r.authors, r.perhaps), a.Actor) {
					f.doubt("Whether somebody approved a link that they declared", fmt.Sprintf("%s changed application %s (event %d) and approved request %s (event %d). Event %d says that %s approved it%s",
						a.Actor, r.application, at, r.name, a.Seq, e.Seq, cmp.Or(by, "nobody"), besideGap), "part 2", "part 7")
				}
				continue
			}
			if at := strings.Index(unseen, ", "+a.Actor+", "); at >= 0 {
				unseen, count = unseen[:at]+unseen[at+len(", "+a.Actor):], count+1
			}
			if lost := s.lacks(r.wrote[a.Actor], e.Seq); !has(e.Details["writtenBy"], a.Actor) && slices.Contains(r.authors, a.Actor) && lost != "" {
				f.doubt("Whether somebody approved a link that they declared", fmt.Sprintf("%s changed application %s (event %d) and approved request %s, but %s. It can have said that this change was approved before",
					a.Actor, r.application, r.wrote[a.Actor], r.name, lost), "part 2", "part 7")
			} else if lost := s.lacks(r.since, e.Seq); e.Details["writtenBy"] == "" && !slices.Contains(r.authors, a.Actor) && lost != "" {
				f.doubt("Whether somebody approved a link that they declared", fmt.Sprintf("%s approved request %s of application %s, but %s. It can have said that they changed the application",
					a.Actor, r.name, r.application, lost), "part 2", "part 7")
			} else if has(e.Details["writtenBy"], a.Actor) || slices.Contains(r.authors, a.Actor) {
				beside := ""
				if e.Unproven {
					beside = besideGap
				}
				add("Somebody approved a link that they declared", "%s approved it, and changed the application since the last approval%s", a.Actor, beside)
			} else if slices.Contains(r.perhaps, a.Actor) {
				f.doubt("Whether somebody approved a link that they declared", fmt.Sprintf("%s approved request %s of application %s, see event %d, and may have changed the application since the last approval: "+
					"that depends on events of which nothing shows that chorister wrote them", a.Actor, r.name, r.application, e.Seq), "part 2", "part 7")
			}
			if opening.IsServiceAccount(a.Actor) {
				add("No person approved a link", "the service account %s did", a.Actor)
			}
		}
		var again []string
		for _, a := range r.before {
			at := strings.Index(unseen, ", "+a.Actor+", ")
			if at < 0 || slices.ContainsFunc(approvals, func(b *audit.Record) bool { return b.Actor == a.Actor }) {
				continue
			}
			unseen, count = unseen[:at]+unseen[at+len(", "+a.Actor):], count+1
			said := fmt.Sprintf("%s approved it (event %d)", a.Actor, a.Seq)
			if has(e.Details["writtenBy"], a.Actor) || slices.Contains(r.authors, a.Actor) || slices.Contains(r.perhaps, a.Actor) {
				said += " and may have changed the application since the last approval"
			}
			again = append(again, said)
		}
		if len(again) > 0 {
			f.doubt("The audit log can't confirm the approval of a link", fmt.Sprintf("request %s of application %s is in force, see event %d: %s. Event %d says that somebody asked for it again after that, "+
				"but lines after it are missing in the log or were changed, so nothing shows that chorister wrote it. It opened: %s",
				r.name, r.application, e.Seq, strings.Join(again, ", "), r.asked.Seq, e.Details["opens"]), "part 2", "part 7")
		}
		if len(r.broken) > 0 {
			f.doubt("Whether somebody else approved a link", fmt.Sprintf("request %s of application %s is in force, see event %d, but the log can't show who approved what. %s",
				r.name, r.application, e.Seq, begin(arentWhole(r.broken))), "part 2", "part 7")
		}
		if e.Unsure {
			continue
		}
		if c := r.unproven(); c != nil {
			unproven = append(unproven, *c)
		}
		if unseen = strings.Trim(unseen, ", "); unseen != "" || count < max(1, r.needed) {
			says := fmt.Sprintf("the log has %s of %d that it took", number(count, "approval", "approvals"), max(1, r.needed))
			if unseen != "" {
				says = "it says that " + unseen + " approved it, but there is no event about that"
				if slices.ContainsFunc(r.broken, func(b *audit.Record) bool { return b.Unsure && b.Action == actionOpeningApproved }) {
					says = "it says that " + unseen + " approved it, but no event about that is sure to be from chorister"
				}
			}
			from := uint64(0)
			if r.asked != nil {
				from = r.asked.Seq
			}
			if r.rules != nil && unseen == "" { // Another number can have been in force by then.
				from = min(from, r.rules.Seq)
			}
			if r.asked == nil && !s.logFrom().Equal(s.c.log.Head.Began) {
				if lost := s.lacks(0, e.Seq); lost != "" { // Somebody can have taken it out, too.
					says += ". " + begin(lost)
				}
				f.doubt("An approval of a link can be from before the audit log", "request "+r.name+": "+says, "part 2")
			} else if lost := s.lacks(from, e.Seq); lost != "" {
				f.doubt("The audit log can't confirm the approval of a link", fmt.Sprintf("request %s of application %s is in force, see event %d: %s. But %s, and can have said it. It opened: %s",
					r.name, r.application, e.Seq, says, lost, e.Details["opens"]), "part 2", "part 7")
			} else {
				if e.Unproven {
					says += besideGap
				}
				add("A link is in force without an approval in the audit log", "%s", says)
			}
		}
	}
	s.findUnrecordedOpenings(f, unproven)
}

func openingTexts(opens []choristerv1alpha1.Opening) string {
	all := make([]string, 0, len(opens))
	for _, o := range opens {
		all = append(all, o.Text)
	}
	return strings.Join(all, "; ")
}

// waits says what waits for approval when this was collected, in this application and, about it, in others.
// Each item is safe for Markdown.
func (s *summary) waits() (items []string) {
	if s.m.Deleted != nil {
		return nil
	}
	var inCluster []choristerv1alpha1.Opening
	if s.c.declared != nil {
		inCluster = opening.MissingUnverified(&s.c.declared.Application)
	}
	if s.c.log != nil {
		l, _ := s.linkHistory()
		requests := openingRequests(append(s.c.log.EarlierRecords(), s.c.log.Records()...))
		for _, name := range slices.Sorted(maps.Keys(l.apps)) {
			_, missing := l.apps[name].inForce()
			if name != s.m.Application {
				missing = slices.DeleteFunc(missing, func(o choristerv1alpha1.Opening) bool { return !strings.Contains(o.Text, " "+s.m.Application+"/") })
			} else {
				inCluster = slices.DeleteFunc(inCluster, func(o choristerv1alpha1.Opening) bool { return slices.Contains(missing, o) })
			}
			if len(missing) == 0 {
				continue
			}
			said := fmt.Sprintf("In application %s: %s", text(name), text(openingTexts(missing)))
			var r *openingRequest
			for _, one := range requests {
				if one.application == name && one.ended == nil && !one.shaky {
					r = one
				}
			}
			if r == nil {
				items = append(items, said+". The log has no request for it yet")
				continue
			}
			said += ". Request " + text(r.name)
			if r.asked != nil {
				who := strings.ReplaceAll(", "+r.asked.Actor+", ", ", unknown, ", ", somebody whom chorister didn't see, ")
				said += fmt.Sprintf(", asked for by %s at %s (event %d)", text(strings.Trim(who, ", ")), at(r.asked.Timestamp), r.asked.Seq)
				if r.asked.Details["remarks"] != "" {
					said += ". " + text(r.asked.Details["remarks"])
				}
			}
			said = strings.TrimSuffix(said, ".")
			for _, a := range r.approvals {
				who := a.Actor
				if a.Details["remarks"] != "" {
					who += " (remark: " + s.remarkOn(a) + ")"
				}
				said += fmt.Sprintf(". Approved by %s at %s (event %d), which isn't enough", text(who), at(a.Timestamp), a.Seq)
			}
			if e := r.rejected; e != nil {
				said += fmt.Sprintf(". **Rejected** by %s at %s (event %d)", text(e.Actor), at(e.Timestamp), e.Seq)
			} else if len(r.approvals) == 0 {
				said += ". Nobody approved it yet"
			}
			items = append(items, said)
		}
	}
	if len(inCluster) > 0 {
		items = append(items, fmt.Sprintf("In application %s: %s. Who asked for it isn't in the log", text(s.m.Application), text(openingTexts(inCluster))))
	}
	return items
}

// approvalNotNeeded is said of a link that began without an approval, because it is a part of one that had it.
func approvalNotNeeded(began *audit.Record) string {
	return fmt.Sprintf("it took none: at %s (event %d) it became less than what was approved before", at(edited(began)), began.Seq)
}
