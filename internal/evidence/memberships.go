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
	"maps"
	"slices"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
)

const (
	membershipActive  = "Active"
	membershipExpired = "MembershipExpired"

	factEnd   = "expiresAt"
	factState = "state"

	// endsWithin is how long after its end access may still be there, or be on its way out.
	endsWithin = time.Minute
	// readWithin is how long before the bundle was collected an event can be about
	// something that the bundle doesn't have yet. Clocks differ a little.
	readWithin = 10 * time.Second
)

// membershipEvents say what access a membership gives, or that it gives none anymore. Each
// has all the facts, so the last one says everything.
var membershipEvents = []string{"MembershipGranted", "MembershipChanged", membershipExpired,
	"MembershipDeprovisioned", "MembershipReplaced", "MembershipInvalid", "MembershipRefused", "MembershipRemoved"}

// membershipKey is what an event and its membership have in common.
func membershipKey(m *choristerv1alpha1.ChoDomainMembership) string {
	return m.Namespace + "/ChoDomainMembership/" + m.Name
}

// aboutMemberships returns the events about memberships by membership, the oldest first.
func aboutMemberships(events []audit.Record) map[string][]audit.Record {
	about := map[string][]audit.Record{}
	for _, e := range events {
		if slices.Contains(membershipEvents, e.Action) {
			key := e.Namespace + "/" + e.Resource
			about[key] = append(about[key], e)
		}
	}
	return about
}

// facts are what an event says about a membership while it gives access.
func facts(m *choristerv1alpha1.ChoDomainMembership) map[string]string {
	facts := map[string]string{"application": m.Spec.Application, "domain": m.Spec.Domain, "identity": m.Spec.Identity,
		"role": m.Spec.Role, factEnd: "", factState: membershipActive}
	if m.Spec.ExpiresAt != nil {
		facts[factEnd] = m.Spec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return audit.AsLogged(audit.Event{Details: facts}).Details // as in the log
}

// unlike says how an event differs from what a membership gives, or "" if it doesn't.
func unlike(e *audit.Record, facts map[string]string) string {
	if e.Details[factState] != membershipActive { // MembershipRemoved has no state
		return fmt.Sprintf("The last event, from %s, says that it was taken away", at(e.Timestamp))
	}
	var other []string
	for _, key := range []string{"application", "domain", "identity", "role", factEnd} {
		if said := e.Details[key]; said != facts[key] {
			other = append(other, fmt.Sprintf("%s %s", words(key), orNone(said)))
		}
	}
	if len(other) == 0 {
		return ""
	}
	return "The last event says " + strings.Join(other, " and ")
}

func orNone(value string) string {
	if value == "" {
		return "none"
	}
	return value
}

// logHasAllSince returns from when on the log has every event.
func logHasAllSince(log *audit.Excerpt) time.Time {
	head := log.Head
	if head == nil || head.StdoutOnly > 0 && head.Seq <= head.StdoutOnly {
		return log.Read
	}
	since := log.From
	if head.Began.After(since) {
		since = head.Began
	}
	if head.StdoutOnly > 0 {
		for _, r := range log.Records() {
			if r.Seq > 0 && r.Seq <= head.StdoutOnly+1 && !r.Unsure && !r.Unproven && r.Timestamp.After(since) {
				since = r.Timestamp
			}
		}
	}
	return since
}

// onlyLacks says whether an event has a gap, and nothing in what is left of it differs from what a membership gives.
func onlyLacks(e *audit.Record, facts map[string]string) bool {
	if notWhole(e) == "" {
		return false
	}
	for key, now := range facts {
		if said, ok := e.Details[key]; ok && said != now {
			return false
		}
	}
	return true
}

// findMemberships adds access that went on after its end, and access that the audit log
// doesn't have, or has otherwise. chorister writes the event before it gives access.
func (s *summary) findMemberships(f *findings) {
	about := aboutMemberships(s.history())
	const doubt = "Whether the audit log has this access"
	var unproven []claim
	for i := range s.c.memberships {
		m := &s.c.memberships[i]
		if m.Status.Phase != membershipActive && m.Status.Phase != choristerv1alpha1.MembershipWaiting {
			continue
		}
		who := fmt.Sprintf("%s as %s in domain %s", m.Spec.Identity, m.Spec.Role, m.Spec.Domain)
		waits := m.Status.Audited != nil && !m.Status.Audited.Covers(m.Generation)
		past := func(end time.Time) bool { return s.m.CollectedAt.Sub(end) > endsWithin }
		if m.DeletionTimestamp != nil {
			if past(m.DeletionTimestamp.Time) {
				f.doubt("Whether access has ended", who+". The membership was deleted at "+when(m.DeletionTimestamp)+
					", and chorister has not finished that. It takes the access away first and then waits for the audit log", "part 4")
			}
			continue
		}
		if end := m.Spec.ExpiresAt; end != nil && past(end.Time) {
			if waits {
				f.doubt("Whether access has ended", who+". Its end was at "+when(end)+
					". chorister takes the access away first and then waits for the audit log, which does not have it yet", "part 4")
				continue
			}
			f.add(finding{rank: otherRights, title: "Access goes on after its end", detail: who, from: end.Time, look: []string{"part 4"}})
		}
		if s.c.log == nil {
			continue
		}
		said := about[membershipKey(m)]
		// What came after the bundle was begun may be about a later state than it has.
		first := 0
		for first+1 < len(said) && said[first+1].Timestamp.Before(s.m.CollectedAt.Add(-readWithin)) {
			first++
		}
		now := facts(m)
		// fits says whether an event is as the membership. If only one from before a gap is, the summary says so.
		fits := func() bool {
			var by *audit.Record
			for i := range said[first:] {
				if e := &said[first+i]; notWhole(e) == "" && unlike(e, now) == "" && (by == nil || by.Unproven) {
					by = e
				}
			}
			if by != nil && by.Unproven {
				unproven = append(unproven, claim{fmt.Sprintf("%s (event %d)", who, by.Seq), by.Seq})
			}
			return by != nil
		}
		if fits() {
			continue
		}
		var broken []*audit.Record
		for i := first; i < len(said); i++ {
			if notWhole(&said[i]) != "" {
				broken = append(broken, &said[i])
			}
		}
		if len(broken) > 0 {
			f.doubt(doubt, who+". "+begin(arentWhole(broken)), "part 4", "part 7")
			// Those that anybody can have added answer nothing. Without them, the log says this.
			said = slices.DeleteFunc(slices.Clone(said), func(e audit.Record) bool { return e.Unsure })
			for first = 0; first+1 < len(said) && said[first+1].Timestamp.Before(s.m.CollectedAt.Add(-readWithin)); {
				first++
			}
			if n := len(said); n > 0 && (fits() || onlyLacks(&said[n-1], now)) {
				continue
			}
		}
		switch {
		case waits:
			f.doubt(doubt, who+". Its latest change is not on record yet", "part 4")
		case len(said) > 0:
			last := &said[len(said)-1]
			if last.Unproven { // Another event about it can have come after this one.
				f.doubt(doubt, fmt.Sprintf("%s. %s (event %d), but %s, and can have said this", who, unlike(last, now), last.Seq, s.lacks(last.Seq, 0)), "part 4", "part 7")
				continue
			}
			f.add(finding{rank: otherRights, title: "Access that is not as the audit log says", detail: who + ". " + unlike(last, now),
				look: []string{"part 4"}, events: []uint64{last.Seq}})
		case m.CreationTimestamp.After(logHasAllSince(s.c.log)):
			if lost := s.lacksAt(m.CreationTimestamp.Time); lost != "" {
				f.doubt(doubt, fmt.Sprintf("%s. No event says who gave it, but %s, and can have said it", who, lost), "part 4", "part 7")
				continue
			}
			detail := who + ". No event says who gave it"
			if len(broken) > 0 {
				detail = who + ". No event of which that is sure says who gave it. " + begin(arentWhole(broken))
			}
			if off := offAt(s.c.log, m.CreationTimestamp.Time); off != "" {
				detail += ". " + off
			}
			f.add(finding{rank: otherRights, title: "Access that the audit log doesn't know", detail: detail,
				from: m.CreationTimestamp.Time, look: []string{"part 4"}})
		default:
			f.doubt(doubt, who+". It is from "+at(m.CreationTimestamp.Time)+", and the log has nothing about it and may lack events from then", "part 4")
		}
	}
	if len(unproven) > 0 {
		f.doubt(doubt, claims(unproven), "part 4", "part 7")
	}
	s.findLateEnds(f, about)
}

// findLostEnd names access of which the log has only that it was given, and that isn't in the cluster any more.
func (s *summary) findLostEnd(f *findings, key string, said []audit.Record) {
	if len(said) == 0 || s.c.memberships == nil || slices.ContainsFunc(s.c.memberships, func(m choristerv1alpha1.ChoDomainMembership) bool { return membershipKey(&m) == key }) {
		return
	}
	last := &said[len(said)-1]
	if last.Details[factState] != membershipActive || s.m.CollectedAt.Sub(last.Timestamp) < justNow {
		return
	}
	why := "No event says that it was taken away, or by whom"
	if lost := s.lacks(last.Seq, 0); lost != "" {
		why += ". But " + lost + ", and can have said it"
	}
	f.doubt("When access ended", fmt.Sprintf("%s as %s in domain %s. Event %d says that it was given, and the cluster doesn't have it. %s",
		last.Details["identity"], last.Details["role"], last.Details["domain"], last.Seq, why), "part 4", "part 7")
}

// findLateEnds adds access that chorister took away later than it should have.
func (s *summary) findLateEnds(f *findings, about map[string][]audit.Record) {
	for _, key := range slices.Sorted(maps.Keys(about)) {
		// One that anybody can have added in between changes nothing about the others.
		said := slices.DeleteFunc(slices.Clone(about[key]), func(e audit.Record) bool { return e.Unsure })
		s.findLostEnd(f, key, said)
		for i := range said {
			e := &said[i]
			end, err := time.Parse(time.RFC3339, e.Details[factEnd])
			// An end that somebody moved into the past was not the end before.
			if err != nil || e.Action != membershipExpired || e.Timestamp.Sub(end) <= endsWithin {
				continue
			}
			who := fmt.Sprintf("%s as %s in domain %s", e.Details["identity"], e.Details["role"], e.Details["domain"])
			had := func(before audit.Record) bool {
				return before.Details[factState] == membershipActive && before.Details[factEnd] == e.Details[factEnd]
			}
			lost := ""
			if i == 0 {
				if lost = s.lacks(0, e.Seq); lost == "" {
					continue
				}
			} else if before := &said[i-1]; !had(*before) {
				if before.Unproven && slices.ContainsFunc(said[:i-1], had) {
					f.doubt("Whether access went on after its end", fmt.Sprintf("%s. Its end was at %s, and event %d has that it was over only at %s. Event %d says that it was otherwise in between, "+
						"but a line after that one is missing in the log or was changed, so nothing shows that chorister wrote it", who, at(end), e.Seq, at(e.Timestamp), before.Seq), "part 4", "part 7")
				}
				continue
			}
			if i > 0 {
				lost = s.lacks(said[i-1].Seq, e.Seq)
			}
			if lost != "" {
				f.doubt("Whether access went on after its end", fmt.Sprintf("%s. Its end was at %s, and event %d has that it was over only at %s. But %s, and can have said that it was over before",
					who, at(end), e.Seq, at(e.Timestamp), lost), "part 4", "part 7")
				continue
			}
			f.add(finding{rank: otherRights, title: "Access may have gone on after its end", from: end, until: e.Timestamp, events: []uint64{e.Seq},
				detail: who + ". chorister recorded the end only then. Perhaps it or the audit log was not running"})
		}
	}
}

// sandboxEvents say who owns a sandbox, or that its owner has no rights there any more.
var sandboxEvents = []string{actionSandboxCreated, "SandboxChanged", "SandboxOwnerRemoved", "SandboxRefused", "SandboxDestroyed", "SandboxAutoDestroyed"}

// editsOfAccess tell of changes that no other event has.
var editsOfAccess = []string{"MembershipEdited", "SandboxEdited"}

// accessBy returns what somebody has after an event, or "" for nothing.
func accessBy(e *audit.Record) string {
	d := e.Details
	switch {
	case slices.Contains(membershipEvents, e.Action) && d[factState] == membershipActive:
		return edits.Access(d["identity"], d["role"], d["application"], d["domain"])
	case (e.Action == actionSandboxCreated || e.Action == "SandboxChanged") && d["owner"] != "" && d[factState] == "":
		return edits.Ownership(d["owner"], d["name"], d["application"], d["domain"])
	}
	return ""
}

// logLag is by how much an event has to come into the log after somebody took back what it gives, so that chorister
// can't have given it: what chorister knows of an object can be a moment old.
const logLag = 5 * time.Second

// comings says which access was gone for a while in the period, and which somebody took back and
// gave again before chorister could note it.
func (s *summary) comings() (all []string) {
	type gone struct {
		since time.Time
		by    string
	}
	type story struct {
		now      string
		had      map[string]bool // false for what was only declared
		lost     map[string]gone
		closings []closing
	}
	of := map[string]*story{}
	ownEvent := func(e *audit.Record) bool {
		return slices.Contains(membershipEvents, e.Action) || slices.Contains(sandboxEvents, e.Action)
	}
	history, places := s.history(), map[string][]int{} // where the events about each stand
	for i := range history {
		if e := &history[i]; ownEvent(e) || slices.Contains(editsOfAccess, e.Action) {
			key := e.Namespace + "/" + e.Resource
			places[key] = append(places[key], i)
		}
	}
	// lateFor tells whether somebody took back what an event gives before the log had that event: chorister gives it only then.
	lateFor := func(i int, access string) bool {
		e := &history[i]
		about := places[e.Namespace+"/"+e.Resource]
		next, _ := slices.BinarySearch(about, i+1)
		return slices.ContainsFunc(about[next:], func(later int) bool {
			return slices.ContainsFunc(closingsIn(&history[later]), func(c closing) bool { return c.what == access && e.Logged.Sub(c.Time) > logLag })
		})
	}
	for i, e := range history {
		isEdit := slices.Contains(editsOfAccess, e.Action)
		if !isEdit && !ownEvent(&e) {
			continue
		}
		key := e.Namespace + "/" + e.Resource
		if of[key] == nil {
			of[key] = &story{had: map[string]bool{}, lost: map[string]gone{}}
		}
		o := of[key]
		if e.Unsure {
			continue
		}
		o.closings = append(o.closings, closingsIn(&e)...)
		if isEdit {
			continue
		}
		if notWhole(&e) != "" {
			continue // Nobody knows who had what after it.
		}
		next := accessBy(&e)
		if next != "" && next != o.now && lateFor(i, next) {
			if !o.had[next] { // It is known from now on, also as something that nobody had.
				o.had[next] = false
			}
			next = ""
		}
		if o.now != "" && next != o.now {
			lost := gone{e.Timestamp, "Taken away " + by(&e)}
			if e.Action == membershipExpired {
				lost.by = fmt.Sprintf("Its end came (event %d)", e.Seq)
			}
			for _, c := range o.closings {
				if c.what == o.now {
					lost.by = "Taken away " + byAt(c.by, c.Time)
				}
			}
			o.lost[o.now] = lost
		}
		if next != "" {
			say := func(format string, values ...any) {
				if !s.before(&e) {
					all = append(all, fmt.Sprintf(format, values...))
				}
			}
			lost, back := o.lost[next]
			if back {
				say("%s: gone from %s to %s. %s, given back %s", text(next), at(lost.since), at(e.Timestamp), lost.by, by(&e))
				delete(o.lost, next)
			}
			said := map[string]bool{}
			for _, c := range o.closings {
				switch {
				case said[c.what]:
				case c.what == next && next == o.now:
					say("%s: taken back %s, and given again before event %d was written. No event says that it was gone, so chorister may not have looked in between",
						text(c.what), byAt(c.by, c.Time), e.Seq)
				case c.what != next && len(o.had) > 0 && !o.had[c.what]:
					say("%s: declared, and taken back %s. Nobody had it, because chorister gives access only after an event about it", text(c.what), byAt(c.by, c.Time))
				}
				said[c.what] = true
			}
			o.had[next], o.closings = true, nil
		}
		o.now = next
	}
	return all
}

// comingsAndGoings is the end of the part about access.
func (s *summary) comingsAndGoings() {
	if all := s.comings(); len(all) > 0 {
		s.line("Access that was gone for a while, or that somebody took back and gave again. In production, what an old and a new role both allow stayed:\n")
		s.list(all)
	}
}
