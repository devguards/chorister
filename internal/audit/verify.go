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

package audit

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// minRetention is the shortest retention period Loki accepts.
const minRetention = 24 * time.Hour

// Line is one line of the log and the time Loki filed it under.
type Line struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Excerpt is a part of the log with what is needed to check it, also later and
// without the cluster.
type Excerpt struct {
	// From is the start of the period. Whole says that it is before event 1.
	From  time.Time `json:"from"`
	Whole bool      `json:"whole"`
	// Read is when the log was read.
	Read time.Time `json:"read"`
	// Head and After are what the cluster knew before and after it was read.
	Head  *Head  `json:"head"`
	After *Head  `json:"after"`
	Lines []Line `json:"lines"`
	// Earlier are events from before the period that say what was wrong and who had access when
	// it began, and whether an application with the same name was deleted. They are picked out, so nothing shows whether others are missing between them.
	Earlier []Line `json:"earlier,omitempty"`
}

// Verify is VerifyChain with the clock at the time the log was read, so that the
// result is the same whenever it is called.
func (e *Excerpt) Verify() *ChainReport {
	r := verifyChain(e.Lines, e.Earlier, e.Head, e.After, e.From, e.Read, e.Whole)
	for _, line := range e.Earlier {
		var c chained
		if _, intact := unseal(line.Text); json.Unmarshal([]byte(line.Text), &c) != nil || !intact || e.Head != nil && c.Chain != e.Head.Chain {
			r.problem("changed", "an event from before the period, filed at %s, does not match its hash or is from another cluster", stamp(line.Time))
		}
	}
	n := 0
	for _, line := range e.Earlier {
		if !IsRest(line.Text) {
			n++
		}
	}
	if n > 0 {
		r.note("%d event(s) from before the period say what was wrong or who had access when it began. Each matches its hash or is named as a problem, "+
			"but nothing shows whether others are missing there. A longer period does", n)
	}
	return r
}

// EarlierRecords returns the events from before the period, oldest first. One that goes on in the
// period is not among them, but among Records.
func (e *Excerpt) EarlierRecords() []Record {
	inside := map[uint64]bool{}
	for _, line := range e.Lines {
		inside[NumberOf(line.Text)] = true
	}
	return slices.DeleteFunc(recordsIn(e.Earlier, nil), func(r Record) bool { return r.Seq > 0 && inside[r.Seq] })
}

// Begun returns the numbers of the events of which the first lines are neither in the period nor
// among the earlier ones.
func (e *Excerpt) Begun() []uint64 {
	there, begun := map[uint64]bool{}, map[uint64]bool{}
	for _, line := range slices.Concat(e.Earlier, e.Lines) {
		var c chained
		if json.Unmarshal([]byte(line.Text), &c) != nil || c.Seq == 0 {
			continue
		}
		there[c.Seq] = true
		if c.First > 0 {
			begun[c.First] = true
		}
	}
	return slices.DeleteFunc(sortedKeys(begun), func(seq uint64) bool { return there[seq] })
}

// Unfinished returns the numbers of the events with several lines of which some aren't here.
func (e *Excerpt) Unfinished() []uint64 {
	has, needs := map[uint64]int{}, map[uint64]int{}
	for _, line := range slices.Concat(e.Earlier, e.Lines) {
		var c chained
		if json.Unmarshal([]byte(line.Text), &c) == nil && c.Parts > 1 {
			has[c.number()]++
			needs[c.number()] = c.Parts
		}
	}
	return slices.DeleteFunc(sortedKeys(needs), func(seq uint64) bool { return has[seq] >= needs[seq] })
}

// Event returns the event that begins in this line, with what its other lines in e say. ok is false
// if the line is no event.
func (e *Excerpt) Event(line string) (event Event, ok bool) {
	var c chained
	if json.Unmarshal([]byte(line), &c) != nil {
		return Event{}, false
	}
	all := []link{{chained: c}}
	if c.Parts > 1 {
		for _, other := range e.Lines {
			var o chained
			if json.Unmarshal([]byte(other.Text), &o) != nil || o.Chain != c.Chain || o.First != c.Seq {
				continue
			}
			if _, intact := unseal(other.Text); intact {
				all = append(all, link{chained: o})
			}
		}
	}
	event, _ = together(all)
	return event, true
}

// Record is an event with its number, which is 0 if it has none.
type Record struct {
	Event
	Seq uint64
	// Logged is when Loki took it, which can be long after Timestamp. It is zero if Loki doesn't have it yet.
	Logged time.Time
}

// Records returns the events, oldest first, also those that Loki doesn't have yet. One with
// several lines is put together. One that chorister wrote again after it died counts once, see
// repeats. Lines that aren't events are left out: Verify names them.
func (e *Excerpt) Records() []Record {
	lines := slices.Clone(e.Lines)
	if e.Head != nil {
		for _, text := range e.Head.Pending {
			lines = append(lines, Line{Text: text})
		}
	}
	return recordsIn(lines, e.Earlier)
}

// recordsIn returns the events of the lines. Those that began before get the lines that are missing from earlier.
func recordsIn(lines, earlier []Line) []Record {
	type event struct{ chain, number string }
	parts := map[event][]link{} // the lines of each event that has several
	seen := map[string]bool{}
	var records []Record
	var links []link
	add := func(line Line, e event, c chained, hash string) {
		parts[e] = append(parts[e], link{chained: c, hash: hash, filed: line.Time})
	}
	for i, line := range slices.Concat(lines, earlier) {
		var c chained
		if seen[line.Text] || json.Unmarshal([]byte(line.Text), &c) != nil {
			continue
		}
		seen[line.Text] = true
		hash, intact := unseal(line.Text)
		if c.Parts > 1 && c.Seq > 0 {
			// One that was changed can say that it belongs anywhere. Only what it says of itself stays then.
			e := event{c.Chain, fmt.Sprint(c.number())}
			if intact && (i < len(lines) || parts[e] != nil) {
				add(line, e, c, hash)
			} else if i < len(lines) && c.First == 0 {
				event, _ := together([]link{{chained: c}})
				records = append(records, Record{Event: event, Seq: c.Seq, Logged: line.Time})
			}
			continue
		}
		if i >= len(lines) {
			continue
		}
		if intact {
			links = append(links, link{chained: c, hash: hash})
		}
		c.Event, _ = together([]link{{chained: c}})
		records = append(records, Record{Event: c.Event, Seq: c.Seq, Logged: line.Time})
	}
	for _, all := range parts {
		one := all[0]
		one.Event, _ = together(all)
		one.Seq = one.number()
		logged := all[0].filed
		for _, l := range all {
			if l.filed.IsZero() || !logged.IsZero() && l.filed.After(logged) {
				logged = l.filed
			}
		}
		links = append(links, one)
		if !slices.ContainsFunc(records, func(r Record) bool { return r.Seq == one.Seq }) { // else its first line was changed
			records = append(records, Record{Event: one.Event, Seq: one.Seq, Logged: logged})
		}
	}
	slices.SortStableFunc(records, func(a, b Record) int {
		if a.Seq > 0 && b.Seq > 0 {
			return cmp.Compare(a.Seq, b.Seq)
		}
		return a.Timestamp.Compare(b.Timestamp)
	})
	again := repeats(links)
	return slices.DeleteFunc(records, func(r Record) bool { return r.Seq > 0 && again[r.Seq] > 0 })
}

// repeats returns the numbers of the events that chorister wrote a second time, with the number
// of the first. It does that when it dies before it could save that an event is written, or
// what it is about. They have the same ID then, and are about the same thing.
//
// Only events with an intact hash count, and none whose number occurs twice. Otherwise somebody
// who can write to Loki could make others disappear by taking their ID. Links are events that are
// put together. One of which lines are missing repeats the one that has all of them, wherever that is.
func repeats(links []link) map[uint64]uint64 {
	links = slices.Clone(links)
	slices.SortStableFunc(links, func(a, b link) int { return cmp.Compare(a.Seq, b.Seq) })
	type incident struct{ chain, id, action, resource, domain string }
	first, partial, again := map[incident]uint64{}, map[incident]bool{}, map[uint64]uint64{}
	for i, l := range links {
		if l.ID == "" || l.Seq == 0 || i > 0 && links[i-1].Seq == l.Seq || i+1 < len(links) && links[i+1].Seq == l.Seq {
			continue
		}
		about := incident{l.Chain, l.ID, l.Action, l.Resource, l.Domain}
		seq, ok := first[about]
		switch {
		case !ok:
			first[about] = l.Seq
			partial[about] = l.Details[DetailLinesMissing] != ""
		case partial[about] && l.Details[DetailLinesMissing] == "":
			again[seq] = l.Seq
			for other, of := range again {
				if of == seq {
					again[other] = l.Seq
				}
			}
			first[about], partial[about] = l.Seq, false
		default:
			again[l.Seq] = seq
		}
	}
	return again
}

// ChainReport is the result of checking a log against itself and its head.
type ChainReport struct {
	// Verified counts the events that carry an intact hash and that the cluster
	// knows of. One that was written twice counts once, and so does one with several lines. One
	// of which lines are missing doesn't.
	Verified int `json:"verified"`
	// Problems are signs that the log is not what chorister wrote.
	Problems []ChainProblem `json:"problems"`
	// Notes say what the check could not see.
	Notes []string `json:"notes"`
	// Head is the last event the cluster knows of, if it knows any.
	HeadSeq  uint64 `json:"headSeq,omitempty"`
	HeadHash string `json:"headHash,omitempty"`
}

// ChainProblem is one place where the log is wrong.
type ChainProblem struct {
	// Kind is one of
	//   - changed: an event doesn't match its hash
	//   - missing: an event is not in the log
	//   - expired: the oldest events are not in the log, and Loki's retention may
	//     be the reason
	//   - added: an event the cluster never wrote
	//   - foreign: events that carry the ID of another cluster
	//   - conflict: two different events have the same number, or the cluster
	//     remembers another one
	//   - order: an event doesn't follow the one before it
	//   - unchained: an event without a hash from a time when all had one
	//   - unreadable: a line that isn't an event
	//   - incomplete: an event has several lines, and some are not in the log
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// KindExpired is the one kind of problem that can be accepted.
const KindExpired = "expired"

// AcceptExpired turns the problem that the oldest events are gone into a note,
// for a caller who knows that Loki's retention removed them.
func (r *ChainReport) AcceptExpired() {
	r.Problems = slices.DeleteFunc(r.Problems, func(p ChainProblem) bool {
		if p.Kind != KindExpired {
			return false
		}
		r.note("accepted: %s", p.Detail)
		return true
	})
}

func (r *ChainReport) problem(kind, format string, args ...any) {
	r.Problems = append(r.Problems, ChainProblem{Kind: kind, Detail: fmt.Sprintf(format, args...)})
}

func (r *ChainReport) note(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

// link is an event with an intact hash.
type link struct {
	chained
	hash  string
	filed time.Time // when Loki got it
}

// VerifyChain checks the lines filed since from. head must have been read before
// the lines, and after once they were read: what the first knows must be in the
// log, and what the second doesn't know must not be. now is when that was. whole
// says that event 1 has to be there too, however old it is.
//
// It finds events that were changed, removed, added or swapped in Loki. It can't
// find a rewrite by someone who also changed the head in the cluster.
func VerifyChain(lines []Line, head, after *Head, from, now time.Time, whole bool) *ChainReport {
	return verifyChain(lines, nil, head, after, from, now, whole)
}

// verifyChain is VerifyChain with lines from before the period, for the events that began there.
func verifyChain(lines, earlier []Line, head, after *Head, from, now time.Time, whole bool) *ChainReport {
	r := &ChainReport{Problems: []ChainProblem{}, Notes: []string{}}
	if head != nil {
		r.HeadSeq, r.HeadHash = head.Seq, head.Hash
		if len(head.Pending) > 0 {
			r.note("%d event(s) are stored in the cluster and not confirmed by Loki yet", len(head.Pending))
			for _, text := range head.Pending {
				lines = append(lines, Line{Time: head.Time, Text: text})
			}
		}
	}

	chains := map[string]map[uint64][]link{} // by cluster, then number
	changed := map[string]map[uint64]bool{}
	var plain []Line // events from before chorister chained them, or added by hand
	for _, line := range lines {
		var e chained
		err := json.Unmarshal([]byte(line.Text), &e)
		hash, intact := unseal(line.Text)
		switch {
		case err != nil:
			r.problem("unreadable", "line filed at %s is not an audit event", stamp(line.Time))
			continue
		case e.Seq == 0 && e.Chain == "":
			plain = append(plain, line)
			continue
		case !intact:
			r.problem("changed", "event %d (%q on %q, %s) does not match its hash", e.Seq, e.Action, e.Resource, stamp(e.Timestamp))
			if changed[e.Chain] == nil {
				changed[e.Chain] = map[uint64]bool{}
			}
			changed[e.Chain][e.Seq] = true
			continue
		}
		if chains[e.Chain] == nil {
			chains[e.Chain] = map[uint64][]link{}
		}
		same := func(l link) bool { return l.hash == hash }
		if !slices.ContainsFunc(chains[e.Chain][e.Seq], same) { // the same event twice is fine
			chains[e.Chain][e.Seq] = append(chains[e.Chain][e.Seq], link{e, hash, line.Time})
		}
	}

	if head == nil {
		r.problem("missing", "the cluster has no end of a log in ConfigMap %s/%s, so nothing shows which events belong in the log",
			headNamespace, HeadName)
		for _, id := range sortedKeys(chains) {
			r.checkLinks(chains[id], changed[id])
		}
		if len(plain) > 0 {
			r.note("%d event(s) have no hash", len(plain))
		}
		return r
	}

	for _, id := range sortedKeys(chains) {
		if id != head.Chain {
			r.problem("foreign", "%d event(s) carry the ID of another cluster (%s, this one is %s): they were added by hand, "+
				"or two clusters write to the same Loki", len(chains[id]), id, head.Chain)
		}
	}
	own := chains[head.Chain]
	r.checkNewer(own, head, after)
	r.checkLinks(own, changed[head.Chain])
	r.checkParts(own, earlier, head)
	r.checkStart(own, changed[head.Chain], head, from, now, whole)
	r.checkEnd(own, changed[head.Chain], head, from)
	r.checkPlain(plain, head.Began, from)
	for _, seq := range sortedKeys(own) {
		for _, e := range own[seq] {
			if gap, ok := e.Gap(); ok {
				r.note("nobody recorded what happened %s, because chorister ran without the log, see event %d", gap, seq)
			}
		}
	}
	if !head.Without.IsZero() {
		r.note("nobody records what happens since %s, because chorister runs without the log", stamp(head.Without))
	}
	return r
}

// checkNewer judges the events that are newer than head, and takes them out:
// nothing shows yet whether they are the ones the cluster wrote.
func (r *ChainReport) checkNewer(events map[uint64][]link, head, after *Head) {
	if after == nil || after.Chain != head.Chain || after.Seq < head.Seq {
		r.problem("conflict", "ConfigMap %s/%s was removed or set back while the log was being read", headNamespace, HeadName)
		after = head
	}
	var meanwhile, added []uint64
	for _, seq := range sortedKeys(events) {
		if seq <= head.Seq {
			continue
		}
		if seq <= after.Seq {
			meanwhile = append(meanwhile, seq)
		} else {
			added = append(added, seq)
		}
		delete(events, seq)
	}
	if n := len(meanwhile); n > 0 {
		r.note("%s written while the log was being read, and not checked yet", eventRange(meanwhile[0], meanwhile[n-1], "was", "were"))
	}
	if n := len(added); n > 0 {
		r.problem("added", "%s in the log, but the last one the cluster wrote is event %d", eventRange(added[0], added[n-1], "is", "are"), after.Seq)
	}
}

// checkLinks checks that each event follows the one before.
func (r *ChainReport) checkLinks(events map[uint64][]link, changed map[uint64]bool) {
	seqs := sortedKeys(events)
	links := make([]link, 0, len(seqs))
	for _, seq := range seqs {
		for _, l := range events[seq] {
			if l.Parts <= 1 { // for the others see checkParts
				links = append(links, l)
			}
			if l.First > 0 {
				r.Verified-- // It is counted with its first line.
			}
		}
	}
	again := repeats(links)
	r.Verified -= len(again)
	for _, seq := range sortedKeys(again) {
		r.note("event %d is event %d once more, and counts once: chorister was stopped before it could save that it had written it", seq, again[seq])
	}
	for i, seq := range seqs {
		r.Verified += len(events[seq])
		if len(events[seq]) > 1 {
			r.problem("conflict", "there are %d different events with number %d", len(events[seq]), seq)
		}
		if seq == 1 && events[seq][0].Prev != "" {
			r.problem("order", "event 1 claims an event before it")
		}
		if i == 0 {
			continue
		}
		before := seqs[i-1]
		if seq != before+1 {
			// Nobody else knows what happened between these two.
			r.missing(before+1, seq-1, changed, fmt.Sprintf(". The one before is from %s, the one after from %s",
				stamp(events[before][0].Timestamp), stamp(events[seq][0].Timestamp)))
			continue
		}
		for _, e := range events[seq] {
			if !slices.ContainsFunc(events[before], func(l link) bool { return l.hash == e.Prev }) {
				r.problem("order", "event %d does not follow the event %d that is in the log", seq, before)
			}
		}
	}
}

// checkParts looks whether the events that have several lines are whole. A line that is missing is
// missing in the chain, too. Without a gap there, chorister stopped before it had written the rest.
func (r *ChainReport) checkParts(events map[uint64][]link, earlier []Line, head *Head) {
	parts := map[uint64][]link{}
	for _, seq := range sortedKeys(events) {
		for _, l := range events[seq] {
			if l.Parts > 1 {
				parts[l.number()] = append(parts[l.number()], l)
			}
		}
	}
	for _, line := range earlier {
		var c chained
		if _, intact := unseal(line.Text); intact && json.Unmarshal([]byte(line.Text), &c) == nil && c.Chain == head.Chain && parts[c.number()] != nil && events[c.Seq] == nil {
			parts[c.number()] = append(parts[c.number()], link{chained: c})
		}
	}
	whole := make([]link, 0, len(parts))
	for _, seq := range sortedKeys(parts) {
		one := parts[seq][0]
		one.Event, _ = together(parts[seq])
		one.Seq = seq
		whole = append(whole, one)
	}
	again := repeats(whole)
	oldest := uint64(0)
	if seqs := sortedKeys(events); len(seqs) > 0 {
		oldest = seqs[0]
	}
	for _, one := range whole {
		first := one.Seq
		_, missing := together(parts[first])
		if other := again[first]; missing == 0 && other > 0 {
			r.Verified--
			r.note("event %d is event %d once more, and counts once: chorister was stopped before it could save that it had written it", first, other)
		}
		if missing == 0 {
			continue
		}
		if events[first] != nil {
			r.Verified--
		}
		gap := false
		for seq := max(first, oldest); seq <= head.Seq && !gap; seq++ {
			gap = events[seq] == nil
		}
		has := one.Parts - missing
		switch {
		case gap || first >= oldest && events[first] == nil || len(parts[first]) > one.Parts:
			r.problem("incomplete", "event %d (%q on %q) has %d lines, and %d of them are not in the log, or not as chorister wrote them. Nobody knows all that it said",
				first, one.Action, one.Resource, one.Parts, missing)
		case first < oldest:
			r.note("event %d (%q on %q) has %d lines, and the first of them are older than the period or were removed. A longer period shows it", first, one.Action, one.Resource, one.Parts)
		case head.Unfinished != nil && head.Unfinished.First == first:
			r.note("event %d (%q on %q) is not written to its end yet: %d of its %d lines are in the log. What it is about waits until chorister has written the others, or all of it anew", first, one.Action, one.Resource, has, one.Parts)
		case again[first] > 0:
			r.note("event %d is not written to its end, %d of its %d lines are in the log: chorister was stopped, and it is in the log once more, as event %d", first, has, one.Parts, again[first])
		default:
			r.note("event %d (%q on %q) is not written to its end: %d of its %d lines are in the log, and nothing was taken out. "+
				"chorister was stopped or could not reach Loki. What it is about waited for the log, and other events say what came of it", first, one.Action, one.Resource, has, one.Parts)
		}
	}
}

// checkStart checks that the log is there from event 1 on, or says that it can't.
func (r *ChainReport) checkStart(events map[uint64][]link, changed map[uint64]bool, head *Head, from, now time.Time, whole bool) {
	if head.StdoutOnly > 0 {
		r.note("events 1 to %d were written only to the controller's output, because there was no Loki yet", head.StdoutOnly)
	}
	// The time is there to be compared with the retention period: this check doesn't
	// know that, and only people can tell whether events so young may be gone.
	oldest := func(seq uint64) string {
		e := events[seq][0]
		return fmt.Sprintf("The oldest one left, event %d, is from %s, and Loki filed it at %s", seq, stamp(e.Timestamp), stamp(e.filed))
	}
	first := head.StdoutOnly + 1
	seqs := sortedKeys(events)
	if len(seqs) == 0 || seqs[0] <= first {
		return // with no event at all, checkEnd has something to say
	}
	if !whole && head.Began.Before(from) {
		r.note("events before %d were not checked: they are older than %s or were removed, this check can't tell which. %s",
			seqs[0], stamp(from), oldest(seqs[0]))
		return
	}
	// Retention removes the oldest events only, and none of the last day.
	end := first
	for end < seqs[0] && !changed[end] {
		end++
	}
	if end > first && now.Sub(head.Began) > minRetention {
		r.problem(KindExpired, "%s in the log. Loki's retention may have removed them, or somebody did: this check can't tell. %s",
			eventRange(first, end-1, "is not", "are not"), oldest(seqs[0]))
		first = end
	}
	r.missing(first, seqs[0]-1, changed, fmt.Sprintf(". The log began at %s, the one after is from %s", stamp(head.Began), stamp(events[seqs[0]][0].Timestamp)))
}

// checkEnd checks that the last event the cluster knows of is there.
func (r *ChainReport) checkEnd(events map[uint64][]link, changed map[uint64]bool, head *Head, from time.Time) {
	seqs := sortedKeys(events)
	at, found := events[head.Seq]
	switch {
	case found && !slices.ContainsFunc(at, func(l link) bool { return l.hash == head.Hash }):
		r.problem("conflict", "event %d in the log is not the one the cluster wrote", head.Seq)
	case found:
	case len(seqs) > 0:
		// Also if the last event is older than the period: then those before it
		// have no place in the period either.
		last := seqs[len(seqs)-1]
		r.missing(last+1, head.Seq, changed, fmt.Sprintf(". The one before is from %s, and the last of them from %s", stamp(events[last][0].Timestamp), stamp(head.Time)))
	case head.Time.Before(from):
		r.note("nothing to check since %s: the last event the cluster wrote, event %d, is from %s", stamp(from), head.Seq, stamp(head.Time))
	default:
		r.problem("missing", "the cluster wrote event %d at %s, but the log has none of its events", head.Seq, stamp(head.Time))
	}
}

// missing reports events first to last, unless a changed event stands in their place. when says from
// what time they are.
func (r *ChainReport) missing(first, last uint64, changed map[uint64]bool, when string) {
	for _, seq := range sortedKeys(changed) {
		if seq < first || seq > last {
			continue
		}
		if seq > first {
			r.problem("missing", "%s in the log%s", eventRange(first, seq-1, "is not", "are not"), when)
		}
		first = seq + 1
	}
	if first <= last {
		r.problem("missing", "%s in the log%s", eventRange(first, last, "is not", "are not"), when)
	}
}

// checkPlain judges events without a hash. Older versions of chorister wrote
// them, but none since the chain began.
func (r *ChainReport) checkPlain(plain []Line, began, from time.Time) {
	old := 0
	for _, line := range plain {
		var e Event
		_ = json.Unmarshal([]byte(line.Text), &e) // it could be read before
		if line.Time.Before(began) && e.Timestamp.Before(began) {
			old++
			continue
		}
		r.problem("unchained", "line filed at %s (%q, dated %s) has no hash, although chorister adds them since %s",
			stamp(line.Time), e.Action, stamp(e.Timestamp), stamp(began))
	}
	if old > 0 {
		r.note("%d event(s) without a hash are filed between %s and %s, when chorister began to add them. They can't be verified: "+
			"anyone who can write to Loki could have added or changed them", old, stamp(from), stamp(began))
	}
}

func eventRange(first, last uint64, one, many string) string {
	if first == last {
		return fmt.Sprintf("event %d %s", first, one)
	}
	return fmt.Sprintf("events %d to %d %s", first, last, many)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func sortedKeys[K interface{ ~string | ~uint64 }, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
