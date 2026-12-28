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
	"maps"
	"slices"
	"strings"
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
	// Known are the hashes that the lines of Earlier with these numbers have to have, see Connect. Whoever read the log
	// found them, going back from Head. So they are as good as Head is, which only the cluster can confirm, too.
	Known map[uint64]string `json:"known,omitempty"`
	// Before is what whoever read the log found when they looked for the line that the first one of the period follows. It is nil if
	// there was none to look for, or if an older chorister read the log, which didn't look.
	Before *Before `json:"before,omitempty"`
	// Proof are lines that show which of the others are real, and count as no events. Only "admin audit" needs them.
	Proof []Line `json:"-"`

	found *found // see trail
}

// Verify checks the lines, with the clock at the time the log was read, so that the result is the
// same whenever it is called. Head must have been read before the lines, and After once they were
// read: what the first knows must be in the log, and what the second doesn't know must not be.
//
// It finds events that were changed, removed, added or swapped in Loki. It can't
// find a rewrite by someone who also changed the head in the cluster.
func (e *Excerpt) Verify() *ChainReport {
	t := e.trail()
	r := e.verifyChain(t)
	n := 0
	for _, line := range e.Earlier {
		if !IsRest(line.Text) {
			n++
		}
	}
	if n > 0 {
		r.note("%d event(s) from before the period say what was wrong or who had access when it began. Each is one that the cluster wrote or is named here, "+
			"but nothing shows whether others are missing there. A longer period does", n)
	}
	if e.Head == nil {
		return r
	}
	for _, one := range t.doubtful() {
		switch {
		case !one.intact || one.Chain != e.Head.Chain:
			r.problem("changed", "an event from before the period, filed at %s, does not match its hash or is from another cluster", stamp(one.filed))
		case one.Seq == 0 || one.Seq > t.last:
			r.problem("added", "%s, from before the period, is in the log, but the cluster wrote no event with that number", one)
		case one.added && t.known[one.Seq] == "":
			r.problem("added", "%s, from before the period, says that it goes on with event %d, which can't be", one, one.First)
		case one.added:
			r.problem("conflict", "%s, from before the period, isn't the event %d that the cluster wrote: somebody added it. It doesn't count", one, one.Seq)
		default:
			r.problem("conflict", "%s, from before the period, has the number of another event, and nothing here shows which one the cluster wrote", one)
		}
	}
	doubtful := e.Doubtful()
	if names, n := t.named(func(l *entry) bool { return l.loose && !l.inside && !l.proof && !doubtful[l.text] }); n > 0 {
		r.problem("unproven", "%d line(s) from before the period don't lead to the end of the log, because lines after them are missing or were changed. "+
			"Either Loki lost those or its retention removed them, or somebody took them out, or somebody added these: this check can't tell, so they don't count: %s", n, names)
	}
	return r
}

// doubtful returns the lines from before the period that Verify names as a problem.
func (t *trail) doubtful() (lines []*entry) {
	for _, one := range t.earlier {
		if !one.old && (one.added || !one.intact || len(t.places[place{one.Chain, one.Seq}]) > 1) {
			lines = append(lines, one)
		}
	}
	return lines
}

// Doubtful returns the lines of Earlier that Verify names as a problem.
func (e *Excerpt) Doubtful() map[string]bool {
	lines := map[string]bool{}
	for _, one := range e.trail().doubtful() {
		lines[one.text] = true
	}
	return lines
}

// String says which line it is, for somebody who looks for it in the log.
func (e *entry) String() string {
	return fmt.Sprintf("the line filed at %s that says it is event %d (%q on %q by %q)", stamp(e.filed), e.Seq, e.Action, e.Resource, e.Actor)
}

// EarlierRecords returns the events from before the period, oldest first. One that goes on in the
// period is not among them, but among Records.
func (e *Excerpt) EarlierRecords() []Record {
	return e.trail().records(e.Head == nil, false)
}

// Begun returns the numbers of the events of which the first lines are neither in the period nor
// among the earlier ones.
func (e *Excerpt) Begun() (begun []uint64) {
	t := e.trail()
	for _, at := range t.eventPlaces() {
		goesOn := slices.ContainsFunc(t.events[at], func(l *entry) bool { return l.inside && l.First > 0 })
		// One in the period that nothing connects with the end of the log can be invented.
		if goesOn && !slices.ContainsFunc(t.events[at], func(l *entry) bool { return l.First == 0 && l.intact && (!l.inside || l.real || e.Head == nil) }) {
			begun = append(begun, at.seq)
		}
	}
	return begun
}

// Beginnings returns the events by the text of the line they begin in. There is more than one for a line if
// lines were added that say that they go on with it. A line that isn't as chorister wrote it says so in its event.
func (e *Excerpt) Beginnings() map[string][]Event {
	t, begin := e.trail(), map[string][]Event{}
	for _, at := range t.eventPlaces() {
		for _, v := range t.versions(at) {
			for _, l := range v.lines {
				if l.First == 0 {
					begin[l.text] = append(begin[l.text], v.event)
				}
			}
		}
	}
	for _, one := range t.all {
		if begin[one.text] == nil {
			begin[one.text] = []Event{t.version(place{one.Chain, one.Seq}, []*entry{one}).event}
		}
	}
	return begin
}

// Between returns numbers of lines that aren't here and stand between those of one event. They are needed to
// put an event together if there are more lines than it has.
func (e *Excerpt) Between() (numbers []uint64) {
	const most = 500 // An invented line can have any number.
	t := e.trail()
	for _, at := range t.eventPlaces() {
		if len(t.versions(at)) < 2 {
			continue
		}
		last := at.seq
		for _, l := range t.events[at] {
			last = max(last, min(l.Seq, at.seq+most))
		}
		for seq := at.seq + 1; seq < last; seq++ {
			if t.places[place{at.chain, seq}] == nil {
				numbers = append(numbers, seq)
			}
		}
	}
	return numbers
}

// Long returns the numbers of the events that have several lines.
func (e *Excerpt) Long() (numbers []uint64) {
	t := e.trail()
	for _, at := range t.eventPlaces() {
		if t.events[at][0].Parts > 1 {
			numbers = append(numbers, at.seq)
		}
	}
	return numbers
}

// EarlierNumbers returns the numbers of the lines in Earlier. Another line with such a number
// shows that somebody added one of them.
func (e *Excerpt) EarlierNumbers() []uint64 {
	numbers := map[uint64]bool{}
	t := e.trail()
	for _, line := range e.Earlier {
		if one := t.read[line.Text]; one.broken == nil && one.Seq > 0 {
			numbers[one.Seq] = true
		}
	}
	return sortedKeys(numbers)
}

// EarlierSince returns when Loki filed the oldest line of Earlier that has a number, or zero.
func (e *Excerpt) EarlierSince() (since time.Time) {
	for _, line := range e.Earlier {
		if NumberOf(line.Text) > 0 && (since.IsZero() || line.Time.Before(since)) {
			since = line.Time
		}
	}
	return since
}

// Record is an event with its number, which is 0 if it has none.
type Record struct {
	Event
	Seq uint64
	// Logged is when Loki took it, which can be long after Timestamp. It is zero if Loki doesn't have it yet.
	Logged time.Time
	// Unsure says that nothing shows even who did what: every line of it was changed, or somebody may have added it.
	Unsure bool
	// Unproven says that it stands before a line that is missing or was changed. So nothing shows that chorister wrote
	// it, but nothing speaks against it either. If that made it Unsure, one lost line would leave nothing of all that is older.
	Unproven bool
}

// Records returns the events, oldest first, also those that Loki doesn't have yet. One with
// several lines is put together. One that chorister wrote again after it died counts once, see
// repeats. Lines that chorister can't have written are left out: Verify names them. See trail.
func (e *Excerpt) Records() []Record {
	return e.trail().records(e.Head == nil, true)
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
	// Holes are the places after which an event of the period is missing or was changed: when the one before it was. It is zero if
	// there is none before it in the period.
	Holes []time.Time `json:"-"`
}

// ChainProblem is one place where the log is wrong.
type ChainProblem struct {
	// Kind is one of
	//   - changed: an event doesn't match its hash
	//   - missing: an event is not in the log. Loki's retention can only be the reason if it was stopped halfway, see holeOf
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
	//   - unproven: an event from before the period may be one that chorister wrote, or not, or the last one from before it is gone, and
	//     Loki's retention may be the reason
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

// VerifyChain checks the lines filed since from, see Excerpt.Verify. now is when they were read. whole
// says that event 1 has to be there too, however old it is.
func VerifyChain(lines []Line, head, after *Head, from, now time.Time, whole bool) *ChainReport {
	return (&Excerpt{Lines: lines, Head: head, After: after, From: from, Read: now, Whole: whole}).Verify()
}

// verifyChain checks the lines of the period.
func (x *Excerpt) verifyChain(t *trail) *ChainReport {
	lines, head, after, from := slices.Clone(x.Lines), x.Head, x.After, x.From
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
	isReal := func(seq uint64) bool { return t.known[seq] != "" && t.byHash[t.known[seq]] != nil }

	chains := map[string]map[uint64][]link{} // by cluster, then number
	changed := map[string]map[uint64]bool{}
	var plain []Line // events from before chorister chained them, or added by hand
	for _, line := range lines {
		one := t.read[line.Text]
		e, hash, intact := one.chained, one.hash, one.intact
		switch {
		case one.broken != nil:
			r.problem("unreadable", "line filed at %s is not an audit event", stamp(line.Time))
			continue
		case e.Seq == 0 && e.Chain == "":
			plain = append(plain, line)
			continue
		case !intact && head != nil && e.Chain == head.Chain && isReal(e.Seq):
			r.problem("changed", "%s does not match its hash. The real event %d is in the log, so somebody added this one. It doesn't count", &entry{link: link{chained: e, filed: line.Time}}, e.Seq)
			continue
		case !intact:
			r.problem("changed", "event %d (%q on %q, %s) does not match its hash", e.Seq, e.Action, e.Resource, stamp(e.Timestamp))
			if changed[e.Chain] == nil {
				changed[e.Chain] = map[uint64]bool{}
			}
			changed[e.Chain][e.Seq] = true
			continue
		case head != nil && e.Chain == head.Chain && isReal(e.Seq) && t.known[e.Seq] != hash:
			r.problem("conflict", "%s isn't the event %d that the cluster wrote, which is in the log too: somebody added it. It doesn't count", &entry{link: link{chained: e, filed: line.Time}}, e.Seq)
			continue
		case head != nil && e.Chain == head.Chain && e.Seq == 0:
			r.problem("added", "%s is in the log, but the cluster wrote no event with that number", &entry{link: link{chained: e, filed: line.Time}})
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
			r.checkLinks(chains[id], changed[id], 0, x.Read)
			r.checkParts(t, id, chains[id], nil)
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
	r.checkLinks(own, changed[head.Chain], head.StdoutOnly, x.Read)
	r.checkParts(t, head.Chain, own, head)
	r.checkEarly(t, head)
	r.checkLoose(t)
	// What is there from before there was a Loki shows nothing about the others.
	since := maps.Clone(own)
	maps.DeleteFunc(since, func(seq uint64, _ []link) bool { return seq <= head.StdoutOnly })
	r.checkStart(since, changed[head.Chain], x, t)
	r.checkEnd(since, changed[head.Chain], head, from, x.Read)
	r.checkPlain(plain, head.Began, from)
	r.checkRecorded(own, head)
	return r
}

// checkRecorded names the times in which chorister ran without the log.
func (r *ChainReport) checkRecorded(events map[uint64][]link, head *Head) {
	for _, seq := range sortedKeys(events) {
		for _, e := range events[seq] {
			if gap, ok := e.Gap(); ok {
				r.note("nobody recorded what happened %s, because chorister ran without the log, see event %d", gap, seq)
			}
		}
	}
	if !head.Without.IsZero() {
		r.note("nobody records what happens since %s, because chorister runs without the log", stamp(head.Without))
	}
}

// checkNewer judges the events that are newer than head, and takes them out:
// nothing shows yet whether they are the ones the cluster wrote.
func (r *ChainReport) checkNewer(events map[uint64][]link, head, after *Head) {
	if after == nil || after.Chain != head.Chain || after.Seq < head.Seq {
		r.problem("conflict", "ConfigMap %s/%s was removed or set back while the log was being read", headNamespace, HeadName)
		after = head
	}
	var meanwhile, added []uint64
	var claims []*entry
	for _, seq := range sortedKeys(events) {
		if seq <= head.Seq {
			continue
		}
		if seq <= after.Seq {
			meanwhile = append(meanwhile, seq)
		} else {
			added = append(added, seq)
			for _, one := range events[seq] {
				claims = append(claims, &entry{link: one})
			}
		}
		delete(events, seq)
	}
	if n := len(meanwhile); n > 0 {
		r.note("%s written while the log was being read, and not checked yet", eventRange(meanwhile[0], meanwhile[n-1], "was", "were"))
	}
	if n := len(added); n > 0 {
		names, _ := listed(claims)
		r.problem("added", "%s in the log, but the last one the cluster wrote is event %d: %s", eventRange(added[0], added[n-1], "is", "are"), after.Seq, names)
	}
}

// checkEarly names the lines from before there was a Loki. chorister gives the oldest up while it waits for one
// (StdoutOnly). Loki can have some of them all the same, if it took them and answered too late. Such a line looks the same
// as one that somebody added: nothing leads to it, because others are missing between it and the ones that Loki has for sure.
func (r *ChainReport) checkEarly(t *trail, head *Head) {
	if names, n := t.named(func(l *entry) bool { return l.early && !l.proof }); n > 0 {
		r.note("%d line(s) in the log have a number up to %d. chorister gave those events up, because there was no Loki yet that said it has them. "+
			"Either one took these and answered too late, or somebody added them: this check can't tell, so they don't count. Compare them with the controller's output: %s",
			n, head.StdoutOnly, names)
	}
}

// named names the lines that are meant, and says how many those are.
func (t *trail) named(meant func(*entry) bool) (names string, n int) {
	return listed(slices.DeleteFunc(slices.Clone(t.all), func(one *entry) bool { return !meant(one) }))
}

func listed(lines []*entry) (names string, n int) {
	const most = 20
	n = len(lines)
	all := make([]string, 0, most+1)
	for _, one := range lines[:min(n, most)] {
		all = append(all, one.String())
	}
	if n > most {
		all = append(all, fmt.Sprintf("and %d more", n-most))
	}
	return strings.Join(all, "; "), n
}

// checkLoose says which events of the period nothing leads to. The gap, or the changed line, is a problem that has been named.
func (r *ChainReport) checkLoose(t *trail) {
	numbers := map[uint64]bool{}
	for _, one := range t.own {
		if one.loose && one.inside {
			numbers[one.Seq] = true
		}
	}
	if n := len(numbers); n > 0 {
		seqs := sortedKeys(numbers)
		r.note("%d line(s) with the numbers %d to %d stand before one that is missing or was changed, so nothing leads to them from the end of the log. "+
			"Whoever could take that one out could also have written these: they count, but aren't proven", n, seqs[0], seqs[n-1])
	}
}

// checkLinks checks that each event follows the one before. Those up to number early can be missing.
func (r *ChainReport) checkLinks(events map[uint64][]link, changed map[uint64]bool, early uint64, read time.Time) {
	seqs := sortedKeys(events)
	for i, seq := range seqs {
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
			if before <= early {
				continue // checkStart looks at the first one after those.
			}
			// Nobody else knows what happened between these two.
			r.missing(events[before][0].Timestamp, before+1, seq-1, changed, fmt.Sprintf(". The one before is from %s, the one after from %s%s",
				stamp(events[before][0].Timestamp), stamp(events[seq][0].Timestamp), holeOf(events[before][0].filed, read)))
			continue
		}
		for _, e := range events[seq] {
			if !slices.ContainsFunc(events[before], func(l link) bool { return l.hash == e.Prev }) {
				r.problem("order", "event %d does not follow the event %d that is in the log", seq, before)
				r.Holes = append(r.Holes, events[before][0].Timestamp)
			}
		}
	}
}

// checkParts counts the events, and looks whether those that have several lines are whole. A line that is missing is
// missing in the chain, too. Without a gap there, chorister stopped before it had written the rest.
func (r *ChainReport) checkParts(t *trail, chain string, events map[uint64][]link, head *Head) {
	seqs := sortedKeys(events)
	if len(seqs) == 0 {
		return
	}
	oldest, newest := seqs[0], seqs[len(seqs)-1]
	early := uint64(0)
	if head != nil {
		newest, early = head.Seq, head.StdoutOnly
	}
	again := t.repeats(head == nil)
	for _, at := range t.eventPlaces() {
		first := at.seq
		if at.chain != chain || !slices.ContainsFunc(t.events[at], func(l *entry) bool { return l.inside && l.Seq <= newest }) {
			continue
		}
		versions := t.versions(at)
		v := versions[0]
		one, missing := v.lines[0], v.missing
		one.Event = v.event
		if missing == 0 {
			if of := again[first]; of > 0 {
				r.note("event %d is event %d once more, and counts once: chorister was stopped before it could save that it had written it", first, of)
			} else if events[first] != nil && !v.unsure {
				r.Verified++
			}
			continue
		}
		if one.Parts <= 1 {
			continue // It was changed, which has been said.
		}
		gap := false
		for seq := max(first, oldest, early+1); seq <= newest && !gap; seq++ {
			gap = t.places[place{chain, seq}] == nil
		}
		has := one.Parts - missing
		switch {
		case !gap && first <= early:
			r.note("event %d (%q on %q) has %d lines, and %d of them are only in the controller's output, because there was no Loki yet", first, one.Action, one.Resource, one.Parts, missing)
		case gap || len(versions) > 1:
			r.problem("incomplete", "event %d (%q on %q) has %d lines, and %d of them are not in the log, or not as chorister wrote them. Nobody knows all that it said",
				first, one.Action, one.Resource, one.Parts, missing)
		case first < oldest:
			r.note("event %d (%q on %q) has %d lines, and the first of them are older than the period or were removed. A longer period shows it", first, one.Action, one.Resource, one.Parts)
		case head != nil && head.Unfinished != nil && head.Unfinished.First == first:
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
func (r *ChainReport) checkStart(events map[uint64][]link, changed map[uint64]bool, x *Excerpt, t *trail) {
	head := x.Head
	if head.StdoutOnly > 0 {
		r.note("events 1 to %d were written only to the controller's output, because there was no Loki yet", head.StdoutOnly)
	}
	first := head.StdoutOnly + 1
	seqs := sortedKeys(events)
	if len(seqs) == 0 || seqs[0] <= first {
		return // with no event at all, checkEnd has something to say
	}
	at := events[seqs[0]][0]
	oldest := oldestLeft(seqs[0], at.Timestamp, at.filed)
	if !x.Whole && head.Began.Before(x.From) {
		if follows := t.follows(head); x.Before != nil && follows != nil {
			r.checkBefore(x, t, follows, oldest)
			return
		}
		r.note("events before %d were not checked: they are older than %s or were removed, this check can't tell which. %s",
			seqs[0], stamp(x.From), oldest)
		return
	}
	// Retention removes none of the last day. It can leave older ones than it removes, see holeOf, but then the log has those.
	end := first
	for end < seqs[0] && !changed[end] {
		end++
	}
	if end > first && x.Read.Sub(head.Began) > minRetention {
		r.problem(KindExpired, "%s in the log. Loki's retention may have removed them, or somebody did: this check can't tell. %s",
			eventRange(first, end-1, "is not", "are not"), oldest)
		r.Holes = append(r.Holes, time.Time{})
		first = end
	}
	r.missing(time.Time{}, first, seqs[0]-1, changed, fmt.Sprintf(". The log began at %s, the one after is from %s", stamp(head.Began), stamp(at.Timestamp)))
}

// checkEnd checks that the last event the cluster knows of is there.
func (r *ChainReport) checkEnd(events map[uint64][]link, changed map[uint64]bool, head *Head, from, read time.Time) {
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
		r.missing(events[last][0].Timestamp, last+1, head.Seq, changed, fmt.Sprintf(". The one before is from %s, and the last of them from %s%s", stamp(events[last][0].Timestamp), stamp(head.Time), holeOf(events[last][0].filed, read)))
	case head.Time.Before(from):
		r.note("nothing to check since %s: the last event the cluster wrote, event %d, is from %s", stamp(from), head.Seq, stamp(head.Time))
	default:
		r.problem("missing", "the cluster wrote event %d at %s, but the log has none of its events", head.Seq, stamp(head.Time))
		r.Holes = append(r.Holes, time.Time{})
	}
}

// holeOf says whether Loki's retention can have made a hole after an event that was filed then. It removes whole chunks, once their last line is
// old enough, and goes through the days beginning with the newest. If Loki is stopped in between, or can't read a day, older lines stay for a while.
func holeOf(filed, read time.Time) string {
	if read.Sub(filed) <= minRetention {
		return ""
	}
	return ". Loki's retention can leave such a hole if it was stopped halfway, but only among events that are older than its period"
}

// missing reports events first to last, unless a changed event stands in their place. when says from
// what time they are, and after when the one before them was.
func (r *ChainReport) missing(after time.Time, first, last uint64, changed map[uint64]bool, when string) {
	if first <= last {
		r.Holes = append(r.Holes, after)
	}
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
		if isOld(line.Time, e.Timestamp, began) {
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
