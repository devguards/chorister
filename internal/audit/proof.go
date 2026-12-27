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
	"maps"
	"slices"
	"time"
)

// Whoever can write into Loki can add lines that look like those of chorister, with a hash that
// fits. So what a line says of itself shows nothing. What shows that a line is real is the cluster:
// it knows the hash of the last line, that line names the hash of the one before, and so on. A line
// that has the number of such a one and another hash was added by somebody. It is a problem that
// Verify names, and no event: Records has the real one, whole, and not the other.
//
// This goes on down to the first line that is missing. From before the period only some lines are picked out, so
// Connect does it for those, with all lines that stand in between. Below a missing line nobody can tell which of two
// lines is the real one. Then Records has both, and each says so. If there is only one, nothing shows either whether
// chorister wrote it. See Record.Unproven for one in the period. One from before the period is Unsure then: only
// those few say what was so when the period began, and the gap that would warn the reader isn't among the lines.

// entry is one line of the log.
type entry struct {
	link
	text   string
	intact bool  // its hash fits
	inside bool  // in the period, or waiting in the cluster, and not from before the period
	proof  bool  // only there to show which of the others are real
	real   bool  // the cluster knows of it, see above
	old    bool  // from before the log had hashes
	added  bool  // chorister can't have written it, as it is
	loose  bool  // nothing leads to it, because a line after it is missing, or was changed
	early  bool  // from before there was a Loki, and nothing shows whether chorister wrote it, see checkEarly
	broken error // why it can't be read
}

// place is a number in the log of one cluster. An event has that of its first line.
type place struct {
	chain string
	seq   uint64
}

// trail is the log with what shows which of its lines are real.
type trail struct {
	last   uint64            // the newest number that the cluster knows of
	known  map[uint64]string // the hash that the line with a number has to have
	byHash map[string]*entry
	all    []*entry             // that can be read
	put    map[place][]*version // see versions
	own    []*entry             // what may be of this cluster, in the order of the log
	places map[place][]*entry   // of those, the ones with an intact hash
	events map[place][]*entry   // of all in own, by the event that they belong to

	earlier []*entry // all lines from before the period that can be read

	read map[string]*entry // each line by its text, also those that can't be read
	made map[wanted][]Record
}

// found is a trail, and what it was made of.
type found struct {
	*trail
	lines, earlier, proof []Line
	head, after           knows
	pending               []string
	known                 map[uint64]string
	before                Line
}

// knows is what a trail takes from a Head.
type knows struct {
	there           bool
	chain, hash     string
	seq, stdoutOnly uint64
	began           time.Time
}

func (h *Head) knows() (k knows) {
	if h != nil {
		k = knows{true, h.Chain, h.Hash, h.Seq, h.StdoutOnly, h.Began}
	}
	return k
}

// makes returns what a trail of this excerpt is made of.
func (e *Excerpt) makes() *found {
	f := &found{lines: e.Lines, earlier: e.Earlier, proof: e.Proof, head: e.Head.knows(), after: e.After.knows(), known: e.Known}
	if e.Head != nil {
		f.pending = e.Head.Pending
	}
	if e.Before != nil && e.Before.Line != nil {
		f.before = *e.Before.Line
	}
	return f
}

func (f *found) same(as *found) bool {
	return f.head == as.head && f.after == as.after && f.before == as.before && slices.Equal(f.pending, as.pending) && maps.Equal(f.known, as.known) &&
		slices.Equal(f.lines, as.lines) && slices.Equal(f.earlier, as.earlier) && slices.Equal(f.proof, as.proof)
}

// trail finds out which lines are real. Nearly everything that somebody asks about an excerpt needs that, and it reads each line and makes its
// hash. So it is kept, and made again if anything that it was made of is another one: a check must never go by lines that were there before.
func (e *Excerpt) trail() *trail {
	now := e.makes()
	if e.found == nil || !e.found.same(now) {
		now.trail = e.newTrail()
		// Copies, because somebody can change a line in its place.
		now.lines, now.earlier, now.proof = slices.Clone(now.lines), slices.Clone(now.earlier), slices.Clone(now.proof)
		now.pending, now.known = slices.Clone(now.pending), maps.Clone(now.known)
		e.found = now
	}
	return e.found.trail
}

func (e *Excerpt) newTrail() *trail {
	t := &trail{read: map[string]*entry{}, made: map[wanted][]Record{},
		known: map[uint64]string{}, byHash: map[string]*entry{},
		places: map[place][]*entry{}, events: map[place][]*entry{}, put: map[place][]*version{}}
	t.readAll(e)
	if e.Head != nil {
		t.know(e)
	}
	t.sort(e)
	t.weigh(e)
	return t
}

// know marks what the cluster knows of.
func (t *trail) know(e *Excerpt) {
	t.follow(e.Head)
	if e.After != nil && e.After.Chain == e.Head.Chain && e.After.Seq > e.Head.Seq {
		t.follow(e.After)
	}
	for seq, hash := range e.Known {
		if t.known[seq] == "" {
			t.known[seq] = hash
			if one := t.byHash[hash]; one != nil && one.Seq == seq && one.Chain == e.Head.Chain {
				one.real = true
			}
		}
	}
}

// sort finds the lines that may be of this cluster among all, and the ones from before the period.
func (t *trail) sort(e *Excerpt) {
	for _, one := range t.all {
		one.old = e.Head != nil && one.Seq == 0 && one.Chain == "" && isOld(one.filed, one.Timestamp, e.Head.Began)
		if !one.proof && !one.inside {
			t.earlier = append(t.earlier, one)
		}
		if one.added = !e.mayBeOwn(one, t); !one.proof && !one.added {
			t.own = append(t.own, one)
		}
	}
	for _, one := range t.own {
		if at := (place{one.Chain, one.Seq}); one.intact && one.Seq > 0 {
			t.places[at] = append(t.places[at], one)
		}
	}
}

// weigh says of the lines that the cluster doesn't know of what they are worth, and puts the rest of them to their events.
func (t *trail) weigh(e *Excerpt) {
	for _, one := range t.all {
		if e.Head != nil && !one.real && !one.added && one.intact && one.Seq > 0 {
			one.early = one.Seq <= e.Head.StdoutOnly
			one.loose = !one.early
		}
	}
	// A line whose hash doesn't fit was changed, or was never real. If there is another one with its number, it was the latter.
	t.own = slices.DeleteFunc(t.own, func(one *entry) bool {
		one.added = !one.intact && one.Seq > 0 && (len(t.places[place{one.Chain, one.Seq}]) > 0 || one.First > 0)
		return one.added
	})
	for _, one := range t.own {
		if one.Seq > 0 {
			at := place{one.Chain, one.number()}
			t.events[at] = append(t.events[at], one)
		}
	}
}

// readAll reads each line once.
func (t *trail) readAll(e *Excerpt) {
	add := func(line Line, inside, proof bool) {
		if known := t.read[line.Text]; known != nil {
			known.inside, known.proof = known.inside || inside, known.proof && proof
			return
		}
		one := &entry{text: line.Text, inside: inside, proof: proof}
		t.read[line.Text] = one
		if one.broken = json.Unmarshal([]byte(line.Text), &one.chained); one.broken != nil {
			return
		}
		one.hash, one.intact = unseal(line.Text)
		one.filed = line.Time
		t.all = append(t.all, one)
		if one.intact {
			t.byHash[one.hash] = one
		}
	}
	for _, line := range e.Lines {
		add(line, true, false)
	}
	if e.Head != nil {
		for _, text := range e.Head.Pending {
			add(Line{Text: text}, true, false)
		}
	}
	for _, line := range e.Earlier {
		add(line, false, false)
	}
	for _, line := range e.Proof {
		add(line, false, true)
	}
	if e.Before != nil && e.Before.Line != nil {
		add(*e.Before.Line, false, true)
	}
}

// follow goes from the last line that the cluster knows of to the ones before it.
func (t *trail) follow(head *Head) {
	t.last = max(t.last, head.Seq)
	for seq, hash := head.Seq, head.Hash; seq > 0 && t.known[seq] == ""; seq-- {
		t.known[seq] = hash
		one := t.byHash[hash]
		if one == nil || one.Seq != seq || one.Chain != head.Chain {
			return
		}
		one.real = true
		hash = one.Prev
	}
}

// Steps are what Connect needs of the lines from before the period: the hash of each, and that of the one before.
type Steps struct{ before map[string]step }

type step struct {
	place
	prev string
}

// Add takes a line. One whose hash doesn't fit leads nowhere.
func (s *Steps) Add(text string) {
	var c chained
	hash, intact := unseal(text)
	if !intact || json.Unmarshal([]byte(text), &c) != nil {
		return
	}
	if s.before == nil {
		s.before = map[string]step{}
	}
	s.before[hash] = step{place{c.Chain, c.Seq}, c.Prev}
}

// Connect finds out which lines of Earlier are real, and keeps what it found in Known. It needs all lines from the oldest
// of them up to the period.
func (e *Excerpt) Connect(steps *Steps) {
	e.Known = nil
	t, numbers := e.trail(), e.EarlierNumbers()
	if e.Head == nil || len(numbers) == 0 {
		return
	}
	e.Known = map[uint64]string{}
	// All the way from the end: what trail finds by lines of Earlier is gone once some of those are left out.
	for seq, hash := e.Head.Seq, e.Head.Hash; seq >= numbers[0]; seq-- {
		if _, wanted := slices.BinarySearch(numbers, seq); wanted {
			e.Known[seq] = hash
		}
		next, ok := steps.before[hash]
		if one := t.byHash[hash]; one != nil {
			next, ok = step{place{one.Chain, one.Seq}, one.Prev}, true
		}
		if !ok || next.place != (place{e.Head.Chain, seq}) {
			return
		}
		hash = next.prev
	}
}

// Keep leaves nothing but these lines in Earlier.
func (e *Excerpt) Keep(earlier []Line) {
	e.Earlier = earlier
	numbers := e.EarlierNumbers()
	maps.DeleteFunc(e.Known, func(seq uint64, _ string) bool {
		_, kept := slices.BinarySearch(numbers, seq)
		return !kept
	})
}

// mayBeOwn says whether the line can be one that this cluster wrote. If it can't, it is none of the events.
func (e *Excerpt) mayBeOwn(one *entry, t *trail) bool {
	switch {
	case one.First > 0 && (one.First >= one.Seq || one.Part < 2) && one.intact:
		return false // The first line comes before the others.
	case e.Head == nil:
		return true // Nothing shows what belongs in the log.
	case one.old:
		return true
	case one.Chain != e.Head.Chain, one.Seq == 0, one.Seq > t.last:
		return false
	case one.intact && t.known[one.Seq] != "" && t.known[one.Seq] != one.hash:
		return false
	}
	return true
}

// isOld says whether an event without a hash can be from before chorister added them.
func isOld(filed, timestamp, began time.Time) bool {
	return filed.Before(began) && timestamp.Before(began)
}

// version is an event as some of the lines have it that say they belong to it.
type version struct {
	event   Event
	at      place
	lines   []*entry
	missing int
	unsure  bool // nothing shows that one of these is real: another line has its number, or see entry.early and Connect
}

// isReal says that the cluster knows of all of its lines.
func (v *version) isReal() bool {
	return !slices.ContainsFunc(v.lines, func(l *entry) bool { return !l.real })
}

// isUnsure says that no line of it shows who did what: each was changed, or somebody else can have written it.
func (v *version) isUnsure() bool {
	return v.unsure || !slices.ContainsFunc(v.lines, func(l *entry) bool { return l.intact })
}

// versions puts an event together. Nearly always there is one version of it. If there are lines
// that can't all belong to it, each has those that lead to one last line. The first version is the
// one that most speaks for.
func (t *trail) versions(at place) []*version {
	if t.put[at] == nil {
		t.put[at] = t.putTogether(at)
	}
	return t.put[at]
}

func (t *trail) putTogether(at place) []*version {
	lines := slices.Clone(t.events[at])
	if slices.ContainsFunc(lines, func(l *entry) bool { return l.real }) {
		// Each line says who did what. So the real ones need none that somebody can have added.
		lines = slices.DeleteFunc(lines, func(l *entry) bool { return l.early })
	}
	slices.SortStableFunc(lines, func(a, b *entry) int { return cmp.Compare(a.Seq, b.Seq) })
	if fit(lines) {
		return []*version{t.version(at, lines)}
	}
	in, below := map[*entry]bool{}, map[*entry]bool{}
	for _, l := range lines {
		in[l] = true
	}
	var all []*version
	for _, last := range slices.Backward(lines) {
		if below[last] {
			continue
		}
		var some []*entry
		// Lines of other events can stand in between.
		for l := last; l != nil && l.Seq >= at.seq; {
			if in[l] {
				some = append(some, l)
				below[l] = l != last || below[l]
			}
			before := t.byHash[l.Prev]
			if before != nil && before.Seq+1 != l.Seq {
				break
			}
			l = before
		}
		all = append(all, t.version(at, some))
	}
	slices.SortStableFunc(all, func(a, b *version) int {
		return cmp.Or(compareBool(b.isReal(), a.isReal()), cmp.Compare(a.missing, b.missing))
	})
	if all[0].isReal() && all[0].missing == 0 {
		return all[:1] // It has all of its lines, so the others belong to nothing.
	}
	return all
}

func compareBool(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

// fit says whether nothing speaks against that these lines, in the order of their numbers, are of one event.
func fit(lines []*entry) bool {
	for i, l := range lines[1:] {
		before := lines[i]
		if l.Part <= before.Part || l.Parts != before.Parts || l.Seq == before.Seq || l.Seq == before.Seq+1 && before.intact && l.Prev != before.hash {
			return false
		}
	}
	return true
}

func (t *trail) version(at place, lines []*entry) *version {
	v := &version{at: at, lines: lines}
	links := make([]link, 0, len(lines))
	changed := 0
	for _, l := range lines {
		links = append(links, l.link)
		if !l.intact {
			changed++
		}
		v.unsure = v.unsure || l.early || len(t.places[place{l.Chain, l.Seq}]) > 1
	}
	v.event, v.missing = together(links)
	real := slices.IndexFunc(lines, func(l *entry) bool { return l.real })
	if real > 0 { // Each line says who did what, and only this one is sure to be right.
		details := v.event.Details
		v.event = lines[real].Event
		v.event.Details = details
	}
	unproven := real < 0 && lines[0].loose && !slices.ContainsFunc(lines, func(l *entry) bool { return l.inside })
	v.unsure = v.unsure || unproven
	v.missing += changed
	total := max(1, lines[0].Parts)
	switch {
	case v.missing > 0:
		v.doubt(notWhole(v.missing, total))
	case slices.ContainsFunc(lines, func(l *entry) bool { return l.early }):
		v.doubt("it is from before there was a Loki, and nothing shows whether chorister wrote it or somebody else")
	case unproven:
		v.doubt("it is from before the period, and lines after it are missing in the log or were changed, so nothing shows whether chorister wrote it or somebody else")
	case v.unsure:
		v.doubt("the log has other lines with the same number, and nothing here shows which ones chorister wrote")
	}
	return v
}

// doubt adds to the event why nothing may rely on what it says.
func (v *version) doubt(why string) {
	if v.event.Details == nil {
		v.event.Details = map[string]string{}
	}
	v.event.Details[DetailLinesMissing] = why
}

// wanted says which events records returns, and how.
type wanted struct{ trusted, inside bool }

// records returns the events, oldest first: those of the period, or those from before it. One that
// goes on in the period is of the period.
func (t *trail) records(trusted, inside bool) []Record {
	w := wanted{trusted, inside}
	if _, ok := t.made[w]; !ok {
		t.made[w] = t.makeRecords(trusted, inside)
	}
	return slices.Clone(t.made[w]) // Whoever asks may leave out some of them.
}

func (t *trail) makeRecords(trusted, inside bool) []Record {
	var records []Record
	for _, one := range t.own {
		if one.Seq == 0 && one.inside == inside {
			event, _ := together([]link{one.link})
			records = append(records, Record{Event: event, Logged: one.filed})
		}
	}
	for _, at := range t.eventPlaces() {
		for _, v := range t.versions(at) {
			if inside != slices.ContainsFunc(v.lines, func(l *entry) bool { return l.inside }) {
				continue
			}
			records = append(records, Record{Event: v.event, Seq: at.seq, Logged: v.logged(), Unsure: v.isUnsure(),
				Unproven: !slices.ContainsFunc(v.lines, func(l *entry) bool { return !l.loose })})
		}
	}
	slices.SortStableFunc(records, func(a, b Record) int {
		if a.Seq > 0 && b.Seq > 0 {
			return cmp.Compare(a.Seq, b.Seq)
		}
		return a.Timestamp.Compare(b.Timestamp)
	})
	again := t.repeats(trusted)
	return slices.DeleteFunc(records, func(r Record) bool { return r.Seq > 0 && again[r.Seq] > 0 })
}

// repeats returns the numbers of the events that are there once more, see the function.
func (t *trail) repeats(trusted bool) map[uint64]uint64 {
	links := make([]link, 0, len(t.events))
	for _, at := range t.eventPlaces() {
		for _, v := range t.versions(at) {
			links = append(links, v.link(trusted))
		}
	}
	return repeats(links)
}

// eventPlaces returns where events begin, the oldest first.
func (t *trail) eventPlaces() []place {
	all := make([]place, 0, len(t.events))
	for at := range t.events {
		all = append(all, at)
	}
	slices.SortFunc(all, func(a, b place) int { return cmp.Or(cmp.Compare(a.seq, b.seq), cmp.Compare(a.chain, b.chain)) })
	return all
}

// link is the event for repeats, without an ID if nothing shows that it is real: somebody who can write to
// Loki could make others disappear by taking their ID.
func (v *version) link(trusted bool) link {
	l := v.lines[0].link
	l.Event, l.Seq = v.event, v.at.seq
	if !trusted && !v.isReal() || slices.ContainsFunc(v.lines, func(l *entry) bool { return !l.intact }) {
		l.ID = ""
	}
	return l
}

// logged is when Loki had all of it, or zero if it doesn't yet.
func (v *version) logged() time.Time {
	logged := v.lines[0].filed
	for _, l := range v.lines {
		if l.filed.IsZero() || !logged.IsZero() && l.filed.After(logged) {
			logged = l.filed
		}
	}
	return logged
}

// AddEarlier adds to Earlier those of the lines that belong to one of the events with these numbers, or have
// the number of a line that is there.
func (e *Excerpt) AddEarlier(lines []Line, events []uint64) {
	taken := map[uint64]bool{}
	for _, seq := range e.EarlierNumbers() {
		taken[seq] = true
	}
	there := map[string]bool{}
	for _, line := range slices.Concat(e.Earlier, e.Lines) {
		there[line.Text] = true
	}
	for _, line := range lines {
		var c chained
		if there[line.Text] || json.Unmarshal([]byte(line.Text), &c) != nil {
			continue
		}
		if taken[c.Seq] || slices.Contains(events, c.number()) {
			e.Earlier = append(e.Earlier, line)
		}
	}
}
