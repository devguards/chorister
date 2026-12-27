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
	"math"
	"slices"
	"sort"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
)

// Who made the content of a request is asked for each request, and a long log has thousands. What it takes to answer that is
// put in order once here, so that nothing goes through the whole log for each of them. This only leaves out events
// that can't count. Whether one of the rest does is up to those who ask.

// timeline is some of the events, in the order of the history. That is nearly always the order of their numbers and times. A
// clock that was set back changes that, so how far to look goes by the highest and lowest up to each and from each on.
type timeline struct {
	events []*audit.Record
	newest []uint64    // the highest number up to each
	latest []time.Time // and the latest time
	oldest []uint64    // the lowest number from each on
}

func (t *timeline) add(e *audit.Record) {
	newest, latest := e.Seq, e.Timestamp
	if n := len(t.events); n > 0 {
		newest = max(newest, t.newest[n-1])
		if t.latest[n-1].After(latest) {
			latest = t.latest[n-1]
		}
	}
	t.events, t.newest, t.latest = append(t.events, e), append(t.newest, newest), append(t.latest, latest)
}

func (t *timeline) close() {
	t.oldest = make([]uint64, len(t.events))
	lowest := uint64(math.MaxUint64)
	for i, e := range slices.Backward(t.events) {
		lowest = min(lowest, e.Seq)
		t.oldest[i] = lowest
	}
}

// between returns where those begin and end of which some can have a number from first on and be in what r copies, but not in what
// last did. Without a last one, all before r can be. See loggedRequest.has.
func (t *timeline) between(first uint64, last, r *loggedRequest) (begin, end int) {
	if t == nil {
		return 0, 0
	}
	end = sort.Search(len(t.events), func(i int) bool { return t.oldest[i] >= r.asked.Seq })
	begin = sort.Search(end, func(i int) bool { return t.newest[i] >= first })
	if last != nil {
		readAt, err := time.Parse(time.RFC3339, last.asked.Details["readAt"])
		begin = max(begin, sort.Search(end, func(i int) bool {
			return t.newest[i] >= last.asked.Seq || err == nil && t.latest[i].After(readAt)
		}))
	}
	return begin, end
}

// box is a sandbox by its name. There can have been others of that before.
type box struct{ domain, name string }

func (r *loggedRequest) box() box { return box{r.asked.Domain, r.asked.Details["sandbox"]} }

// done is the event that a request was carried out.
type done struct {
	*audit.Record
	request *loggedRequest
}

// rule is an event about the application that says something about how many approvals a promotion takes.
type rule struct {
	*audit.Record
	wanted int
	says   bool // it has how many the application wants
	// needed is how many it took after this one, if all up to it had happened by then, and declared what the application wanted.
	needed, declared int
	latest, earliest time.Time // up to this one, and from it on
	spec             bool      // one from here on has a whole spec
}

// basis is what the authors of all requests are found by, and what else is asked for each.
type basis struct {
	changes map[string]*changes // by the namespace of the sandbox
	starts  map[box]*timeline   // the events that a sandbox was made or gone
	done    map[box][]done      // by number
	broken  []*audit.Record     // those that aren't whole
	// restored are the events that a database began with its backup, by the name of the request.
	restored map[string][]*audit.Record
	rules    []rule
	loose    []rule // from before a gap. Of those that want the same, only those that happened before all others.
}

func (s *summary) basis() *basis {
	if s.basics != nil {
		return s.basics
	}
	b := &basis{changes: map[string]*changes{}, starts: map[box]*timeline{}, done: map[box][]done{}, restored: map[string][]*audit.Record{}}
	soonest := map[int]time.Time{}
	events := s.history()
	for i := range events {
		e := &events[i]
		if componentVerbs[e.Action] != "" {
			if b.changes[e.Namespace] == nil {
				b.changes[e.Namespace] = &changes{by: map[string]*timeline{}}
			}
			b.changes[e.Namespace].add(e)
			addTo(b.changes[e.Namespace].by, e.Actor, e)
		}
		if e.Action == actionSandboxCreated || isSandboxEnd(e) {
			addTo(b.starts, box{e.Domain, e.Details["name"]}, e)
		}
		if name := e.Details["request"]; e.Action == databaseRestored {
			b.restored[name] = append(b.restored[name], e)
		}
		if notWhole(e) != "" {
			b.broken = append(b.broken, e)
		}
		if e.Unsure || e.Resource != "ChoApplication/"+s.m.Application { // Whoever adds one could make the rules easier.
			continue
		}
		r := rule{Record: e}
		r.wanted, r.says = approversIn(e)
		if r.says || e.Details["spec"] != "" || e.Action == actionInForce || e.Action == actionApplicationCreated {
			b.rules = append(b.rules, r)
		}
		if soon, ok := soonest[r.wanted]; e.Unproven && r.says && (!ok || e.Timestamp.Before(soon)) {
			b.loose, soonest[r.wanted] = append(b.loose, r), e.Timestamp
		}
	}
	for _, c := range b.changes {
		c.close()
		for _, t := range c.by {
			t.close()
		}
	}
	for _, t := range b.starts {
		t.close()
	}
	b.play()
	for _, r := range s.requests() {
		if r.asked == nil {
			continue
		}
		for i := range r.events {
			if e := &r.events[i]; e.Action == completed {
				b.done[r.box()] = append(b.done[r.box()], done{e, r})
			}
		}
	}
	for _, all := range b.done {
		slices.SortStableFunc(all, func(a, b done) int { return cmp.Compare(a.Seq, b.Seq) })
	}
	s.basics = b
	return b
}

func addTo[K comparable](all map[K]*timeline, key K, e *audit.Record) {
	if all[key] == nil {
		all[key] = &timeline{}
	}
	all[key].add(e)
}

// play finds out what each of the rules leads to.
func (b *basis) play() {
	needed, declared := 0, 0
	for i := range b.rules {
		r := &b.rules[i]
		needed, declared = r.next(needed, declared)
		r.needed, r.declared, r.latest = needed, declared, r.Timestamp
		if i > 0 && b.rules[i-1].latest.After(r.latest) {
			r.latest = b.rules[i-1].latest
		}
	}
	for i := range slices.Backward(b.rules) {
		r := &b.rules[i]
		r.earliest, r.spec = r.Timestamp, r.Details["spec"] != ""
		if i+1 < len(b.rules) {
			after := &b.rules[i+1]
			if r.spec = r.spec || after.spec; after.earliest.Before(r.earliest) {
				r.earliest = after.earliest
			}
		}
	}
}

// next says how many approvals it takes after this one, and how many the application wants. More count at once, and fewer once that is approved.
func (r *rule) next(needed, declared int) (int, int) {
	switch r.Action {
	case actionInForce:
		return declared, declared
	case actionApplicationCreated: // Maybe after another one of the same name.
		needed = 0
	}
	if r.says {
		declared = r.wanted
	}
	return max(needed, declared), declared
}

// upTo returns where the first of the rules stands that hadn't happened at a time, and the first from which on none had.
func (b *basis) upTo(t time.Time) (some, none int) {
	return sort.Search(len(b.rules), func(i int) bool { return b.rules[i].latest.After(t) }),
		sort.Search(len(b.rules), func(i int) bool { return b.rules[i].earliest.After(t) })
}

// lastDone returns the last request from the same sandbox that was carried out before r, by one reading, and the number of the event that says so.
func (b *basis) lastDone(r *loggedRequest, by reading) (last *loggedRequest, seq uint64) {
	all := b.done[r.box()]
	n, _ := slices.BinarySearchFunc(all, r.asked.Seq, func(d done, seq uint64) int { return cmp.Compare(d.Seq, seq) })
	for _, d := range slices.Backward(all[:n]) {
		if last != nil && d.Seq < seq {
			break
		}
		if by.excuses(d.Record) && d.Seq > 0 {
			last, seq = d.request, d.Seq // Of two with one number the first one counts.
		}
	}
	return last, seq
}

// lastStart returns the event that the sandbox which r copies begins with, or was gone with, and the highest number of those that say so.
func (b *basis) lastStart(r, last *loggedRequest, by reading) (start *audit.Record, seq uint64) {
	t := b.starts[r.box()]
	begin, end := t.between(0, last, r)
	for i := end - 1; i >= begin && (start == nil || t.newest[i] > seq); i-- {
		e := t.events[i]
		if by.excuses(e) && r.has(e) && (last == nil || !last.has(e)) {
			start, seq = cmp.Or(start, e), max(seq, e.Seq)
		}
	}
	return start, seq
}

// since returns those that can be in what r copies, going by where that begins.
func (t *timeline) since(start *audit.Record, last, r *loggedRequest) []*audit.Record {
	first := uint64(0)
	if start != nil {
		first = start.Seq
	}
	if begin, end := t.between(first, last, r); begin < end {
		return t.events[begin:end]
	}
	return nil
}

// changes are those in one sandbox, together and by whom.
type changes struct {
	timeline
	by map[string]*timeline
}

func (b *basis) changesIn(namespace string) *changes {
	if c := b.changes[namespace]; c != nil {
		return c
	}
	return &changes{}
}
