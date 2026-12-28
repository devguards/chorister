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
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// A period begins in the middle of the log. That its first line isn't event 1 is as it should be, so the lines of the
// period alone don't show whether somebody took out the first of them. The line before the first one does: it has to be
// in the log too, from before the period. Whoever reads the log looks for it, see Follows, and keeps what they found.

// Before is what whoever read the log found when they looked for the line that the first one of the period follows.
type Before struct {
	// Line is that line. If it isn't in the log, it is the newest that is left from before the period. Without one, nothing is.
	Line *Line `json:"line,omitempty"`
}

// Follows is the line that has to stand before the first one of the period.
type Follows struct {
	seq   uint64
	chain string
	hash  string
	// below is the number of the line that is as good if the ones in between are in the period, but were changed: then nothing
	// says which one those followed. Without such ones it is seq.
	below uint64
}

// Follows returns which line has to stand before the period, or nil if the period has the beginning of the log, or no line.
func (e *Excerpt) Follows() *Follows {
	if e.Head == nil || e.Whole || !e.Head.Began.Before(e.From) {
		return nil
	}
	return e.trail().follows(e.Head)
}

func (t *trail) follows(head *Head) *Follows {
	var first *entry
	changed := map[uint64]bool{}
	for _, one := range t.all {
		switch {
		case !one.inside || one.added || one.Chain != head.Chain || one.Seq <= head.StdoutOnly || one.Seq > head.Seq:
		case !one.intact:
			changed[one.Seq] = true
		case first == nil || one.Seq < first.Seq || one.Seq == first.Seq && one.real:
			first = one
		}
	}
	if first == nil {
		return nil // checkEnd has something to say.
	}
	f := &Follows{seq: first.Seq - 1, below: first.Seq - 1, chain: head.Chain, hash: first.Prev}
	if f.seq <= head.StdoutOnly {
		return nil
	}
	for changed[f.below] {
		f.below--
	}
	return f
}

// Numbers are those that the line can have.
func (f *Follows) Numbers() []uint64 { return []uint64{f.seq, f.below} }

// Is says whether a line of the log is the one.
func (f *Follows) Is(text string) bool {
	hash, intact := unseal(text)
	seq := f.numberIn(text)
	return intact && seq > 0 && (seq == f.seq && hash == f.hash || seq == f.below && f.below < f.seq)
}

// Older says whether a line can stand in its place, or before it. Nothing shows whether chorister wrote that one.
func (f *Follows) Older(text string) bool {
	seq := f.numberIn(text)
	return seq > 0 && seq <= f.seq
}

// numberIn returns the number of a line, or 0 if it isn't of this log.
func (f *Follows) numberIn(text string) uint64 {
	var c chained
	if json.Unmarshal([]byte(text), &c) != nil || c.Chain != f.chain {
		return 0
	}
	return c.Seq
}

// checkBefore checks that no line is missing between the ones from before the period and its first one. oldest says which one is
// the oldest in the period.
func (r *ChainReport) checkBefore(x *Excerpt, t *trail, f *Follows, oldest string) {
	first := f.below + 1
	if f.below <= x.Head.StdoutOnly {
		return // The first ones of the log are there, but changed, which has been said.
	}
	lack := eventRange(x.Head.StdoutOnly+1, first-1, "is not", "are not")
	before := len(r.Problems)
	switch line := x.Before.Line; {
	case line != nil && f.Is(line.Text):
		r.note("events before %d were not checked: they are from before the period, which begins at %s. The last of them, event %d, is in the log, so nothing is missing between it and the period",
			f.numberIn(line.Text)+1, stamp(x.From), f.numberIn(line.Text))
	case line != nil:
		var c chained
		_ = json.Unmarshal([]byte(line.Text), &c) // Older could read it.
		kind, why := "missing", "The older ones are from the last day, and Loki keeps everything for a day, so it wasn't its retention"
		if x.Read.Sub(line.Time) > minRetention {
			kind, why = "unproven", "Either Loki's retention removed them, or somebody took them out: this check can't tell. The retention goes day by day, the newest of those that are due first, "+
				"so older ones can be left if it was stopped halfway. They go with its next run then, and the check says that the oldest are missing. If they stay, or if the retention period is longer than that, it was something else"
		}
		r.problem(kind, "event %d, which has to stand before event %d, the first one of the period, is not in the log as chorister wrote it, and nobody knows how many before it aren't either. "+
			"%s. The newest one from before the period is %s", first-1, first, why, &entry{link: link{chained: c, filed: line.Time}})
	case t.moved(first) != nil:
		r.note("%s in the log: event %d says that chorister went on in another Loki, so those before are in the old one. %s", lack, t.moved(first).Seq, oldest)
	case x.Read.Sub(x.Head.Began) > minRetention:
		r.problem(KindExpired, "%s in the log, although the log began at %s. Loki's retention may have removed them, or somebody did: this check can't tell. %s",
			lack, stamp(x.Head.Began), oldest)
	default:
		r.problem("missing", "%s in the log. The log began at %s, and Loki keeps everything for a day. %s",
			lack, stamp(x.Head.Began), oldest)
	}
	if len(r.Problems) > before {
		r.Holes = append(r.Holes, time.Time{})
	}
}

// moved returns the event that says that the log came from another Loki, if one of the period does: chorister wrote what waited then
// before that, so it need not be the first one.
func (t *trail) moved(first uint64) *entry {
	at := slices.IndexFunc(t.own, func(one *entry) bool {
		return one.real && one.inside && one.Seq >= first && one.Action == ActionLogMoved
	})
	if at < 0 {
		return nil
	}
	return t.own[at]
}

// oldestLeft says which is the oldest event left. The time is there to be compared with the retention period: this check
// doesn't know that, and only people can tell whether events so young may be gone.
func oldestLeft(seq uint64, dated, filed time.Time) string {
	return fmt.Sprintf("The oldest one left, event %d, is from %s, and Loki filed it at %s", seq, stamp(dated), stamp(filed))
}
