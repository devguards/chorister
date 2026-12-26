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
	"slices"
	"time"
)

// Gap is a stretch of lines that chorister wrote, and that the log doesn't have as it wrote them. Nobody knows what
// they said. So where it matters that the log does not say something, somebody has to look whether it could stand there.
type Gap struct {
	First, Last uint64
	// After and Until are from when the lines before and after it are. Zero is before the first line, or up to now.
	After, Until time.Time
}

// Gaps returns those in the period, and what is known of those before it, the oldest first. Of the lines from before the period
// only some are picked out, so a gap there is known only if one of these stands before it. The first events aren't among them if
// there was no Loki yet.
func (e *Excerpt) Gaps() (gaps []Gap) {
	t, chain, early := e.trail(), "", uint64(0)
	if e.Head != nil {
		chain, early = e.Head.Chain, e.Head.StdoutOnly
	}
	var in, before []*entry // in the period, and from before it
	var loose *entry        // the last one from before the period that nothing leads to
	for _, one := range t.own {
		if chain == "" {
			chain = one.Chain
		}
		switch {
		case one.Seq == 0 || one.Chain != chain || !one.intact || one.Seq <= early:
		case one.inside:
			in = append(in, one)
		case one.real:
			before = append(before, one)
		case loose == nil || one.Seq > loose.Seq:
			loose = one
		}
	}
	bySeq := func(a, b *entry) int { return cmp.Compare(a.Seq, b.Seq) }
	slices.SortStableFunc(in, bySeq)
	slices.SortStableFunc(before, bySeq)
	add := func(first, last uint64, after, until time.Time) {
		if first <= last {
			gaps = append(gaps, Gap{first, last, after, until})
		}
	}
	next := append(slices.Clone(before), in...) // the oldest one that is sure stands first
	switch {
	case len(next) == 0:
	case loose != nil:
		add(loose.Seq+1, next[0].Seq-1, loose.Timestamp, next[0].Timestamp)
	case len(before) > 0 || e.Head == nil:
	case e.Whole || !e.Head.Began.Before(e.From):
		add(early+1, in[0].Seq-1, time.Time{}, in[0].Timestamp)
	case e.Before != nil:
		if f := t.follows(e.Head); f != nil && (e.Before.Line == nil || !f.Is(e.Before.Line.Text)) {
			first, after := early+1, time.Time{}
			if line := e.Before.Line; line != nil {
				first, after = f.numberIn(line.Text)+1, line.Time
			}
			add(first, in[0].Seq-1, after, in[0].Timestamp)
		}
	}
	for i := 1; i < len(in); i++ {
		add(in[i-1].Seq+1, in[i].Seq-1, in[i-1].Timestamp, in[i].Timestamp)
	}
	if e.Head != nil && len(in) > 0 {
		add(in[len(in)-1].Seq+1, e.Head.Seq, in[len(in)-1].Timestamp, time.Time{})
	} else if e.Head != nil && !e.Head.Time.Before(e.From) {
		add(early+1, e.Head.Seq, time.Time{}, time.Time{})
	}
	return gaps
}

// Lacks returns the numbers of the lines that are missing between those of the period or at its end, the newest first and no more than most.
// If the clock of chorister was set back, they can be filed from before the period begins, see Fill.
func (e *Excerpt) Lacks(most int) (numbers []uint64) {
	for _, g := range slices.Backward(e.Gaps()) {
		for seq := g.Last; seq >= g.First && len(numbers) < most; seq-- {
			numbers = append(numbers, seq)
		}
	}
	return numbers
}

// Fill puts those of these lines into the period that belong between two others of it, or at its end, although they were filed before it begins.
// chorister wrote them after one that is in it. The line after it, or what the cluster knows of the last one, has to name the hash of each.
func (e *Excerpt) Fill(lines []Line) {
	if e.Head == nil {
		return
	}
	type found struct {
		line Line
		chained
	}
	byHash := map[string]found{}
	for _, line := range lines {
		one := found{line: line}
		if hash, intact := unseal(line.Text); intact && json.Unmarshal([]byte(line.Text), &one.chained) == nil && one.Chain == e.Head.Chain {
			byHash[hash] = one
		}
	}
	t := e.trail()
	for _, g := range slices.Backward(e.Gaps()) {
		var follows []string
		if g.Last == e.Head.Seq {
			follows = append(follows, e.Head.Hash)
		}
		for _, next := range t.places[place{e.Head.Chain, g.Last + 1}] {
			follows = append(follows, next.Prev)
		}
		for seq := g.Last; seq >= g.First; seq-- {
			at := slices.IndexFunc(follows, func(hash string) bool { return byHash[hash].Seq == seq })
			if at < 0 {
				break
			}
			one := byHash[follows[at]]
			e.Lines, follows = append(e.Lines, one.line), []string{one.Prev}
		}
	}
}
