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

package audit_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// invented is what somebody who can write into Loki adds next to a real event that begins with number 2.
// first and rest are two real lines, those with number 2 and 3.
func invented(first, rest string) map[string][]string {
	says := func(text string) string {
		return `{"timestamp":"2026-12-26T00:00:00Z","actor":"ada","action":"ApplicationChanged","resource":"ChoApplication/bank","result":"success","details":{"changed":"nothing","spec":"harmless"},` + text + `}`
	}
	good := func(text string) string { text, _ = sealed(says(text)); return text }
	bad := func(text string) string { return says(text + `,"hash":"y"`) }
	return map[string][]string{
		"no hash that fits, one line":       {bad(`"chain":"prod","seq":2,"prev":"x"`)},
		"no hash that fits, first of two":   {bad(`"chain":"prod","seq":2,"part":1,"parts":2,"prev":"x"`)},
		"no hash that fits, second of two":  {bad(`"chain":"prod","seq":3,"part":2,"parts":2,"first":2,"prev":"x"`)},
		"no hash, no number":                {`{"timestamp":"2026-12-26T00:00:00Z","actor":"ada","action":"ApplicationChanged","resource":"ChoApplication/bank","result":"success"}`},
		"good hash, one line":               {good(`"chain":"prod","seq":2,"prev":"x"`)},
		"follows the one before":            {good(`"chain":"prod","seq":2,"prev":"` + before(first) + `"`)},
		"first of two":                      {good(`"chain":"prod","seq":2,"part":1,"parts":2,"prev":"` + before(first) + `"`)},
		"first of as many":                  {good(`"chain":"prod","seq":2,"part":1,"parts":` + field(first, "parts") + `,"prev":"` + before(first) + `"`)},
		"a rest far away":                   {good(`"chain":"prod","seq":900,"part":2,"parts":7,"first":2,"prev":"x"`)},
		"a rest in the middle":              {good(`"chain":"prod","seq":3,"part":2,"parts":` + field(first, "parts") + `,"first":2,"prev":"` + before(rest) + `"`)},
		"a rest before it":                  {good(`"chain":"prod","seq":1,"part":2,"parts":7,"first":2,"prev":""`)},
		"with the number of the one before": {good(`"chain":"prod","seq":1,"prev":""`)},
		"with the number of a later one":    {good(`"chain":"prod","seq":4,"prev":"x"`)},
		"another cluster":                   {good(`"chain":"test","seq":2,"prev":"x"`)},
		"another cluster, first of two":     {good(`"chain":"test","seq":2,"part":1,"parts":2,"prev":"x"`)},
		"number 0":                          {good(`"chain":"prod","seq":0,"prev":""`)},
		"its ID, before it":                 {good(`"id":"padded","chain":"prod","seq":1,"prev":""`)},
		"its ID, after it":                  {good(`"id":"padded","chain":"prod","seq":900,"prev":"x"`)},
		"two with the same number":          {good(`"chain":"prod","seq":2,"prev":"x"`), good(`"chain":"prod","seq":2,"prev":"y"`)},
		"two that make a whole one": {good(`"chain":"prod","seq":2,"part":1,"parts":2,"prev":"` + before(first) + `"`),
			good(`"chain":"prod","seq":3,"part":2,"parts":2,"first":2,"prev":"z"`)},
	}
}

func field(line, name string) string {
	_, after, ok := strings.Cut(line, `"`+name+`":`)
	if !ok {
		return "2"
	}
	return after[:strings.IndexAny(after, ",}")]
}

func before(line string) string { return strings.Trim(field(line, "prev"), `"`) }

// Whoever can only add lines to Loki must not take a real event out of what people see, nor put another
// one there: every line is named as a problem, and what the evidence is built on are the real events.
func TestInventedLinesHideNothing(t *testing.T) {
	for _, size := range []int{100, 300 << 10} {
		loki, cluster := lokitest.New(t), newCluster("prod")
		event := padded(size)
		mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), audit.Event{Action: "before"}, event, audit.Event{Action: "after"}, audit.Event{Action: "last"})
		head, err := audit.ReadHead(context.Background(), cluster)
		if err != nil {
			t.Fatal(err)
		}
		texts := loki.Texts()
		for name, added := range invented(texts[1], texts[2]) {
			for _, first := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%d bytes/before the real ones %v", name, size, first), func(t *testing.T) {
					all := slices.Concat(texts, added)
					if first {
						all = slices.Concat(added, texts)
					}
					now := time.Now()
					log := &audit.Excerpt{From: now.Add(-time.Hour), Read: now, Whole: true, Head: head, After: head}
					for _, text := range all {
						log.Lines = append(log.Lines, audit.Line{Time: now, Text: text})
					}
					if r := log.Verify(); len(r.Problems) < len(added) || r.Verified != 4 || strings.Contains(kinds(r), "incomplete") {
						t.Errorf("want a problem for each of the %d lines and 4 real events, got %d: %+v", len(added), r.Verified, r.Problems)
					} else {
						t.Log(kinds(r))
					}
					records := log.Records()
					if len(records) != 4 || !maps.Equal(records[1].Details, event.Details) || records[1].Actor != mallory {
						t.Errorf("want the 4 real events, got %d, the second by %s: %.200v", len(records), records[1].Actor, records[1].Details)
					}
				})
			}
		}
	}
}

// Below a gap nothing shows which of two lines is real. Then both are there, and nothing relies on either.
func TestInventedLineBelowAGap(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	event := padded(100)
	mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), audit.Event{Action: "before"}, event, audit.Event{Action: "gone"}, audit.Event{Action: "after"})
	texts := loki.Texts()
	loki.Edit(func(l []lokitest.Line) []lokitest.Line {
		l[2].Text = invented(texts[1], texts[2])["follows the one before"][0]
		return l
	})
	loki.Edit(func(l []lokitest.Line) []lokitest.Line { // One of another cluster is no event of this one, whatever its number.
		return append(l, auditLine(time.Now(), invented(texts[1], texts[2])["another cluster"][0]))
	})
	doubted := 0
	records := recordsOf(t, cluster, loki)
	for _, r := range records {
		if r.Seq == 2 && r.Details[audit.DetailLinesMissing] != "" {
			doubted++
		}
	}
	if got := kinds(verify(t, cluster, loki)); len(records) != 4 || doubted != 2 || !strings.Contains(got, "conflict") {
		t.Errorf("want both, with a doubt, got %d of %d, problems %s", doubted, len(records), got)
	}

	// The same from before the period, where only some lines are picked out. The gap isn't among them, so the two have to be named.
	head, err := audit.ReadHead(t.Context(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	head.Began = now.Add(-3 * time.Hour)
	log := &audit.Excerpt{From: now.Add(-time.Hour), Read: now, Head: head, After: head, Lines: []audit.Line{{Time: now, Text: texts[3]}}}
	for _, text := range []string{texts[1], invented(texts[1], texts[2])["follows the one before"][0]} {
		log.Earlier = append(log.Earlier, audit.Line{Time: now.Add(-2 * time.Hour), Text: text})
	}
	if r := log.Verify(); len(r.Problems) != 2 || kinds(r) != "conflict" || len(log.Doubtful()) != 2 {
		t.Errorf("want each of the two lines with one number named, got %d and %+v", len(log.Doubtful()), r.Problems)
	}
	if records := log.EarlierRecords(); len(records) != 2 || !records[0].Unsure || !records[1].Unsure {
		t.Errorf("nobody can be sure of either, got %+v", records)
	}
}

// lineOf is a line of this cluster with a hash that fits.
func lineOf(seq int, more, prev string) (line, hash string) {
	return sealed(fmt.Sprintf(`{"timestamp":"2026-12-26T00:00:00Z","actor":"ada","action":"Event%d","resource":"x","result":"success","chain":"prod","seq":%d%s,"prev":%q}`, seq, seq, more, prev))
}

// A line that another one names by its hash is real only if it also has the number before that. chorister never wrote a chain with a jump in it.
func TestALineLeadsOnlyToTheNumberBefore(t *testing.T) {
	now := time.Now()
	one, hash := lineOf(1, "", "")
	jump, hash := lineOf(5, "", hash)
	three, hash := lineOf(3, "", hash)
	head := &audit.Head{Chain: "prod", Seq: 3, Hash: hash, Began: now.Add(-3 * time.Hour)}
	unproven := func(records []audit.Record) (numbers []uint64) {
		for _, r := range records {
			if r.Unproven {
				numbers = append(numbers, r.Seq)
			}
		}
		return numbers
	}
	line := func(age time.Duration, text string) audit.Line { return audit.Line{Time: now.Add(-age), Text: text} }

	whole := &audit.Excerpt{From: now.Add(-4 * time.Hour), Read: now, Whole: true, Head: head, After: head, Lines: []audit.Line{line(3*time.Minute, one), line(2*time.Minute, jump), line(time.Minute, three)}}
	if got := unproven(whole.Records()); !slices.Equal(got, []uint64{1}) {
		t.Errorf("event 1 is proven, although only a line with another number leads to it: %v", got)
	}

	// The same from before the period, where only the hashes of the lines in between are known.
	some := &audit.Excerpt{From: now.Add(-time.Hour), Read: now, Head: head, After: head, Lines: whole.Lines[2:], Earlier: []audit.Line{line(2*time.Hour, one)}}
	var steps audit.Steps
	steps.Add(jump)
	steps.Add(one)
	some.Connect(&steps)
	if got := unproven(some.EarlierRecords()); !slices.Equal(got, []uint64{1}) {
		t.Errorf("event 1 from before the period is proven, although only a line with another number leads to it: %v", got)
	}

	// The head of the log has the hash of a line with another number.
	head = &audit.Head{Chain: "prod", Seq: 2, Hash: hash, Began: now.Add(-3 * time.Hour)}
	ahead := &audit.Excerpt{From: now.Add(-4 * time.Hour), Read: now, Whole: true, Head: head, After: head, Lines: []audit.Line{line(time.Minute, three), line(time.Minute, one)}}
	if r := ahead.Verify(); r.Verified != 1 || !strings.Contains(kinds(r), "missing") || !strings.Contains(kinds(r), "added") {
		t.Errorf("the log ends with event 2, and that isn't there, got %d and %+v", r.Verified, r.Problems)
	} else if i := slices.IndexFunc(r.Problems, func(p audit.ChainProblem) bool { return p.Kind == "added" }); !strings.Contains(r.Problems[i].Detail, "the last one the cluster wrote is event 2: the line filed at ") ||
		!strings.Contains(r.Problems[i].Detail, `that says it is event 3 ("Event3" on "x" by "ada")`) {
		t.Errorf("want what the added line says and about whom, got %s", r.Problems[i].Detail)
	}
}

// Below a gap nothing shows which line is real. One whose hash doesn't fit is none all the same, if there is one beside it whose hash does.
func TestAChangedLineBesideAWholeOneBelowAGap(t *testing.T) {
	loki, cluster := lokitest.New(t), newCluster("prod")
	event := padded(100)
	mustLog(t, audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL)), audit.Event{Action: "before"}, event, audit.Event{Action: "gone"}, audit.Event{Action: "after"})
	texts := loki.Texts()
	loki.Edit(func(l []lokitest.Line) []lokitest.Line {
		l[2].Text = invented(texts[1], texts[2])["no hash that fits, one line"][0]
		return l
	})
	records := recordsOf(t, cluster, loki)
	if len(records) != 3 || records[1].Actor != mallory || records[1].Unsure || !records[1].Unproven {
		t.Errorf("want what is left of the real events, the second not proven, got %d: %+v", len(records), records)
	}
}

// An excerpt keeps what it found out about its lines, because that takes long. Whatever of it is another one later, it says the same as one
// that nobody has asked yet. Otherwise a line that was changed after the first question would pass.
func TestAnExcerptGoesByWhatItHasNow(t *testing.T) {
	now := time.Now()
	begin := func() *audit.Excerpt {
		log := &audit.Excerpt{From: now.Add(-5 * time.Hour), Read: now, Whole: true, Known: map[uint64]string{}}
		head := audit.Head{Chain: "prod", Began: now.Add(-6 * time.Hour), Time: now}
		for i := range 5 {
			text, hash := lineOf(i+1, "", head.Hash)
			head.Seq, head.Hash = uint64(i+1), hash
			log.Lines = append(log.Lines, audit.Line{Time: now.Add(time.Duration(i-5) * time.Minute), Text: text})
		}
		log.Lines, log.Earlier = log.Lines[1:], log.Lines[:1:1]
		after := head
		log.Head, log.After = &head, &after
		return log
	}
	says := func(log *audit.Excerpt) string {
		return fmt.Sprintf("%+v\n%+v\n%+v\n%+v\n%v", log.Verify(), log.Records(), log.EarlierRecords(), log.Gaps(), log.EarlierNumbers())
	}
	extra, hash := lineOf(6, "", begin().Head.Hash)
	for name, change := range map[string]func(*audit.Excerpt){
		"a line, in its place": func(log *audit.Excerpt) {
			log.Lines[1].Text = strings.Replace(log.Lines[1].Text, `"seq":3`, `"seq":4`, 1)
		},
		"the time of a line": func(log *audit.Excerpt) { log.Lines[1].Time = now.Add(-4 * time.Hour) },
		"a line is gone":     func(log *audit.Excerpt) { log.Lines = log.Lines[:3] },
		"an earlier line, in place": func(log *audit.Excerpt) {
			log.Earlier[0].Text = strings.Replace(log.Earlier[0].Text, `"seq":1`, `"seq":2`, 1)
		},
		"no earlier lines":        func(log *audit.Excerpt) { log.Earlier = nil },
		"another hash at the end": func(log *audit.Excerpt) { log.Head.Hash = "other" },
		"the end is before":       func(log *audit.Excerpt) { log.Head.Seq--; log.After = log.Head },
		"no end":                  func(log *audit.Excerpt) { log.Head = nil },
		"an end without anything": func(log *audit.Excerpt) {
			log.Head, log.After = nil, nil
			log.Verify()
			log.Head = &audit.Head{}
		},
		"there was no Loki first": func(log *audit.Excerpt) { log.Head.StdoutOnly = 3 },
		"a line waits in the cluster": func(log *audit.Excerpt) {
			log.Head.Seq, log.Head.Hash = 6, hash
			log.Verify()
			log.Head.Pending = []string{extra}
		},
		"the cluster knew more after": func(log *audit.Excerpt) {
			log.Lines = append(log.Lines, audit.Line{Time: now, Text: extra})
			log.Verify()
			log.After.Seq, log.After.Hash = 6, hash
		},
		"what is known of the earlier": func(log *audit.Excerpt) { log.Lines = log.Lines[1:]; log.Verify(); log.Known[1] = "other" },
		"a line that only proves": func(log *audit.Excerpt) {
			gone := log.Lines[1]
			log.Lines = slices.Delete(log.Lines, 1, 2)
			log.Verify()
			log.Proof = []audit.Line{gone}
		},
		"the line before": func(log *audit.Excerpt) {
			gone := log.Lines[1]
			log.Lines = slices.Delete(log.Lines, 1, 2)
			log.Verify()
			log.Before = &audit.Before{Line: &gone}
		},
	} {
		asked := begin()
		before := says(asked)
		asked.Records()[0].Actor = "somebody else" // Whoever gets these may change them.
		if again := says(asked); again != before {
			t.Errorf("%s: the second answer isn't the first one:\n%s\nwant\n%s", name, again, before)
		}
		change(asked)
		fresh := &audit.Excerpt{From: asked.From, Read: asked.Read, Whole: asked.Whole, Head: asked.Head, After: asked.After, Lines: asked.Lines,
			Earlier: asked.Earlier, Known: asked.Known, Before: asked.Before, Proof: asked.Proof}
		got, want := says(asked), says(fresh)
		if got != want {
			t.Errorf("%s: goes by what was there before:\n%s\nwant\n%s", name, got, want)
		}
		if want == before {
			t.Errorf("%s: changes nothing, so this shows nothing", name)
		}
	}
}
