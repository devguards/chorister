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
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

// Somebody takes lines out, changes some and adds some, by chance and not by a list that somebody made up. Whatever they do:
//   - the check doesn't stay silent
//   - what they invented never counts without a doubt
//   - a real event that is whole is still there, and without a doubt if the end of the log leads to it
//
// The seed is fixed, so the same rounds run each time. To search for more, raise rounds.
func TestTamperingByChance(t *testing.T) {
	const rounds = 400
	log := newTampered(t)
	for round := range rounds {
		rng := rand.New(rand.NewSource(int64(round)))
		log.play(t, rng)
		if t.Failed() {
			t.Fatalf("that was round %d", round)
		}
	}
}

const eve = "eve"

// tampered is a log that somebody plays with.
type tampered struct {
	head    audit.Head
	texts   []string // the lines as chorister wrote them
	owner   []int    // which event each is of
	actions []string // of the events
	hashes  []string // those that somebody knows
}

type timedLine struct {
	text string
	at   int
}

func newTampered(t *testing.T) *tampered {
	t.Helper()
	loki, cluster := lokitest.New(t), newCluster("prod")
	logger := audit.NewChainLogger(cluster, audit.NewLokiLogger(loki.URL))
	log := &tampered{hashes: []string{"", "x"}}
	for i := range 9 {
		e := audit.Event{ID: fmt.Sprint("id", i), Actor: "ada", Action: fmt.Sprint("real", i), Resource: "r", Details: map[string]string{"n": fmt.Sprint(i)}}
		if i%3 == 1 {
			e.Details["spec"] = strings.Repeat(fmt.Sprint(i, "0123456789"), 6500) // several lines
		}
		log.actions = append(log.actions, e.Action)
		mustLog(t, logger, e)
	}
	head, err := audit.ReadHead(context.Background(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	log.head, log.texts = *head, loki.Texts()
	for _, text := range log.texts {
		n, err := strconv.Atoi(strings.TrimPrefix(strings.Trim(field(text, "action"), `"`), "real"))
		if err != nil {
			t.Fatal(err)
		}
		log.owner = append(log.owner, n)
		_, hash, _ := strings.Cut(text, `"hash":"`)
		log.hashes = append(log.hashes, strings.TrimSuffix(hash, `"}`))
	}
	return log
}

// invent is a line that eve adds.
func (log *tampered) invent(rng *rand.Rand) (text string, seq int) {
	seq = rng.Intn(len(log.texts) + 3)
	var b strings.Builder
	b.WriteByte('{')
	if rng.Intn(2) == 0 {
		fmt.Fprintf(&b, `"id":"id%d",`, rng.Intn(9))
	}
	fmt.Fprintf(&b, `"timestamp":"2026-12-26T00:00:00Z","actor":"eve","action":"%s","resource":"r","result":"success","details":{"n":"x"},"chain":"prod","seq":%d`,
		[]string{"fake", log.actions[rng.Intn(9)]}[rng.Intn(2)], seq)
	if rng.Intn(2) == 0 {
		parts := 1 + rng.Intn(4)
		fmt.Fprintf(&b, `,"part":%d,"parts":%d`, 1+rng.Intn(parts), parts)
		if rng.Intn(3) > 0 {
			fmt.Fprintf(&b, `,"first":%d`, 1+rng.Intn(len(log.texts)))
		}
	}
	prev := log.hashes[rng.Intn(len(log.hashes))]
	if seq >= 1 && seq <= len(log.texts) && rng.Intn(2) == 0 {
		prev = log.hashes[seq] // of the line before, so that it goes on with it
		if seq == 1 {
			prev = ""
		}
	}
	fmt.Fprintf(&b, `,"prev":"%s"}`, prev)
	text, hash := sealed(b.String())
	if rng.Intn(5) == 0 {
		text = strings.Replace(text, hash, "y", 1)
	}
	return text, seq
}

// tamper does one to three things to the lines. gone are those that were taken out or changed, did says what it was, and loud that
// the check has to name a problem.
func (log *tampered) tamper(rng *rand.Rand, all []timedLine, period, early int) (_ []timedLine, gone map[int]bool, did []string, loud bool) {
	gone = map[int]bool{}
	for range 1 + rng.Intn(3) {
		i := rng.Intn(len(log.texts))
		switch rng.Intn(4) {
		case 0:
			all = slices.DeleteFunc(all, func(l timedLine) bool { return l.text == log.texts[i] })
			did, gone[i] = append(did, fmt.Sprint("takes out line ", i+1)), true
			loud = loud || i >= period && i >= early // From before the period, a note says that this can't be seen.
		case 1:
			at := slices.IndexFunc(all, func(l timedLine) bool { return l.text == log.texts[i] })
			if at < 0 {
				continue
			}
			all[at].text = strings.Replace(all[at].text, `"actor":"ada"`, `"actor":"eve"`, 1)
			did, gone[i], loud = append(did, fmt.Sprint("changes line ", i+1)), true, true
		default:
			text, seq := log.invent(rng)
			all = append(all, timedLine{text, rng.Intn(len(log.texts) * 10)})
			did = append(did, "adds "+text)
			loud = loud || seq == 0 || seq > early
		}
	}
	return all, gone, did, loud
}

func (log *tampered) play(t *testing.T, rng *rand.Rand) {
	t.Helper()
	head := log.head
	if rng.Intn(3) == 0 { // chorister gave these up, but Loki took them.
		head.StdoutOnly = uint64(1 + rng.Intn(len(log.texts)/2))
	}
	early := int(head.StdoutOnly)
	period := 0 // the number of lines before it
	if rng.Intn(2) == 0 {
		period = 1 + rng.Intn(len(log.texts)-1)
	}
	all := make([]timedLine, 0, len(log.texts)+3)
	for i, text := range log.texts {
		all = append(all, timedLine{text, i * 10})
	}
	all, gone, did, loud := log.tamper(rng, all, period, early)
	rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })

	now := time.Now()
	base := now.Add(-time.Hour)
	x := &audit.Excerpt{From: base.Add(time.Duration(period*10) * time.Second), Read: now, Whole: period == 0, Head: &head, After: &head}
	var steps audit.Steps
	for _, l := range all {
		line := audit.Line{Time: base.Add(time.Duration(l.at) * time.Second), Text: l.text}
		if l.at < period*10 {
			x.Earlier = append(x.Earlier, line)
			steps.Add(l.text)
		} else {
			x.Lines = append(x.Lines, line)
		}
	}
	if period > 0 {
		x.Connect(&steps)
	}
	r := x.Verify()
	errorf := func(format string, args ...any) {
		t.Helper()
		t.Errorf(format+"\nThe period begins after line %d, chorister gave up %d lines, eve %q\nproblems %.900q\nnotes %.900q",
			append(args, period, early, did, r.Problems, r.Notes)...)
	}
	if loud && len(r.Problems) == 0 {
		errorf("the check says nothing")
	}

	last := early - 1 // The end of the log leads to all lines after this one.
	for i := range gone {
		last = max(last, i)
	}
	seen := map[string]int{}
	for _, e := range slices.Concat(x.EarlierRecords(), x.Records()) {
		doubt := e.Details[audit.DetailLinesMissing] != "" || e.Unsure || e.Unproven
		switch first := slices.Index(log.owner, int(e.Action[len(e.Action)-1]-'0')); {
		case e.Actor == eve && !doubt:
			errorf("event %d (%s), which eve invented, counts", e.Seq, e.Action)
		case e.Actor == eve || e.Details["n"] == "x":
		case first > last && doubt:
			errorf("%s is doubted (%q, unsure %v, unproven %v), though the end of the log leads to it", e.Action, e.Details[audit.DetailLinesMissing], e.Unsure, e.Unproven)
		default:
			seen[e.Action]++
		}
	}
	for i, action := range log.actions {
		whole := true
		for k, owner := range log.owner {
			whole = whole && (owner != i || !gone[k])
		}
		if n := seen[action]; whole && (n == 0 || n > 1 && slices.Index(log.owner, i) > last) {
			errorf("%s, of which no line is gone, is there %d times", action, n)
		}
	}
}
