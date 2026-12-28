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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/report"
)

const inClear = "Not every node encrypted what goes to other nodes"

func aboutNodes(action string, day int, details ...string) audit.Event {
	e := logged("unknown", action, "ChoCluster/default", details...)
	e.Timestamp = firstDay.AddDate(0, 0, day)
	return e
}

func nodesEncrypt(day int) audit.Event {
	return aboutNodes(actionEncrypted, day, "found", "nodes that encrypt: a (WireGuard)", "notBefore", "2026-01-01T00:00:00Z")
}

func nodesInClear(day int) audit.Event {
	return aboutNodes(actionNotEncrypted, day, "found", "nodes that don't encrypt: b", "notBefore", "2026-01-01T00:00:00Z")
}

// TestEncryptionOverThePeriod verifies that the summary says for each moment of the period whether the nodes encrypted, that it
// isn't known where the log doesn't say it, and that only a time in clear is a finding.
func TestEncryptionOverThePeriod(t *testing.T) {
	about, on, off := aboutNodes, nodesEncrypt, nodesInClear
	stamp := func(day, minutes int) string {
		return firstDay.AddDate(0, 0, day).Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339)
	}
	away := func(from, until int) audit.Event {
		return about(actionControllerAway, until, "since", stamp(from, 0), "until", stamp(until, 0))
	}
	nobodyAsked := func(e audit.Event, since int) audit.Event {
		e.Timestamp = e.Timestamp.Add(time.Minute)
		e.Details["nobodyAskedSince"] = stamp(since, 0)
		return e
	}
	promotion := func(name string, day int) audit.Event {
		e := logged("chorister", "PromotionExecuting", "ChoPromotionRequest/"+name, "domain", web)
		e.Timestamp = firstDay.AddDate(0, 0, day).Add(2 * time.Minute)
		return e
	}
	for name, c := range map[string]struct {
		days         int
		events       []audit.Event
		says         []string
		ended, holds int
	}{
		"nothing on record":           {10, nil, []string{"it isn't known: the audit log doesn't say it"}, 0, 0},
		"known from some day on":      {100, []audit.Event{on(50)}, []string{"it isn't known: the audit log doesn't say it", "every node encrypted (event 1)"}, 0, 0},
		"as it was before the period": {10, []audit.Event{off(1), on(2)}, []string{"every node encrypted (event 2)"}, 0, 0},
		"off for a while": {100, []audit.Event{on(1), off(50), on(51)}, []string{"doesn't say it", "every node encrypted (event 1)",
			"**not encrypted**. What pods sent to pods on other nodes could be read on the way. When that was found: nodes that don't encrypt: b. It can have begun after", "every node encrypted (event 3)"}, 1, 0},
		"off since before the period": {10, []audit.Event{off(1)}, []string{"**not encrypted**"}, 0, 1},
		"one node, and nobody could tell": {10, []audit.Event{about(actionOneNode, 1, "reason", "nobody knows since when"), about(actionEncryptionUnknown, 95, "found", "can't tell whether these nodes encrypt: b")},
			[]string{"the cluster had one node, so nothing went from node to node. Nobody knows since when", "it isn't known. Can't tell whether these nodes encrypt: b"}, 0, 0},
		"no ChoCluster before the period": {10, []audit.Event{on(1), about("ClusterDeleted", 50)}, []string{"nobody asked, because the ChoCluster was deleted"}, 0, 0},
		"chorister was away": {10, []audit.Event{on(1), away(93, 98), promotion("late", 95), nobodyAsked(on(98), 93)},
			[]string{"every node encrypted (event 1)", "nobody asked, because no controller of chorister ran. Promotions of this application into production that began then: late (event 3)", "every node encrypted (event 4)"}, 0, 0},
		"away before the period, and it never asked again": {10, []audit.Event{on(1), away(20, 50)}, []string{"nobody asked, because no controller of chorister ran"}, 0, 0},
		"away for a moment": {10, []audit.Event{on(1), about(actionControllerAway, 95, "since", stamp(95, -2), "until", stamp(95, 0))},
			[]string{"every node encrypted (event 1)", "nobody asked", "every node encrypted (event 1)"}, 0, 0},
		"nobody asked for long": {10, []audit.Event{on(1), nobodyAsked(on(98), 93)}, []string{"every node encrypted (event 1)", "nobody asked. No promotion of this application into production that began then is in the log", "every node encrypted (event 2)"}, 0, 0},
		"chorister ran without its log": {10, []audit.Event{on(1), about(audit.ActionLogOff, 96, audit.DetailFrom, stamp(93, 0), audit.DetailUntil, stamp(96, 0)), on(98)},
			[]string{"every node encrypted (event 1)", "nobody recorded it", "every node encrypted (event 3)"}, 0, 0},
		"the log was begun again": {10, []audit.Event{on(1), about("ClusterChanged", 93), about(audit.ActionLogBegunAgain, 96), on(98)},
			[]string{"every node encrypted (event 1)", "nobody recorded it", "every node encrypted (event 4)"}, 0, 0},
		"still so":               {100, []audit.Event{on(1), on(50), on(99)}, []string{"doesn't say it", "every node encrypted (event 1)"}, 0, 0},
		"in clear, and still so": {100, []audit.Event{on(1), off(5), off(95)}, []string{"doesn't say it", "every node encrypted", "**not encrypted**"}, 0, 1},
		"in another cluster":     {10, []audit.Event{about(actionEncrypted, 1, "cluster", "far")}, []string{"every node of the cluster far encrypted (event 1)"}, 0, 0},
		"no ChoCluster any more": {10, []audit.Event{on(1), about("ClusterDeleted", 95)}, []string{"every node encrypted", "the ChoCluster was deleted"}, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			log := chainOf(t, c.days, c.events...)
			s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
			all := s.encryptedIn()
			for i, one := range all {
				if from := log.From; i == 0 && !one.from.Equal(from) || i > 0 && !one.from.Equal(all[i-1].until) {
					t.Errorf("there is a hole before %s", one.from.Format(time.RFC3339))
				}
			}
			if !all[len(all)-1].until.Equal(log.Read) {
				t.Error("the end of the period is missing")
			}
			s.encryptionSection()
			text := s.String()
			lines := strings.Count(text, "\n- ")
			if lines != len(c.says) || !strings.Contains(text, "between pods on the same node") {
				t.Errorf("got %d times, want %d:\n%s", lines, len(c.says), text)
			}
			for _, want := range c.says {
				i := strings.Index(text, want)
				if i < 0 {
					t.Fatalf("missing, or not in this order: %q in\n%s", want, s.String())
				}
				text = text[i+len(want):]
			}
			count := func(all []finding) (n int) {
				for _, f := range all {
					if f.title == inClear {
						n++
					}
				}
				return n
			}
			if count(s.f.ended) != c.ended || count(s.f.holds) != c.holds {
				t.Errorf("got %d ended and %d now, want %d and %d", count(s.f.ended), count(s.f.holds), c.ended, c.holds)
			}
		})
	}

	t.Run("the check says it already", func(t *testing.T) {
		failing := &content{compliance: &report.ComplianceResult{Checks: []report.ComplianceCheck{{ControlID: encryptionControl, Status: report.CheckFail}}}}
		if named(foundIn(chainOf(t, 10, off(1)), failing).holds, inClear, "") {
			t.Error("it is there twice")
		}
	})

	// chorister saw a node in clear, and stopped before it noted that it had asked again. So it was in clear at least then.
	t.Run("in clear, and then nobody asked", func(t *testing.T) {
		again := on(95)
		again.Timestamp = again.Timestamp.Add(69 * time.Minute)
		again.Details["nobodyAskedSince"] = stamp(95, 0)
		gone := about(actionControllerAway, 95, "since", stamp(95, 8), "until", stamp(95, 68))
		gone.Timestamp = gone.Timestamp.Add(68 * time.Minute)
		begun := about(audit.ActionLogBegunAgain, 96)
		missing := chainOf(t, 10, on(1), off(95), on(96), about("ClusterChanged", 97))
		missing.Lines = slices.Delete(missing.Lines, 1, 2)
		for name, log := range map[string]*audit.Excerpt{
			"chorister was away": chainOf(t, 10, on(1), off(95), gone, again), "the log was begun again": chainOf(t, 10, on(1), off(95), begun), "the next event is missing": missing,
		} {
			ended := foundIn(log, &content{}).ended
			if i := slices.IndexFunc(ended, func(f finding) bool { return f.title == inClear }); i < 0 || !ended[i].until.Equal(ended[i].from.Add(time.Second)) {
				t.Errorf("%s: it is on record that a node was in clear, and the evidence has %+v", name, ended)
			}
		}
	})

	t.Run("a promotion that began in clear", func(t *testing.T) {
		found := func(day int) audit.Event {
			return about(actionNotEncrypted, day, "found", "nodes that don't encrypt: b", "notBefore", stamp(day-1, 0))
		}
		for want, events := range map[string][]audit.Event{
			"Promotions of this application into production that began then: late (event 3)": {on(1), found(95), promotion("late", 95), on(96)},
			"No promotion of this application into production that began then is in the log": {promotion("early", 90), on(94), found(95), on(96), promotion("later", 97)},
			// chorister saw it a day after it can have begun.
			"production that began then: before (event 2)": {on(1), promotion("before", 94), found(95), on(96)},
		} {
			ended := foundIn(chainOf(t, 100, events...), &content{}).ended
			if i := slices.IndexFunc(ended, func(f finding) bool { return f.title == inClear }); i < 0 || !strings.Contains(ended[i].advice, want) {
				t.Errorf("missing %q in %+v", want, ended)
			}
		}
	})

	t.Run("what the bundle keeps from before the period", func(t *testing.T) {
		log := chainOf(t, 10, off(1), on(2), about("ClusterCreated", 3))
		log.Earlier = append(log.Earlier, log.Lines...)
		log.Lines = nil
		if needed := neededFrom(log, shop, nil); needed[1] || !needed[2] {
			t.Errorf("got %v, want only the last one about encryption", needed)
		}
		log = chainOf(t, 10, on(1), about("ClusterDeleted", 2), away(3, 4), on(5), about("ClusterDeleted", 6), away(7, 8))
		if needed := neededFrom(log, shop, nil); needed[2] || needed[3] || !needed[4] || !needed[5] || !needed[6] {
			t.Errorf("got %v, want the last one and what ends it", needed)
		}
	})
}

// TestEncryptionInALogThatIsNotWhole verifies that where events are missing, were changed or were added, nobody claims to know.
func TestEncryptionInALogThatIsNotWhole(t *testing.T) {
	about, on, off := aboutNodes, nodesEncrypt, nodesInClear
	t.Run("a log that isn't whole", func(t *testing.T) {
		says := func(log *audit.Excerpt) string {
			s := newSummary(&Manifest{Application: shop, CollectedAt: log.Read, Period: Period{From: log.From, To: log.Read}}, &content{log: log})
			s.encryptionSection()
			return s.String()
		}
		const unknown = "events are missing in the log or were changed"
		all := func() *audit.Excerpt {
			return chainOf(t, 100, on(1), about("ClusterChanged", 20), off(40), on(95), about("ClusterChanged", 96))
		}
		if text := says(all()); strings.Contains(text, unknown) {
			t.Errorf("nothing is missing:\n%s", text)
		}
		log := all()
		log.Lines = slices.Delete(log.Lines, 2, 3)
		if text := says(log); !strings.Contains(text, at(firstDay.AddDate(0, 0, 20))+" to "+at(firstDay.AddDate(0, 0, 95))+": it isn't known: "+unknown) || !strings.Contains(text, "encrypted (event 1)") || !strings.Contains(text, "encrypted (event 4)") {
			t.Errorf("the event that is missing said that it was in clear:\n%s", text)
		}
		log = all()
		log.Lines[2].Text = strings.Replace(log.Lines[2].Text, actionNotEncrypted, actionEncrypted, 1)
		if text := says(log); !strings.Contains(text, unknown) || strings.Contains(text, "(event 3)") {
			t.Errorf("one was changed:\n%s", text)
		}
		log = chainOf(t, 100, on(1), about("ClusterChanged", 50), off(95))
		log.Lines = log.Lines[:2]
		if text := says(log); !strings.Contains(text, at(firstDay.AddDate(0, 0, 50))+" to "+at(log.Read)+": it isn't known: "+unknown) {
			t.Errorf("the last one is missing:\n%s", text)
		}
		log = chainOf(t, 10, on(1))
		head := *log.Head
		head.Without = firstDay.AddDate(0, 0, 95)
		log.Head = &head
		if text := says(log); !strings.Contains(text, at(head.Without)+" to "+at(log.Read)+": it isn't known: nobody records it") {
			t.Errorf("chorister runs without its log:\n%s", text)
		}
		log = chainOf(t, 10, on(1), off(40), about("ClusterChanged", 96))
		log.Lines = nil
		if text := says(log); strings.Contains(text, "**not encrypted**") || !strings.Contains(text, unknown) {
			t.Errorf("all of the period are missing:\n%s", text)
		}
	})

	t.Run("an event that somebody added accuses nobody", func(t *testing.T) {
		log := chainOf(t, 10, on(1), about("ClusterChanged", 96))
		forged := chainOf(t, 100, on(1), off(5))
		log.Earlier = append(log.Earlier, forged.Lines[1])
		if f := foundIn(log, &content{}); named(f.ended, inClear, "") || named(f.holds, inClear, "") {
			t.Error("nothing shows that chorister wrote it")
		}
	})
}
