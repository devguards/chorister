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
	"strings"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/report"
)

// TestEncryptionOverThePeriod verifies that the summary says for each moment of the period whether the nodes encrypted, that it
// isn't known where the log doesn't say it, and that only a time in clear is a finding.
func TestEncryptionOverThePeriod(t *testing.T) {
	const cluster = "ChoCluster/default"
	about := func(action string, day int, details ...string) audit.Event {
		e := logged("unknown", action, cluster, details...)
		e.Timestamp = firstDay.AddDate(0, 0, day)
		return e
	}
	on := func(day int) audit.Event {
		return about(actionEncrypted, day, "found", "nodes that encrypt: a (WireGuard)")
	}
	off := func(day int) audit.Event {
		return about(actionNotEncrypted, day, "found", "nodes that don't encrypt: b", "notBefore", "2026-01-01T00:00:00Z")
	}
	const inClear = "Not every node encrypted what goes to other nodes"
	for name, c := range map[string]struct {
		days         int
		events       []audit.Event
		says         []string
		ended, holds int
	}{
		"nothing on record":           {10, nil, []string{"the audit log doesn't say it, so it isn't known"}, 0, 0},
		"known from some day on":      {100, []audit.Event{on(50)}, []string{"the audit log doesn't say it, so it isn't known", "every node encrypted (event 1)"}, 0, 0},
		"as it was before the period": {10, []audit.Event{off(1), on(2)}, []string{"every node encrypted (event 2)"}, 0, 0},
		"off for a while": {100, []audit.Event{on(1), off(50), on(51)}, []string{"doesn't say it", "every node encrypted (event 1)",
			"**not encrypted**. What pods sent to pods on other nodes could be read on the way. When that was found: nodes that don't encrypt: b. It can have begun after", "every node encrypted (event 3)"}, 1, 0},
		"off since before the period": {10, []audit.Event{off(1)}, []string{"**not encrypted**"}, 0, 1},
		"one node, and nobody could tell": {10, []audit.Event{about(actionOneNode, 1), about(actionEncryptionUnknown, 95, "found", "can't tell whether these nodes encrypt: b")},
			[]string{"the cluster had one node", "it isn't known. Can't tell whether these nodes encrypt: b"}, 0, 0},
		"no ChoCluster any more": {10, []audit.Event{on(1), about("ClusterDeleted", 95)}, []string{"every node encrypted", "doesn't say it"}, 0, 0},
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

	t.Run("what the bundle keeps from before the period", func(t *testing.T) {
		log := chainOf(t, 10, off(1), on(2), about("ClusterCreated", 3))
		log.Earlier = append(log.Earlier, log.Lines...)
		log.Lines = nil
		if needed := neededFrom(log, shop, nil); needed[1] || !needed[2] {
			t.Errorf("got %v, want only the last one about encryption", needed)
		}
	})
}
