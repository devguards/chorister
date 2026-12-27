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
	"fmt"
	"slices"
	"time"

	"github.com/chorister-dev/chorister/internal/audit"
)

const (
	// ofAway stands for the detail "database" in the events about databases that nobody could use.
	ofAway = "away"

	actionPrimaryChanged = "DatabasePrimaryChanged"
	actionControllerAway = "ControllerAway"
)

const wasAway = "chorister was away, and nobody watched the cluster"

// findUnwatched says when no controller ran in the period, in one line. A path that was open only then is in no other line.
func (s *summary) findUnwatched(f *findings, events []audit.Record) {
	var all []finding
	for _, e := range events {
		if e.Action != actionControllerAway {
			continue
		}
		one := finding{rank: pathOpen, title: wasAway, until: e.Timestamp, events: []uint64{e.Seq},
			advice: "What others changed in that time, chorister found only after it, and what they had undone by then it never saw. Only the log of the Kubernetes API server can say that"}
		if until, err := time.Parse(time.RFC3339, e.Details["until"]); err == nil {
			one.until = until
		}
		if one.until.Before(s.m.Period.From) {
			continue
		}
		if since, err := time.Parse(time.RFC3339, e.Details["since"]); err == nil {
			one.from = since
		} else {
			one.noStart, one.detail = true, "Nobody knows since when: the Lease that says so was gone"
		}
		all = append(all, one)
	}
	later := slices.DeleteFunc(slices.Clone(all), func(f finding) bool { return s.beforeIt(f.until) })
	earlier := slices.DeleteFunc(all, func(f finding) bool { return !s.beforeIt(f.until) })
	for _, some := range [][]finding{later, earlier} {
		if len(some) > 1 {
			some = []finding{together(some)}
		}
		f.unknown = append(f.unknown, some...)
	}
}

// findAway says when nobody could use a database in production: one line for each database, however often that
// was. What chorister did itself isn't wrong, and has a line of its own.
func (s *summary) findAway(f *findings, events []audit.Record, all []*episode) {
	var names []string
	away, planned, changed := map[string][]finding{}, map[string][]finding{}, map[string][]audit.Record{}
	know := func(name string) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, e := range all {
		one := e.finding(changeFailed, "Nobody could use the database "+e.name+" in production", e.detail("state"))
		if since, err := time.Parse(time.RFC3339, e.detail("since")); err == nil {
			one.from, one.noStart = since, false
		}
		if s.c.declared != nil && !e.ended() {
			for name, state := range s.c.declared.Application.Status.Databases {
				if state.AwaySince == nil || inLog(name) != e.name {
					continue
				}
				one.detail = state.Problem // The event has what chorister saw first.
				if e.first == nil {
					one.from, one.detail = state.AwaySince.Time, state.Problem+". No event in the bundle says so"
				}
				if e.alike != "" {
					one.detail += ". " + e.alike
				}
			}
		}
		if e.end != nil {
			if later := e.end.Details["state"]; later != "" {
				one.detail = later
			}
			if until, err := time.Parse(time.RFC3339, e.end.Details["until"]); err == nil {
				one.until = until
			}
			if then, before := e.end.Details["primary"], e.end.Details["previous.primary"]; before != "" && then != before {
				one.detail += ". Then " + then + " took over from " + before
			}
			if how := e.end.Details["ended"]; how != "" {
				one.detail += ". It ended because " + how
			}
		}
		if !one.until.IsZero() && one.until.Before(s.m.Period.From) {
			continue
		}
		know(e.name)
		if reason := e.detail("reason"); reason == "" {
			one.advice = "chorister sees that it is away, not what made it go. StackGres and the machines can say that"
		} else if one.detail += ". The reason: " + reason; e.ended() {
			planned[e.name] = append(planned[e.name], one)
			continue
		}
		away[e.name] = append(away[e.name], one)
	}
	for _, e := range events {
		if e.Action == actionPrimaryChanged && !e.Timestamp.Before(s.m.Period.From) {
			know(e.Details[ofDatabase])
			changed[e.Details[ofDatabase]] = append(changed[e.Details[ofDatabase]], e)
		}
	}
	for _, name := range names {
		over := slices.DeleteFunc(slices.Clone(away[name]), func(f finding) bool { return f.until.IsZero() })
		for _, one := range away[name] {
			if one.until.IsZero() {
				one.title = "Nobody can use the database " + name + " in production"
				f.add(one)
			}
		}
		if len(over) > 1 {
			f.add(together(over))
		} else if len(over) == 1 {
			f.add(over[0])
		}
		if known := planned[name]; len(known) > 0 {
			f.setup = append(f.setup, restarts(name, known))
		}
		if known := changed[name]; len(known) > 0 {
			f.setup = append(f.setup, takeovers(name, known))
		}
	}
}

// restarts is the line about the times when chorister had a database start again.
func restarts(name string, known []finding) string {
	last := known[len(known)-1]
	line := fmt.Sprintf("Nobody could use the database %s from %s to %s: %s", name, at(last.from), after(last.from, last.until), last.detail)
	if len(known) > 1 {
		line += fmt.Sprintf(". That was the last of %d times, %s in all", len(known), duration(inAll(known)))
	}
	return text(line) + seen(known...)
}

// takeovers is the line about the times when the primary instance changed and nobody saw the database away.
func takeovers(name string, known []audit.Record) string {
	last := known[len(known)-1]
	line := fmt.Sprintf("In the database %s, ", name)
	if now, before := last.Details["primary"], last.Details["previous.primary"]; now != before {
		line += now + " took over from " + before
	} else {
		line += now + " began to take writes again"
	}
	line += " at " + timeOr(last.Details["since"], last.Timestamp) + ". chorister didn't see it away, so nobody knows for how long it took no writes before that"
	if reason := last.Details["reason"]; reason != "" {
		line += ". The reason: " + reason
	}
	if len(known) > 1 {
		line += fmt.Sprintf(". That was the last of %d times", len(known))
	}
	all := make([]finding, 0, len(known))
	for _, e := range known {
		all = append(all, finding{events: []uint64{e.Seq}})
	}
	return text(line) + seen(all...)
}

// seen says which events a line comes from.
func seen(all ...finding) string {
	numbers := make([]uint64, 0, len(all))
	for _, f := range all {
		numbers = append(numbers, f.events...)
	}
	if len(numbers) == 0 {
		return ""
	}
	return " (see " + eventNumbers(numbers) + ")"
}

// timeOr returns the time in a detail, or else the one of the event.
func timeOr(detail string, of time.Time) string {
	if t := timeIn(detail); t != "" {
		return t
	}
	return at(of)
}
