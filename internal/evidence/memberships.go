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
	"maps"
	"slices"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

const (
	membershipActive  = "Active"
	membershipExpired = "MembershipExpired"

	factEnd   = "expiresAt"
	factState = "state"

	// endsWithin is how long after its end access may still be there, or be on its way out.
	endsWithin = time.Minute
	// readWithin is how long before the bundle was collected an event can be about
	// something that the bundle doesn't have yet. Clocks differ a little.
	readWithin = 10 * time.Second
)

// membershipEvents say what access a membership gives, or that it gives none anymore. Each
// has all the facts, so the last one says everything.
var membershipEvents = []string{"MembershipGranted", "MembershipChanged", membershipExpired,
	"MembershipDeprovisioned", "MembershipInvalid", "MembershipRefused", "MembershipRemoved"}

// membershipKey is what an event and its membership have in common.
func membershipKey(m *choristerv1alpha1.ChoDomainMembership) string {
	return m.Namespace + "/ChoDomainMembership/" + m.Name
}

// aboutMemberships returns the events about memberships by membership, the oldest first.
func aboutMemberships(events []audit.Record) map[string][]audit.Record {
	about := map[string][]audit.Record{}
	for _, e := range events {
		if slices.Contains(membershipEvents, e.Action) {
			key := e.Namespace + "/" + e.Resource
			about[key] = append(about[key], e)
		}
	}
	return about
}

// facts are what an event says about a membership while it gives access.
func facts(m *choristerv1alpha1.ChoDomainMembership) map[string]string {
	facts := map[string]string{"application": m.Spec.Application, "domain": m.Spec.Domain, "identity": m.Spec.Identity,
		"role": m.Spec.Role, factEnd: "", factState: membershipActive}
	if m.Spec.ExpiresAt != nil {
		facts[factEnd] = m.Spec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return audit.Shorten(audit.Event{Details: facts}).Details // as in the log
}

// unlike says how an event differs from what a membership gives, or "" if it doesn't.
func unlike(e *audit.Record, facts map[string]string) string {
	if e.Details[factState] != membershipActive { // MembershipRemoved has no state
		return fmt.Sprintf("The last event, from %s, says that it was taken away", at(e.Timestamp))
	}
	var other []string
	for _, key := range []string{"application", "domain", "identity", "role", factEnd} {
		if said := e.Details[key]; said != facts[key] {
			other = append(other, fmt.Sprintf("%s %s", words(key), orNone(said)))
		}
	}
	if len(other) == 0 {
		return ""
	}
	return "The last event says " + strings.Join(other, " and ")
}

func orNone(value string) string {
	if value == "" {
		return "none"
	}
	return value
}

// logHasAllSince returns from when on the log has every event.
func logHasAllSince(log *audit.Excerpt) time.Time {
	head := log.Head
	if head == nil || head.StdoutOnly > 0 && head.Seq <= head.StdoutOnly {
		return log.Read
	}
	since := log.From
	if head.Began.After(since) {
		since = head.Began
	}
	if head.StdoutOnly > 0 {
		for _, r := range log.Records() {
			if r.Seq > 0 && r.Seq <= head.StdoutOnly+1 && r.Timestamp.After(since) {
				since = r.Timestamp
			}
		}
	}
	return since
}

// findMemberships adds access that went on after its end, and access that the audit log
// doesn't have, or has otherwise. chorister writes the event before it gives access.
func (s *summary) findMemberships(f *findings) {
	about := aboutMemberships(s.history())
	for i := range s.c.memberships {
		m := &s.c.memberships[i]
		if m.Status.Phase != membershipActive {
			continue
		}
		who := fmt.Sprintf("%s as %s in domain %s", m.Spec.Identity, m.Spec.Role, m.Spec.Domain)
		waits := m.Status.Audited != nil && !m.Status.Audited.Covers(m.Generation)
		past := func(end time.Time) bool { return s.m.CollectedAt.Sub(end) > endsWithin }
		if m.DeletionTimestamp != nil {
			if past(m.DeletionTimestamp.Time) {
				f.doubt("Whether access has ended", who+". The membership was deleted at "+when(m.DeletionTimestamp)+
					", and chorister has not finished that. It takes the access away first and then waits for the audit log", "part 4")
			}
			continue
		}
		if end := m.Spec.ExpiresAt; end != nil && past(end.Time) {
			if waits {
				f.doubt("Whether access has ended", who+". Its end was at "+when(end)+
					". chorister takes the access away first and then waits for the audit log, which does not have it yet", "part 4")
				continue
			}
			f.add(finding{rank: otherRights, title: "Access goes on after its end", detail: who, from: end.Time, look: []string{"part 4"}})
		}
		if s.c.log == nil {
			continue
		}
		said := about[membershipKey(m)]
		// What came after the bundle was begun may be about a later state than it has.
		first := 0
		for first+1 < len(said) && said[first+1].Timestamp.Before(s.m.CollectedAt.Add(-readWithin)) {
			first++
		}
		now := facts(m)
		if slices.ContainsFunc(said[first:], func(e audit.Record) bool { return unlike(&e, now) == "" }) {
			continue
		}
		const doubt = "Whether the audit log has this access"
		switch {
		case waits:
			f.doubt(doubt, who+". Its latest change is not on record yet", "part 4")
		case len(said) > 0:
			last := &said[len(said)-1]
			f.add(finding{rank: otherRights, title: "Access that is not as the audit log says", detail: who + ". " + unlike(last, now),
				look: []string{"part 4"}, events: []uint64{last.Seq}})
		case m.CreationTimestamp.After(logHasAllSince(s.c.log)):
			detail := who + ". No event says who gave it"
			if off := offAt(s.c.log, m.CreationTimestamp.Time); off != "" {
				detail += ". " + off
			}
			f.add(finding{rank: otherRights, title: "Access that the audit log doesn't know", detail: detail,
				from: m.CreationTimestamp.Time, look: []string{"part 4"}})
		default:
			f.doubt(doubt, who+". It is from "+at(m.CreationTimestamp.Time)+", and the log has nothing about it and may lack events from then", "part 4")
		}
	}
	for _, key := range slices.Sorted(maps.Keys(about)) {
		said := about[key]
		for i := 1; i < len(said); i++ {
			e, before := &said[i], &said[i-1]
			end, err := time.Parse(time.RFC3339, e.Details[factEnd])
			// An end that somebody moved into the past was not the end before.
			if err != nil || e.Action != membershipExpired || e.Timestamp.Sub(end) <= endsWithin ||
				before.Details[factState] != membershipActive || before.Details[factEnd] != e.Details[factEnd] {
				continue
			}
			f.add(finding{rank: otherRights, title: "Access may have gone on after its end", from: end, until: e.Timestamp, events: []uint64{e.Seq},
				detail: fmt.Sprintf("%s as %s in domain %s. chorister recorded the end only then. Perhaps it or the audit log was not running",
					e.Details["identity"], e.Details["role"], e.Details["domain"])})
		}
	}
}
