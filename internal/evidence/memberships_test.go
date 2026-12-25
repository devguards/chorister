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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
)

// Access that chorister gave has an end and an event. Part 1 says where one is missing.
func TestFindingsAboutMemberships(t *testing.T) {
	var (
		start     = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
		collected = start.Add(24 * time.Hour)
		began     = start.Add(-240 * time.Hour)
	)
	const (
		mia     = "mia@example.com as viewer in domain web"
		expired = "Expired"
	)
	said := func(action, role, end string, at time.Time) audit.Event {
		e := audit.Event{Timestamp: at, Action: "Membership" + action, Application: shop, Namespace: "cho-system", Resource: "ChoDomainMembership/mia",
			Details: map[string]string{"application": shop, "domain": web, "identity": "mia@example.com", "role": role, "state": "Active"}}
		if end != "" {
			e.Details["expiresAt"] = end
		}
		switch action {
		case "Removed":
			delete(e.Details, "state")
		case expired:
			e.Details["state"] = action
		}
		return e
	}
	for name, c := range map[string]struct {
		change func(*choristerv1alpha1.ChoDomainMembership)
		events []audit.Event
		log    func(*audit.Excerpt)
		// what the line about it begins with, where it is, and what else it says
		want, in, detail string
	}{
		"as granted before the period":   {events: []audit.Event{said("Granted", "viewer", "", start.Add(-time.Hour))}},
		"the last event counts":          {events: []audit.Event{said("Granted", "org-admin", "", start.Add(-2*time.Hour)), said("Changed", "viewer", "", start.Add(-time.Hour))}},
		"changed while it was collected": {events: []audit.Event{said("Granted", "viewer", "", start), said("Changed", "org-admin", "", collected.Add(time.Second))}},
		"granted while it was collected": {events: []audit.Event{said("Removed", "viewer", "", start), said("Granted", "viewer", "", collected.Add(-time.Second))}},
		"gives nothing":                  {change: func(m *choristerv1alpha1.ChoDomainMembership) { m.Status.Phase = expired }},
		"another role than in the log": {events: []audit.Event{said("Granted", "org-admin", "2026-02-01T00:00:00Z", start)},
			want: "**Access that is not as the audit log says**: " + mia + ". The last event says role org-admin and expires at 2026-02-01T00:00:00Z", in: "wrong", detail: "event 1"},
		"taken away in the log": {events: []audit.Event{said("Granted", "viewer", "", start), said("Removed", "viewer", "", start.Add(time.Hour))},
			want: "**Access that is not as the audit log says**: " + mia + ". The last event, from 2026-01-02 01:00:00, says that it was taken away", in: "wrong"},
		"no event": {want: "**Access that the audit log doesn't know**: " + mia, in: "wrong", detail: "Since 2026-01-02 12:00:00"},
		"no event, because the log was off": {events: []audit.Event{{Timestamp: start.Add(13 * time.Hour), Action: audit.ActionLogOff,
			Details: map[string]string{audit.DetailFrom: "2026-01-02T12:00:10Z", audit.DetailUntil: "2026-01-02T13:00:00Z"}}},
			want: "**Access that the audit log doesn't know**: " + mia + ". No event says who gave it. chorister ran without its audit log then", in: "wrong", detail: "See event 1"},
		"no event, and the log was off later": {events: []audit.Event{{Timestamp: start.Add(14 * time.Hour), Action: audit.ActionLogOff,
			Details: map[string]string{audit.DetailFrom: "2026-01-02T13:00:00Z", audit.DetailUntil: "2026-01-02T14:00:00Z"}}},
			want: "**Access that the audit log doesn't know**: " + mia + ". No event says who gave it. Since", in: "wrong"},
		"no event about this one": {events: []audit.Event{func() audit.Event {
			e := said("Granted", "viewer", "", start)
			e.Namespace = "elsewhere"
			return e
		}()}, want: "**Access that the audit log doesn't know**", in: "wrong"},
		"no event, and from before the period": {change: func(m *choristerv1alpha1.ChoDomainMembership) { m.CreationTimestamp.Time = start.Add(-time.Hour) },
			want: "**Whether the audit log has this access**: " + mia, in: "unknown", detail: "may lack events"},
		"no event, and from before the log": {log: func(l *audit.Excerpt) { l.Head.Began = collected.Add(-time.Hour) },
			want: "**Whether the audit log has this access**", in: "unknown"},
		"no event, and none were stored then": {events: []audit.Event{{Timestamp: start.Add(20 * time.Hour), Action: "X"}, {Timestamp: start.Add(21 * time.Hour), Action: "X"}},
			log: func(l *audit.Excerpt) { l.Head.StdoutOnly = 1 }, want: "**Whether the audit log has this access**", in: "unknown"},
		"no event, and none is stored": {events: []audit.Event{{Timestamp: start, Action: "X"}},
			log: func(l *audit.Excerpt) { l.Head.StdoutOnly, l.Lines = 1, nil }, want: "**Whether the audit log has this access**", in: "unknown"},
		"changed and not on record yet": {events: []audit.Event{said("Granted", "org-admin", "", start)},
			change: func(m *choristerv1alpha1.ChoDomainMembership) { m.Generation = 2 },
			want:   "**Whether the audit log has this access**: " + mia + ". Its latest change is not on record yet", in: "unknown"},
		"after its end": {events: []audit.Event{said("Granted", "viewer", "2026-01-02T21:00:00Z", start)},
			change: func(m *choristerv1alpha1.ChoDomainMembership) {
				m.Spec.ExpiresAt = &metav1.Time{Time: start.Add(21 * time.Hour)}
			},
			want: "**Access goes on after its end**: " + mia, in: "wrong", detail: "Since 2026-01-02 21:00:00"},
		"at its end": {events: []audit.Event{said("Granted", "viewer", "2026-01-02T23:59:30Z", start)},
			change: func(m *choristerv1alpha1.ChoDomainMembership) {
				m.Spec.ExpiresAt = &metav1.Time{Time: collected.Add(-30 * time.Second)}
			}},
		"after its end, with the event under way": {events: []audit.Event{said("Granted", "viewer", "2026-01-02T21:00:00Z", start)},
			change: func(m *choristerv1alpha1.ChoDomainMembership) {
				m.Spec.ExpiresAt = &metav1.Time{Time: start.Add(21 * time.Hour)}
				m.Status.Audited.Pending = []string{"{}"}
			}, want: "**Whether access has ended**: " + mia, in: "unknown"},
		"deleted long ago": {change: func(m *choristerv1alpha1.ChoDomainMembership) { m.DeletionTimestamp = &metav1.Time{Time: start} },
			want: "**Whether access has ended**: " + mia, in: "unknown"},
		"just deleted": {change: func(m *choristerv1alpha1.ChoDomainMembership) { m.DeletionTimestamp = &metav1.Time{Time: collected} }},
		"ended late": {events: []audit.Event{said("Granted", "viewer", "2026-01-01T22:00:00Z", start.Add(-5*time.Hour)), said(expired, "viewer", "2026-01-01T22:00:00Z", start.Add(time.Hour))},
			change: func(m *choristerv1alpha1.ChoDomainMembership) { m.Status.Phase = expired },
			want:   "From 2026-01-01 22:00:00 to 2026-01-02 01:00:00: **Access may have gone on after its end**: " + mia, in: "ended", detail: "event 2"},
		"ended on time": {events: []audit.Event{said("Granted", "viewer", "2026-01-02T01:00:00Z", start.Add(-5*time.Hour)), said(expired, "viewer", "2026-01-02T01:00:00Z", start.Add(time.Hour))},
			change: func(m *choristerv1alpha1.ChoDomainMembership) { m.Status.Phase = expired }},
		"its end was moved into the past": {events: []audit.Event{said("Granted", "viewer", "", start.Add(-5*time.Hour)), said(expired, "viewer", "2026-01-01T22:00:00Z", start.Add(time.Hour))},
			change: func(m *choristerv1alpha1.ChoDomainMembership) { m.Status.Phase = expired }},
	} {
		t.Run(name, func(t *testing.T) {
			m := choristerv1alpha1.ChoDomainMembership{
				ObjectMeta: metav1.ObjectMeta{Name: "mia", Namespace: "cho-system", Generation: 1, CreationTimestamp: metav1.Time{Time: start.Add(12 * time.Hour)}},
				Spec:       choristerv1alpha1.ChoDomainMembershipSpec{Application: shop, Domain: web, Identity: "mia@example.com", Role: "viewer"},
				Status:     choristerv1alpha1.ChoDomainMembershipStatus{Phase: "Active", Audited: &choristerv1alpha1.AuditedState{Generation: 1}},
			}
			if c.change != nil {
				c.change(&m)
			}
			log := periodLog(start, collected, c.events, m)
			log.Head.Began = began
			if c.log != nil {
				c.log(log)
			}
			s := newSummary(&Manifest{Application: shop, CollectedAt: collected, Period: Period{From: start, To: collected}},
				&content{memberships: []choristerv1alpha1.ChoDomainMembership{m}, log: log})
			got := map[string][]string{}
			for in, found := range map[string][]finding{"wrong": s.f.holds, "ended": s.f.ended, "unknown": s.f.unknown} {
				for i := range found {
					if line := found[i].markdown(); strings.Contains(line, "ccess") {
						got[in] = append(got[in], line)
					}
				}
			}
			if c.want == "" {
				if len(got) > 0 {
					t.Errorf("nothing is wrong, but there is %q", got)
				}
				return
			}
			if len(got) != 1 || len(got[c.in]) != 1 || !strings.HasPrefix(got[c.in][0], c.want) || !strings.Contains(got[c.in][0], c.detail) {
				t.Errorf("want one line in %q with %q and %q, got %q", c.in, c.want, c.detail, got)
			}
		})
	}
}

// The bundle has the event that gave access also if that was long before the period, and the
// summary names it where the access is listed.
func TestMembershipsWithTheirEvents(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	event := func(name, action string) audit.Event {
		return audit.Event{Timestamp: start.Add(-time.Hour), Action: action, Actor: "olga@example.com", Application: shop, Namespace: "cho-system", Resource: "ChoDomainMembership/" + name}
	}
	m := choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "mia", Namespace: "cho-system"}}
	log := periodLog(start, start.Add(time.Hour), []audit.Event{event("mia", "MembershipGranted"), event("mia", "MembershipChanged"), event("gone", "MembershipRemoved")}, m)
	if got := log.EarlierRecords(); len(got) != 1 || got[0].Seq != 2 {
		t.Fatalf("want the last event about the access that is there, got %v", got)
	}
	for _, action := range []string{"MembershipGranted", "MembershipChanged"} {
		if !slices.Contains(Beginnings(), action) {
			t.Errorf("nobody asks the log for %s", action)
		}
	}
	s := newSummary(&Manifest{Application: shop}, &content{memberships: []choristerv1alpha1.ChoDomainMembership{m}, log: log})
	s.membershipSection()
	if !strings.Contains(s.String(), "| Changed, olga@example.com (event 2) |") {
		t.Errorf("the event isn't there:\n%s", s)
	}
}
