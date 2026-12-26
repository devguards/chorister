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
			e.Namespace, e.Details[factState] = "elsewhere", "Expired" // so it is no access that the cluster would have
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

// Access goes at once and comes back only when the log has room. Part 4 says from when to when it was
// gone, and by whom, whatever became of it since.
func TestAccessThatWasGoneForAWhile(t *testing.T) {
	const (
		dev   = "ben as developer in domain shop/web"
		admin = "ben as org-admin in domain shop/web"
		owner = "ben as owner of sandbox try in domain shop/web"
		intro = "Access that was gone for a while"
	)
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	member := func(actor, action, role, state string, more ...string) audit.Event {
		return logged(actor, action, "ChoDomainMembership/ben", append([]string{"application", shop, "domain", web, "identity", "ben", "role", role, "state", state}, more...)...)
	}
	sandbox := func(actor, action, who string, more ...string) audit.Event {
		return logged(actor, action, "ChoSandbox/try", append([]string{"application", shop, "domain", web, "name", "try", "owner", who}, more...)...)
	}
	edited := func(actor, action, resource, takenBack string) audit.Event {
		return logged(actor, action, resource, "takenBack", takenBack)
	}
	const other = "olga as owner of sandbox try in domain shop/web"
	for name, test := range map[string]struct {
		events      []audit.Event // one an hour
		want, never []string
		logged      []string // when the log took the last ones, if later
	}{
		"taken and given back while the log was full": {[]audit.Event{
			member("ada", "MembershipGranted", "developer", "Active"),
			member("ada", "MembershipReplaced", "developer", "Replaced", "editedAt", "2026-01-02T01:59:00Z", "takenBack", "2026-01-02T01:59:00Z "+dev),
			edited("ada", "MembershipEdited", "ChoDomainMembership/ben", "2026-01-02T01:59:00Z "+dev),
			member("carl", "MembershipGranted", "developer", "Active", "editedAt", "2026-01-02T02:30:00Z", "takenBack", "2026-01-02T02:30:00Z ben as viewer in domain shop/web"),
		}, []string{
			"- " + dev + ": gone from 2026-01-02 02:00:00 to 2026-01-02 04:00:00. Taken away by ada at 2026-01-02 01:59:00 (event 2), given back by carl at 2026-01-02 02:30:00 (event 4)",
			"- ben as viewer in domain shop/web: declared, and taken back by carl at 2026-01-02 02:30:00 (event 4). Nobody had it",
		}, []string{"No event says that it was gone"}, nil},
		"its end came": {[]audit.Event{
			member("ada", "MembershipGranted", "developer", "Active"),
			member("system:chorister-controller", "MembershipExpired", "developer", "Expired"),
			member("ada", "MembershipGranted", "developer", "Active"),
		}, []string{dev + ": gone from 2026-01-02 02:00:00 to 2026-01-02 03:00:00. Its end came (event 2), given back by ada at 2026-01-02 03:00:00 (event 3)"}, nil, nil},
		"chorister saw only the end of it": {[]audit.Event{
			member("ada", "MembershipGranted", "developer", "Active"),
			edited("ada", "MembershipEdited", "ChoDomainMembership/ben", "2026-01-02T01:10:00Z "+dev),
			member("carl", "MembershipChanged", "developer", "Active", "undone", "x", "takenBack", "2026-01-02T01:20:00Z "+admin),
		}, []string{
			dev + ": taken back by ada at 2026-01-02 01:10:00 (event 2), and given again before event 3 was written. No event says that it was gone",
			admin + ": declared, and taken back by carl at 2026-01-02 01:20:00 (event 3). Nobody had it",
		}, []string{"gone from"}, nil},
		"another role, and that is that": {[]audit.Event{
			member("ada", "MembershipGranted", "developer", "Active"),
			member("ada", "MembershipChanged", "viewer", "Active", "takenBack", "2026-01-02T01:59:00Z "+dev),
			member("ada", "MembershipRemoved", "viewer", ""),
		}, nil, []string{intro}, nil},
		"the log begins with it": {[]audit.Event{
			member("ada", "MembershipChanged", "viewer", "Active", "takenBack", "2026-01-02T00:59:00Z "+dev),
		}, nil, []string{intro}, nil},
		"the owner of a sandbox": {[]audit.Event{
			sandbox("ben", "SandboxCreated", "ben"),
			sandbox("ada", "SandboxOwnerRemoved", "ben", "state", "ownerless"),
			sandbox("olga", "SandboxChanged", "ben"),
		}, []string{owner + ": gone from 2026-01-02 02:00:00 to 2026-01-02 03:00:00. Taken away by ada at 2026-01-02 02:00:00 (event 2), given back by olga"}, nil, nil},
		"the owner of a sandbox, given to somebody and back while the log was full": {[]audit.Event{
			sandbox("ben", "SandboxCreated", "ben"),
			sandbox("ada", "SandboxChanged", "olga", "takenBack", "2026-01-02T01:59:00Z "+owner),
			sandbox("ada", "SandboxChanged", "ben", "takenBack", "2026-01-02T02:10:00Z "+other),
			sandbox("ada", "SandboxChanged", "olga", "takenBack", "2026-01-02T03:59:00Z "+owner),
		}, []string{
			"- " + other + ": declared, and taken back by ada at 2026-01-02 02:10:00 (event 3). Nobody had it, because",
			"- " + owner + ": gone from 2026-01-02 02:00:00 to 2026-01-02 03:00:00",
		}, []string{other + ": gone"}, []string{"2026-01-02T03:00:00Z", "2026-01-02T03:00:01Z", "2026-01-02T04:00:00Z"}},
		"the log had room just before the owner lost it": {[]audit.Event{
			sandbox("ben", "SandboxCreated", "ben"),
			sandbox("ada", "SandboxChanged", "olga", "takenBack", "2026-01-02T01:59:00Z "+owner),
			sandbox("ada", "SandboxChanged", "ben", "takenBack", "2026-01-02T02:10:00Z "+other),
		}, nil, []string{"Nobody had it"}, []string{"2026-01-02T02:10:02Z", "2026-01-02T02:10:03Z"}},
	} {
		t.Run(name, func(t *testing.T) {
			for i := range test.events {
				test.events[i].Timestamp = start.Add(time.Duration(i+1) * time.Hour)
			}
			end := start.Add(24 * time.Hour)
			log := periodLog(start, end, test.events)
			for i, at := range test.logged {
				var err error
				if log.Lines[len(log.Lines)-len(test.logged)+i].Time, err = time.Parse(time.RFC3339, at); err != nil {
					t.Fatal(err)
				}
			}
			s := newSummary(&Manifest{Application: shop, CollectedAt: end, Period: Period{From: start, To: end}},
				&content{memberships: []choristerv1alpha1.ChoDomainMembership{}, log: log})
			s.membershipSection()
			expectText(t, s.String(), test.want, test.never)
		})
	}
}
