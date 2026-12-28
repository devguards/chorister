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
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/report"
)

// periodLog is a log that was read for a period, with what the bundle has from before it.
func periodLog(from, to time.Time, all []audit.Event, memberships ...choristerv1alpha1.ChoDomainMembership) *audit.Excerpt {
	log := events(from.Add(-240*time.Hour), all...)
	log.From, log.Read = from, to
	first := slices.IndexFunc(log.Lines, func(line audit.Line) bool { return !line.Time.Before(from) })
	if first < 0 {
		first = len(log.Lines)
	}
	log.Earlier, log.Lines = log.Lines[:first:first], log.Lines[first:]
	var steps audit.Steps
	for _, line := range log.Earlier {
		steps.Add(line.Text)
	}
	log.Connect(&steps)
	log.Keep(stillOpen(log, shop, memberships))
	return log
}

// linesAbout are the lines of part 1 with a text in them.
func linesAbout(title string, found []finding) (lines []string) {
	for i := range found {
		if line := found[i].markdown(); strings.Contains(line, title) && !strings.Contains(found[i].title, "udit log") {
			lines = append(lines, line)
		}
	}
	return lines
}

// The bundle doesn't have the policies next to the audit log, so it can't tell by them that one is right again.
func TestAlteredPolicyOfTheMonitoringStack(t *testing.T) {
	began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	altered := func(action string) audit.Event {
		return audit.Event{Action: action, Resource: "ChoCluster/cluster", Details: map[string]string{"policy": "NetworkPolicy cho-monitoring/loki",
			"altered": "spec.ingress", "found": `{"spec":{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{}}]}]}}`}}
	}
	const says = "**A network policy of chorister that something changed on its way into the cluster**: NetworkPolicy cho-monitoring/loki lets in every namespace, any port. " +
		"Changed: spec.ingress. It is there to keep others out of the audit log and the metrics. The check audit-log-access says whether the network is open now"
	c := &content{access: &access.Matrix{}, policies: []unstructured.Unstructured{}, log: events(began, altered("ForeignNetworkPolicyFound"))}
	m := &Manifest{Application: shop, CollectedAt: began.Add(24 * time.Hour)}
	f := newSummary(m, c).f
	if want := says + ". Since 2026-01-01 01:00:00 (see event 1)"; !slices.ContainsFunc(f.holds, func(f finding) bool { return f.markdown() == want }) {
		t.Errorf("want %s\namong %+v\nended %+v", want, f.holds, f.ended)
	}
	c.log = events(began, altered("ForeignNetworkPolicyFound"), altered("ForeignNetworkPolicyGone"))
	f = newSummary(m, c).f
	if want := "From 2026-01-01 01:00:00 to 02:00:00: " + says + " (see events 1 and 2)"; !slices.ContainsFunc(f.ended, func(f finding) bool { return f.markdown() == want }) {
		t.Errorf("want %s\namong %+v", want, f.ended)
	}
}

// Part 1 has what is wrong when the bundle is collected, however long ago it began, and
// what was wrong at any time in the period. That holds for every kind of finding.
func TestFindingsOverThePeriod(t *testing.T) {
	const (
		policy  = "NetworkPolicy shop-web/emergency"
		binding = "RoleBinding shop-web/evil"
		compute = "ChoCompute shop-web/api"
		cause   = "policy-audit-mode is on"
		unclear = "Not checked: a node"
	)
	var (
		start     = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
		collected = start.Add(24 * time.Hour)
	)
	foreign := func(key string) func(*content) {
		return func(c *content) { c.declared.Application.Status.Rules.Foreign = map[string]string{key: "x"} }
	}
	type kind struct {
		name, title string
		found, gone audit.Event
		// holds puts it into the cluster as it is when the bundle is collected.
		holds func(*content)
		// doubt says that it is among what couldn't be checked.
		doubt bool
	}
	event := func(action string, details ...string) audit.Event {
		e := audit.Event{Action: action, Application: shop, Resource: "ChoApplication/shop", Details: map[string]string{}}
		for i := 0; i < len(details); i += 2 {
			e.Details[details[i]] = details[i+1]
		}
		return e
	}
	differs := func(action string, verdict access.Verdict, cause string) audit.Event {
		return event(action, "difference", string(verdict), "cause", cause, "paths", "a -> b, everything")
	}
	kinds := []kind{
		{name: "policy", title: "A network policy that is not from chorister**: " + policy,
			found: event("ForeignNetworkPolicyFound", "policy", policy), gone: event("ForeignNetworkPolicyGone", "policy", policy),
			holds: func(c *content) {
				foreign("NetworkPolicy/shop-web/emergency")(c)
				p := unstructured.Unstructured{}
				p.SetKind("NetworkPolicy")
				p.SetNamespace("shop-web")
				p.SetName("emergency")
				c.policies = append(c.policies, p)
			}},
		{name: "rights", title: "Rights that no membership gives**: " + binding,
			found: event("ForeignRoleBindingFound", "binding", binding), gone: event("ForeignRoleBindingGone", "binding", binding),
			holds: foreign("RoleBinding/shop-web/evil")},
		{name: "component", title: "Something in production that no promotion put there like this**: " + compute,
			found: event("UnpromotedComponentFound", "component", compute), gone: event("UnpromotedComponentGone", "component", compute),
			holds: foreign("ChoCompute/shop-web/api")},
		{name: "pods", title: "Something runs in production that no component explains**: Pod shop-web/miner",
			found: event("UnexplainedPodsFound", "pods", "Pod shop-web/miner", "found",
				`{"spec":{"account":"default","image":"busybox:1.36","pods":"miner","since":"2026-03-01T10:00:00Z","why":"Pod miner has no owner"}}`),
			gone:  event("UnexplainedPodsGone", "pods", "Pod shop-web/miner"),
			holds: foreign("Pod/shop-web/miner")},
		{name: "altered", title: "What a component in production is made of was not as promoted**: Deployment shop-web/api",
			found: event("AlteredObjectFound", "altered", "Altered Deployment shop-web/api"), gone: event("AlteredObjectGone", "altered", "Altered Deployment shop-web/api"),
			holds: foreign("Altered Deployment/shop-web/api")},
		{name: "limit", title: "Something that is not from chorister scales or limits production**: PodDisruptionBudget shop-web/mine",
			found: event("ForeignLimitFound", "limit", "PodDisruptionBudget shop-web/mine"), gone: event("ForeignLimitGone", "limit", "PodDisruptionBudget shop-web/mine"),
			holds: foreign("PodDisruptionBudget/shop-web/mine")},
		{name: "stream", title: "Somebody used StackGres directly on a database in production**: SGStream shop-web/leak",
			found: event("ForeignDatabaseObjectFound", "databaseObject", "SGStream shop-web/leak"), gone: event("ForeignDatabaseObjectGone", "databaseObject", "SGStream shop-web/leak"),
			holds: foreign("SGStream/shop-web/leak")},
		{name: "unedited", title: "The content of an object changed, and nobody edited it**: ChoNetwork shop-web/api",
			found: event("SpecChangedWithoutEdit", "object", "ChoNetwork shop-web/api"), gone: event("SpecChangedWithoutEditOver", "object", "ChoNetwork shop-web/api"),
			holds: func(c *content) {
				foreign("")(c)
				c.declared.Application.Status.Rules.Foreign = nil
				network := choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-web", Name: "api"}}
				network.Status.Audited = &choristerv1alpha1.AuditedState{Unedited: map[string]string{"egress": "x"}}
				c.declared.Networks = []choristerv1alpha1.ChoNetwork{network}
			}},
		{name: "missing", title: "Something is missing in production that no promotion took away**: " + compute,
			found: event("PromotedComponentMissing", "component", compute), gone: event("PromotedComponentSettled", "component", compute),
			holds: func(c *content) {
				foreign("")(c)
				c.declared.Application.Status.Rules.Foreign = nil
				c.declared.Application.Status.Missing = map[string]string{"ChoCompute/shop-web/api": "is gone"}
			}},
		{name: "volume", title: "The volume of a component in production was deleted, or is another one**: PersistentVolumeClaim shop-web/data-jobs-0",
			found: event("ProductionVolumeLost", "claim", "PersistentVolumeClaim shop-web/data-jobs-0", "component", "ChoQueue shop-web/jobs"),
			gone:  event("ProductionVolumeSettled", "claim", "PersistentVolumeClaim shop-web/data-jobs-0", "component", "ChoQueue shop-web/jobs"),
			holds: func(c *content) {
				foreign("")(c)
				c.declared.Application.Status.Rules.Foreign = nil
				c.declared.Application.Status.Missing = map[string]string{"PersistentVolumeClaim/shop-web/data-jobs-0": "was deleted"}
			}},
		{name: "database", title: "The SGCluster of a database in production was deleted, or is another one**: SGCluster shop-web/web-main",
			found: event("ProductionDatabaseLost", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main"),
			gone:  event("ProductionDatabaseSettled", "sgCluster", "SGCluster shop-web/web-main", "component", "ChoDatabase shop-web/main"),
			holds: func(c *content) {
				foreign("")(c)
				c.declared.Application.Status.Rules.Foreign = nil
				c.declared.Application.Status.Missing = map[string]string{"SGCluster/shop-web/web-main": "was deleted"}
			}},
		{name: "admission rules", title: "The rules that let only chorister change the network, access and production",
			found: audit.Event{Action: "AdmissionRulesMissing", Resource: "ChoCluster/cluster", Details: map[string]string{"problems": "ValidatingAdmissionPolicy chorister-rights is missing"}},
			gone:  audit.Event{Action: "AdmissionRulesRestored", Resource: "ChoCluster/cluster", Details: map[string]string{"previous.problems": "ValidatingAdmissionPolicy chorister-rights is missing"}},
			holds: func(c *content) { c.compliance.Checks[0].Status = report.CheckFail }},
		{name: "webhooks", title: "The webhooks that check every change of applications, memberships and requests",
			found: audit.Event{Action: "WebhooksMissing", Resource: "ChoCluster/cluster", Details: map[string]string{"problems": "ValidatingWebhookConfiguration chorister-validating-webhook-configuration is missing"}},
			gone:  audit.Event{Action: "WebhooksRestored", Resource: "ChoCluster/cluster", Details: map[string]string{"previous.problems": "ValidatingWebhookConfiguration chorister-validating-webhook-configuration is missing"}},
			holds: func(c *content) { c.compliance.Checks[0].Status = report.CheckFail }},
		{name: "rights of chorister", title: "all the rights that it needs for its work",
			found: audit.Event{Action: "OwnRightsMissing", Resource: "ChoCluster/cluster", Details: map[string]string{"problems": "chorister can't close links"}},
			gone:  audit.Event{Action: "OwnRightsRestored", Resource: "ChoCluster/cluster", Details: map[string]string{"previous.problems": "chorister can't close links"}},
			holds: func(c *content) { c.compliance.Checks[2].Status = report.CheckFail }},
		{name: "backups", title: "A database in production had no backups, or they had a problem**: web/main. It has no backups",
			found: event("DatabaseNotBackedUp", "database", "web/main", "state", "It has no backups"),
			gone:  event("DatabaseBackedUpAgain", "database", "web/main", "state", "It has no backups"),
			holds: func(c *content) { c.compliance.Checks[1].Status = report.CheckFail }},
		{name: "changes", title: "Changes of a database in production didn't get into the bucket in time, so a restored one could have lacked them**: web/main. Only the changes up to noon",
			found: event("DatabaseChangesNotSaved", "database", "web/main", "state", "Only the changes up to noon"),
			gone:  event("DatabaseChangesSavedAgain", "database", "web/main", "state", "Only the changes up to noon"),
			holds: func(c *content) { c.compliance.Checks[1].Status = report.CheckFail }},
		{name: "away", title: "the database web/main in production**: no instance takes writes",
			found: event("DatabaseAway", "database", "web/main", "state", "no instance takes writes"),
			gone:  event("DatabaseAwayOver", "database", "web/main", "state", "no instance takes writes"),
			holds: func(c *content) {
				foreign("")(c)
				c.declared.Application.Status.Rules.Foreign = nil
				c.declared.Application.Status.Databases = map[string]choristerv1alpha1.DatabaseState{"web/main": {AwaySince: &metav1.Time{Time: start}, Problem: "no instance takes writes"}}
			}},
		{name: "open path", title: notDeclaredTitle,
			found: differs("AccessDifferenceFound", access.NotDeclared, cause), gone: differs("AccessDifferenceGone", access.NotDeclared, cause),
			holds: func(c *content) {
				c.access.Rows = []access.Row{{From: "a", To: "b", Ports: "everything", Verdict: access.NotDeclared, Why: cause}}
			}},
		{name: "unclear path", title: "", doubt: true,
			found: differs("AccessDifferenceFound", access.Unknown, unclear), gone: differs("AccessDifferenceGone", access.Unknown, unclear),
			holds: func(c *content) { c.access.Unchecked = []string{"a node"} }},
	}
	type moment string
	const (
		before   moment = "before the period"
		forgot   moment = "before the period, and the log doesn't know when"
		within   moment = "in the period"
		justNow  moment = "just now, without an event"
		notEnded moment = "not"
		deleted  moment = "with the application"
	)
	for _, k := range kinds {
		for _, c := range []struct {
			began, ended moment
			holds        bool
			want         string // what the line begins or ends with
		}{
			{before, before, false, ""},
			{before, within, false, "From 2026-01-01 12:00:00 to 2026-01-02 02:00:00: "},
			{before, justNow, false, "From 2026-01-01 12:00:00 to 2026-01-03 00:00:00: "},
			{before, notEnded, true, "Since 2026-01-01 12:00:00"},
			{forgot, within, false, "Until 2026-01-02 02:00:00: "},
			{forgot, notEnded, true, ""},
			{within, within, false, "From 2026-01-02 01:00:00 to 02:00:00: "},
			{within, justNow, false, "From 2026-01-02 01:00:00 to 2026-01-03 00:00:00: "},
			{within, notEnded, true, "Since 2026-01-02 01:00:00"},
			{before, deleted, false, "From 2026-01-01 12:00:00 to 2026-01-02 02:00:00: "},
			{within, deleted, false, "From 2026-01-02 01:00:00 to 02:00:00: "},
		} {
			t.Run(fmt.Sprintf("%s, began %s, ended %s", k.name, c.began, c.ended), func(t *testing.T) {
				var all []audit.Event
				add := func(e audit.Event, at time.Time) {
					e.Timestamp = at
					all = append(all, e)
				}
				switch c.began {
				case before:
					add(k.found, start.Add(-12*time.Hour))
				case within:
					add(k.found, start.Add(time.Hour))
				}
				switch c.ended {
				case before:
					add(k.gone, start.Add(-11*time.Hour))
				case within:
					add(k.gone, start.Add(2*time.Hour))
				case deleted:
					if k.found.Application == "" {
						t.Skip("this is about the cluster")
					}
					add(event("ApplicationDeleted"), start.Add(2*time.Hour))
				}
				log := periodLog(start, collected, all)
				state := &content{access: &access.Matrix{}, policies: []unstructured.Unstructured{}, log: log,
					compliance: &report.ComplianceResult{Checks: []report.ComplianceCheck{{ControlID: "admission-rules-installed", Status: report.CheckPass},
						{ControlID: "databases-backed-up", Status: report.CheckPass}, {ControlID: report.OwnProtectionControl, Status: report.CheckPass}}},
					declared: &declared{Application: choristerv1alpha1.ChoApplication{Status: choristerv1alpha1.ChoApplicationStatus{Rules: &choristerv1alpha1.NetworkRules{}, Access: &choristerv1alpha1.AccessStatus{CheckedAt: metav1.Time{Time: collected}}}}}}
				if c.ended == notEnded {
					k.holds(state)
				}
				s := newSummary(&Manifest{Application: shop, CollectedAt: collected, Period: Period{From: start, To: collected}}, state)

				holds, ended := s.f.holds, s.f.ended
				if k.doubt {
					holds = slices.DeleteFunc(slices.Clone(s.f.unknown), func(f finding) bool { return !f.until.IsZero() })
					ended = slices.DeleteFunc(slices.Clone(s.f.unknown), func(f finding) bool { return f.until.IsZero() })
				}
				got, other := linesAbout(k.title, ended), linesAbout(k.title, holds)
				if c.holds {
					got, other = other, got
				}
				if c.began == before && c.ended == before {
					if len(got)+len(other) > 0 {
						t.Errorf("it isn't about the period, but there is %q %q", got, other)
					}
					return
				}
				if (k.name == "admission rules" || k.name == "webhooks" || k.name == "rights of chorister" || k.name == "backups" || k.name == "changes") && c.holds && c.began == forgot {
					if !slices.ContainsFunc(s.f.holds, func(f finding) bool { return strings.HasPrefix(f.title, "Check failed") }) {
						t.Error("the check that failed isn't there")
					}
					return
				}
				if k.doubt && c.holds && c.want != "" {
					c.want = "" // It is a line of the comparison, which has no time.
				}
				if len(got) != 1 || len(other) != 0 || !strings.Contains(got[0], c.want) {
					t.Errorf("want one line with %q, got %q and %q", c.want, got, other)
				}
				if c.ended == deleted && len(got) == 1 && !strings.Contains(got[0], "when the application was deleted") {
					t.Errorf("it doesn't say why it ended: %q", got[0])
				}
				if c.ended == justNow && len(got) == 1 && !strings.Contains(got[0], "no event says when") {
					t.Errorf("it doesn't say how it knows: %q", got[0])
				}
			})
		}
	}
}

// While no controller ran, nobody noticed what others did. It isn't among what was wrong, but among what wasn't checked.
func TestNobodyWatched(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	away := func(from, until int, since bool) audit.Event {
		at := func(minutes int) string { return start.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339) }
		e := audit.Event{Action: "ControllerAway", Resource: "ChoCluster/cluster", Timestamp: start.Add(time.Duration(until) * time.Minute), Details: map[string]string{"until": at(until)}}
		if since {
			e.Details["since"] = at(from)
		}
		return e
	}
	const after = "What others changed in that time, chorister found only after it, and what they had undone by then it never saw. Only the log of the Kubernetes API server can say that"
	for want, all := range map[string][]audit.Event{
		"From 2026-01-02 00:10:00 to 00:40:00: **chorister was away, and nobody watched the cluster**: " + after + " (see event 1)": {away(10, 40, true)},
		"Until 2026-01-02 00:40:00: **chorister was away, and nobody watched the cluster**: Nobody knows since when: the Lease that says so was gone. " +
			after + " (see event 1)": {away(0, 40, false)},
		"**chorister was away, and nobody watched the cluster**: 2 times, the first at 2026-01-02 00:10:00, the last until 01:20:00, 50 minutes in all. " + after + " (see part 8)": {away(10, 40, true), away(60, 80, true)},
	} {
		s := newSummary(&Manifest{Application: shop, CollectedAt: start.Add(2 * time.Hour), Period: Period{From: start, To: start.Add(2 * time.Hour)}},
			&content{log: periodLog(start, start.Add(2*time.Hour), all)})
		got := linesAbout("chorister was away", s.f.unknown)
		if len(got) != 1 || got[0] != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if many := len(s.manyTimes()) == 1; many != strings.Contains(want, "part 8") {
			t.Errorf("part 8 has each time: %t", many)
		}
	}
}

// A database that comes and goes is one line, and what chorister did itself isn't among what is wrong.
func TestADatabaseThatWasAwayIsOneLine(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	at := func(minutes int) string { return start.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339) }
	var all []audit.Event
	add := func(minutes int, action string, details ...string) {
		e := audit.Event{Action: action, Application: shop, Resource: "ChoApplication/shop", Timestamp: start.Add(time.Duration(minutes) * time.Minute),
			Details: map[string]string{"database": "web/main", "state": "no instance takes writes"}}
		for i := 0; i < len(details); i += 2 {
			e.Details[details[i]] = details[i+1]
		}
		all = append(all, e)
	}
	for _, began := range []int{10, 20, 30, 40} {
		add(began+2, "DatabaseAway", "since", at(began))
		add(began+4, "DatabaseAwayOver", "since", at(began), "until", at(began+3), "primary", "web-main-1", "previous.primary", "web-main-0")
	}
	why := "chorister has it start again to get the size large, which promotion req-7 brought"
	add(50, "DatabaseAway", "since", at(50), "reason", why)
	add(51, "DatabaseAwayOver", "since", at(50), "until", at(51), "reason", why)
	add(60, "DatabasePrimaryChanged", "since", at(59), "primary", "web-main-0", "previous.primary", "web-main-1")
	s := newSummary(&Manifest{Application: shop, CollectedAt: start.Add(2 * time.Hour), Period: Period{From: start, To: start.Add(2 * time.Hour)}},
		&content{log: periodLog(start, start.Add(2*time.Hour), all)})
	if len(s.f.ended) != 1 || !strings.Contains(s.f.ended[0].markdown(), "**Nobody could use the database web/main in production**: 4 times, the first at 2026-01-02 00:10:00, the last until 00:43:00, 12 minutes in all") {
		t.Errorf("want one line, got %+v", s.f.ended)
	}
	want := []string{"Nobody could use the database web/main from 2026-01-02 00:50:00 to 00:51:00: no instance takes writes. The reason: " + why + " (see events 9 and 10)",
		"In the database web/main, web-main-0 took over from web-main-1 at 2026-01-02 00:59:00. chorister didn't see it away, so nobody knows for how long it took no writes before that (see event 11)"}
	if !slices.Equal(s.f.setup, want) {
		t.Errorf("got %q, want %q", s.f.setup, want)
	}
}

// PostgreSQL that can't start says at first that it is starting. The evidence says what chorister saw later.
func TestADatabaseThatDoesNotStartSaysSo(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	event := func(minutes int, action, state string) audit.Event {
		return audit.Event{Action: action, Application: shop, Resource: "ChoApplication/shop", Timestamp: start.Add(time.Duration(minutes) * time.Minute),
			Details: map[string]string{"database": "web/main", "state": state, "since": start.Add(10 * time.Minute).Format(time.RFC3339)}}
	}
	began := event(10, "DatabaseAway", "it is starting")
	for want, c := range map[string]*content{
		"**Nobody can use the database web/main in production**: it doesn't start. ": {
			log: periodLog(start, start.Add(time.Hour), []audit.Event{began}),
			declared: &declared{Application: choristerv1alpha1.ChoApplication{Status: choristerv1alpha1.ChoApplicationStatus{
				Databases: map[string]choristerv1alpha1.DatabaseState{"web/main": {AwaySince: &metav1.Time{Time: start.Add(10 * time.Minute)}, Problem: "it doesn't start"}}}}}},
		"**Nobody could use the database web/main in production**: it doesn't start. ": {
			log: periodLog(start, start.Add(time.Hour), []audit.Event{began, event(20, "DatabaseAwayOver", "it doesn't start")})},
	} {
		s := newSummary(&Manifest{Application: shop, CollectedAt: start.Add(time.Hour), Period: Period{From: start, To: start.Add(time.Hour)}}, c)
		got := ""
		for _, f := range slices.Concat(s.f.holds, s.f.ended) {
			got += f.markdown()
		}
		if !strings.Contains(got, want) || strings.Contains(got, "it is starting") {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// An application can be deleted with something still wrong, and another one can get its name.
func TestAnotherApplicationWithTheSameNameBeginsAnew(t *testing.T) {
	event := func(action string) audit.Event {
		return audit.Event{Action: action, Application: shop, Resource: "ChoApplication/shop", Details: map[string]string{"component": "ChoQueue shop-web/jobs"}}
	}
	all := episodes(events(time.Now(), event("PromotedComponentMissing"), event("ApplicationDeleted"), event("PromotedComponentMissing")).Records(),
		"PromotedComponentMissing", "PromotedComponentSettled", ofMissing)
	if len(all) != 2 || all[0].end == nil || all[1].end != nil {
		t.Errorf("want one that ended and one that didn't, got %+v", all)
	}
}

// What only the controller can notice is not "nothing" when it couldn't look.
func TestFindingsWithoutTheController(t *testing.T) {
	collected := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	checked := func(ago time.Duration) *choristerv1alpha1.AccessStatus {
		return &choristerv1alpha1.AccessStatus{CheckedAt: metav1.Time{Time: collected.Add(-ago)}}
	}
	rules := &choristerv1alpha1.NetworkRules{}
	for name, c := range map[string]struct {
		status choristerv1alpha1.ChoApplicationStatus
		want   string
	}{
		"it runs":           {choristerv1alpha1.ChoApplicationStatus{Rules: rules, Access: checked(time.Hour)}, ""},
		"it doesn't run":    {choristerv1alpha1.ChoApplicationStatus{Rules: rules, Access: checked(3 * time.Hour)}, "its last sign of life is from 2026-01-01 21:00:00"},
		"it says so":        {choristerv1alpha1.ChoApplicationStatus{Rules: rules, Access: checked(-1000 * time.Hour)}, "nobody knows when it gave its last sign of life"},
		"it hasn't started": {choristerv1alpha1.ChoApplicationStatus{}, "it has not compared anything yet"},
		"it couldn't look": {choristerv1alpha1.ChoApplicationStatus{Rules: rules, Access: checked(0),
			Conditions: []metav1.Condition{{Type: "RightsFromMemberships", Status: metav1.ConditionUnknown, Message: "no answer"}}}, "no answer"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSummary(&Manifest{CollectedAt: collected}, &content{declared: &declared{Application: choristerv1alpha1.ChoApplication{Status: c.status}}})
			got := ""
			for _, f := range s.f.unknown {
				got += f.markdown()
			}
			if (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
