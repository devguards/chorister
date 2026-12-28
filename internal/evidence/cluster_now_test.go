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
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/report"
)

// The log can lack the event that something next to the audit log is gone. The bundle has what the ChoCluster says, so nothing is
// called wrong now that isn't there, and what is there is named also without an event.
func TestWhatIsNextToTheAuditLogNow(t *testing.T) {
	const cluster = "ChoCluster/default"
	const part = "Somebody changed what the audit log and the metrics are stored or read with"
	const guest, own, content = "Something next to the audit log and the metrics that is not from chorister",
		"A network policy that is not from chorister", "The content of an object changed, and nobody edited it"
	log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop),
		audit.AsLogged(logged("unknown", "MonitoringGuestFound", cluster, ofGuest, "CiliumNetworkPolicy "+redact.Item(`cho-monitoring/token:"`), "found", "{}")),
		logged("unknown", "MonitoringPartAltered", cluster, ofPart, "Deployment cho-monitoring/loki", "found", "{}"),
		logged("unknown", "ForeignNetworkPolicyFound", cluster, ofPolicy, "NetworkPolicy cho-monitoring/loki", "found", "{}"),
		logged("unknown", "SpecChangedWithoutEdit", cluster, ofObject, "ChoCluster default", "changed", "dns"))
	there := &clusterNow{Guests: []string{`CiliumNetworkPolicy cho-monitoring/token:"`}, Policies: []string{"NetworkPolicy cho-monitoring/loki"},
		Parts: []string{"Deployment cho-monitoring/loki"}, Unedited: []string{"ChoCluster default"}}
	for name, c := range map[string]struct {
		now         *clusterNow
		holds, over []string
	}{
		"a bundle of an older version": {nil, []string{guest, own, part, content}, nil},
		"all is there":                 {there, []string{guest, own, part, content}, nil},
		"nothing is there any more":    {&clusterNow{Guests: []string{}, Policies: []string{}, Parts: []string{}, Unedited: []string{}}, nil, []string{guest, own, part, content}},
		"nobody knows about one":       {&clusterNow{Guests: []string{}, Unedited: []string{}}, []string{own, part}, []string{guest, content}},
	} {
		t.Run(name, func(t *testing.T) {
			cluster := foreign()
			cluster.declared.Cluster = c.now
			f := foundIn(log, cluster)
			for _, title := range c.holds {
				if !named(f.holds, title, "") || named(f.ended, title, "") {
					t.Errorf("%s: want it now and only once, got %+v and %+v", title, f.holds, f.ended)
				}
			}
			for _, title := range c.over {
				if named(f.holds, title, "") || !named(f.ended, title, "It was over when this was collected, and no event says when it ended") {
					t.Errorf("%s: want it to be over, got %+v", title, f.holds)
				}
			}
		})
	}
	now := foreign()
	now.declared.Cluster = there
	if f := foundIn(chainOf(t, 200, logged(ada, actionApplicationCreated, appShop)), now); !named(f.holds, guest, "No event in the bundle says since when") ||
		!named(f.holds, part, "No event in the bundle says since when") {
		t.Errorf("want what is there and in no event, got %+v", f.holds)
	}
}

func TestCollectWhatTheClusterSaysNow(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	collect := func() *clusterNow {
		return collectCluster(context.Background(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster).Build())
	}
	if now := collect(); now != nil {
		t.Errorf("chorister hasn't looked yet, so nobody knows: %+v", now)
	}
	cluster.Status.Audited = &choristerv1alpha1.AuditedState{Facts: []string{"other", compiler.GuestFact + "CiliumNetworkPolicy/cho-monitoring/mine 4.a.b", compiler.GuestFact + "Pods of Deployment/cho-monitoring/mine 4.a.b"}, Unedited: map[string]string{"dns": "x"}}
	now := collect()
	if now == nil || now.Policies != nil || now.Parts != nil || !slices.Equal(now.Guests, []string{"CiliumNetworkPolicy cho-monitoring/mine", "Pods of Deployment cho-monitoring/mine"}) || !slices.Equal(now.Unedited, []string{"ChoCluster default"}) {
		t.Errorf("got %+v", now)
	}
	cluster.Status.Rules = &choristerv1alpha1.NetworkRules{Foreign: map[string]string{"NetworkPolicy/cho-monitoring/loki": "a", "CiliumClusterwideNetworkPolicy//all": "b"}}
	if now := collect(); now == nil || !slices.Equal(now.Policies, []string{"CiliumClusterwideNetworkPolicy all", "NetworkPolicy cho-monitoring/loki"}) {
		t.Errorf("got %+v", now)
	}
	cluster.Status.Monitoring = &choristerv1alpha1.MonitoringRecord{Namespace: "cho-monitoring"}
	if now := collect(); now == nil || now.Parts == nil || len(now.Parts) > 0 {
		t.Errorf("want no part that somebody changed, got %+v", now)
	}
	cluster.Status.Audited.Facts = append(cluster.Status.Audited.Facts, compiler.StackFact+"Deployment/cho-monitoring/loki 4.a.b")
	if now := collect(); now == nil || !slices.Equal(now.Parts, []string{"Deployment cho-monitoring/loki"}) {
		t.Errorf("got %+v", now)
	}
}

// Rules that somebody takes away again and again get one event in ten minutes. The bundle says when they were right again before that
// event is in the log.
func TestTheEndOfAGapThatIsNotInTheLogYet(t *testing.T) {
	const rules = "The rules that let only chorister change the network, access and production"
	log := chainOf(t, 200, logged(ada, actionApplicationCreated, appShop),
		logged("unknown", "AdmissionRulesMissing", "ChoCluster/default", "problems", "ValidatingAdmissionPolicyBinding chorister-rights is missing"))
	began := log.Records()[1].Timestamp
	end := func(at time.Time, details map[string]string) string {
		return audit.Pack(audit.Event{Timestamp: at, Action: "AdmissionRulesRestored", Actor: "unknown", Resource: "ChoCluster/default", Details: details})
	}
	scheme := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	soon, later := began.Add(20*time.Second), began.Add(25*time.Second)
	for name, c := range map[string]struct {
		audited choristerv1alpha1.AuditedState
		until   time.Time
		says    string
		noEnd   bool
	}{
		"nothing noted": {audited: choristerv1alpha1.AuditedState{}, says: "no event says when it ended", noEnd: true},
		"one that waits": {audited: choristerv1alpha1.AuditedState{Repeated: map[string]choristerv1alpha1.RepeatedChange{"AdmissionRules": {
			Held: end(later, map[string]string{"until": soon.UTC().Format(time.RFC3339), "repeated": "7 times since " + soon.UTC().Format(time.RFC3339)})}}}, until: soon, says: "It came again at least 7 times after " + at(soon) + ", and it can have been over in between"},
		"one that Loki doesn't take": {audited: choristerv1alpha1.AuditedState{Pending: []string{end(later, nil)}}, until: later, says: "was not in the audit log yet"},
		"one about another rule that waits": {audited: choristerv1alpha1.AuditedState{Pending: []string{end(later, map[string]string{
			"previous.problems": "ValidatingAdmissionPolicyBinding chorister-volumes is missing", "repeated.problems": "ValidatingAdmissionPolicyBinding chorister-parts is missing"})}},
			until: later, says: "chorister-volumes and chorister-parts. "},
		"one with who else took it away": {audited: choristerv1alpha1.AuditedState{Pending: []string{end(later, map[string]string{"repeated": "3 times since " + soon.UTC().Format(time.RFC3339),
			"repeated.clients": "tool-b at 2026-01-01T19:05:00Z"})}}, until: later, says: ". Changed with tool-b at 2026-01-01T19:05:00Z"},
		"nobody knows when": {audited: choristerv1alpha1.AuditedState{Pending: []string{end(later, map[string]string{"untilUnknown": "why"})}}, until: later,
			says: "and nothing says since when", noEnd: true},
		"one of the gap before": {audited: choristerv1alpha1.AuditedState{Pending: []string{end(began.Add(-time.Minute), nil)}}, says: "no event says when it ended", noEnd: true},
	} {
		t.Run(name, func(t *testing.T) {
			cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
			cluster.Status.Audited = &c.audited
			with := foreign()
			with.compliance = &report.ComplianceResult{Checks: []report.ComplianceCheck{{ControlID: report.AdmissionRulesControl, Status: report.CheckPass}}}
			with.declared.Cluster = collectCluster(context.Background(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster).Build())
			f := foundIn(log, with)
			i := slices.IndexFunc(f.ended, func(one finding) bool { return strings.HasPrefix(one.title, rules) })
			if i < 0 {
				t.Fatalf("want it to be over, got %+v and %+v", f.holds, f.ended)
			}
			one := f.ended[i]
			if !strings.Contains(one.detail, c.says) || one.noEnd != c.noEnd || !c.until.IsZero() && one.until.Unix() != c.until.Unix() {
				t.Errorf("got until %v, no end %v: %s", one.until, one.noEnd, one.detail)
			}
		})
	}
}

// After the first times chorister holds back the events about what comes and goes, and then writes one that says how often it was. The rules were
// not away the whole time between the first and the last of these events.
func TestHowLongTheRulesWereAwayWhileEventsWereHeldBack(t *testing.T) {
	const rules = "AdmissionRules"
	at := func(seconds int, what string, details ...string) audit.Event {
		e := logged("unknown", rules+what, "ChoCluster/default", append(details, "problems", "ValidatingAdmissionPolicyBinding chorister-volumes is missing")...)
		e.Timestamp = time.Date(2026, 1, 1, 19, 0, seconds, 0, time.UTC)
		return e
	}
	first := []audit.Event{at(0, "Missing"), at(30, "Restored")}
	back := []audit.Event{at(60, "Missing"), at(700, "Missing", "repeated", "3 times since 2026-01-01T19:01:00Z"), at(1400, "Restored", "repeated", "2 times since 2026-01-01T19:11:40Z")}
	for name, c := range map[string]struct {
		events  []audit.Event
		waiting []waitingEvent
		want    []string
		// webhooks says that these are away too.
		webhooks bool
	}{
		"each has its events": {events: first, want: []string{"From 2026-01-01 19:00:00 to 19:00:30: ", "chorister-volumes. An administrator"}},
		"some are held back": {events: back, want: []string{"From 2026-01-01 19:01:00 to 19:23:20: ",
			"chorister-volumes. It came again at least 5 times after 2026-01-01 19:01:00, and it can have been over in between: nobody knows how long it lasted in all. An administrator"}},
		"both": {events: slices.Concat(first, back), want: []string{": at least 7 times, the first at 2026-01-01 19:00:00, the last until 19:23:20, at least 30 seconds in all. " +
			"There is no event for 5 of them, so nobody knows how long it lasted then. It was about chorister-volumes. "}},
		"another one was away in those that were held back": {events: slices.Concat(back[:1], []audit.Event{at(700, "Restored", "repeated", "8 times since 2026-01-01T19:01:00Z",
			"previous.problems", "ValidatingAdmissionPolicyBinding chorister-parts is missing", "repeated.problems", "ValidatingAdmissionPolicyBinding chorister-components is missing")}),
			want: []string{"chorister-volumes, chorister-parts and chorister-components. It came again at least 8 times", "Deployments, jobs and pods; "}},
		"another one is away in an event that waits": {events: back[:1], waiting: []waitingEvent{{Action: rules + "Missing", At: back[1].Timestamp, Repeated: "3 times since 2026-01-01T19:01:00Z",
			Problems: "ValidatingAdmissionPolicyBinding chorister-parts is missing"}}, want: []string{"chorister-volumes and chorister-parts. It came again at least 3 times"}},
		"only another one is away, by an event that waits": {events: back[:1], waiting: []waitingEvent{{Action: rules + "Missing", At: back[1].Timestamp,
			Still: "ValidatingAdmissionPolicyBinding chorister-parts is missing", Problems: "ValidatingAdmissionPolicyBinding chorister-parts is missing; ValidatingAdmissionPolicyBinding chorister-volumes is missing"}},
			want: []string{"chorister-parts. These were off too, and are right again: chorister-volumes. "}},
		"away now, with an event that waits": {events: back[:1], waiting: []waitingEvent{
			{Action: rules + "Missing", At: back[1].Timestamp, Repeated: "3 times since 2026-01-01T19:01:00Z"}, {Action: "WebhooksMissing", At: back[1].Timestamp, Repeated: "9 times since 2026-01-01T19:01:00Z"}},
			want: []string{"It came again at least 3 times after 2026-01-01 19:01:00, and it can have been over in between", "Since 2026-01-01 19:01:00"}, webhooks: true},
	} {
		t.Run(name, func(t *testing.T) {
			with := foreign()
			with.declared.Cluster = &clusterNow{Waiting: c.waiting}
			f := foundIn(events(time.Date(2026, 1, 1, 19, 0, 0, 0, time.UTC), c.events...), with)
			var lines, webhooks []string
			for _, one := range slices.Concat(f.holds, f.ended) {
				if one.rank == rulesOff && strings.HasPrefix(one.title, "The webhooks") {
					if webhooks = append(webhooks, one.detail); !strings.Contains(one.detail, "It came again at least 9 times") {
						t.Errorf("got %s", one.detail)
					}
				} else if one.rank == rulesOff {
					lines = append(lines, one.markdown())
				}
			}
			if (len(webhooks) == 1) != c.webhooks {
				t.Errorf("the webhooks: %q", webhooks)
			}
			if len(lines) != 1 {
				t.Fatalf("want one line, got %q", lines)
			}
			for _, want := range c.want {
				if !strings.Contains(lines[0], want) {
					t.Errorf("want %q in:\n%s", want, lines[0])
				}
			}
		})
	}
}

// What began after all that is in the log, and is over again before chorister could write anything about it into the log, is in no event. The
// bundle says it all the same, or whoever takes a rule away while Loki is down is never asked.
func TestAGapThatIsOnlyInEventsThatWait(t *testing.T) {
	const missing, restored = "AdmissionRulesMissing", "AdmissionRulesRestored"
	begin := time.Date(2026, 1, 1, 19, 0, 0, 0, time.UTC)
	p := func(names ...string) string {
		all := make([]string, len(names))
		for i, name := range names {
			all[i] = "ValidatingAdmissionPolicyBinding chorister-" + name + " is missing"
		}
		return strings.Join(all, "; ")
	}
	event := func(second int, action string, details ...string) audit.Event {
		e := logged("unknown", action, "ChoCluster/default", details...)
		e.Timestamp = begin.Add(time.Duration(second) * time.Second)
		return e
	}
	pack := func(second int, action string, details ...string) string {
		return audit.Pack(event(second, action, details...))
	}
	pass := &report.ComplianceResult{Checks: []report.ComplianceCheck{{ControlID: report.AdmissionRulesControl, Status: report.CheckPass}}}
	fail := &report.ComplianceResult{Checks: []report.ComplianceCheck{{ControlID: report.AdmissionRulesControl, Status: report.CheckFail}}}
	const unfiled = "chorister has noted that, and the audit log had no event about it yet when this was collected"
	closed := []audit.Event{event(0, missing, "problems", p("rights")), event(30, restored, "previous.problems", p("rights"))}
	for name, c := range map[string]struct {
		log     []audit.Event
		pending []string
		held    string
		now     *report.ComplianceResult
		want    []string
		no      string
	}{
		"nothing in the log": {pending: []string{pack(60, missing, "problems", p("volumes")), pack(65, restored, "previous.problems", p("volumes"), "until", "2026-01-01T19:01:03Z")}, now: pass,
			want: []string{"From 2026-01-01 19:01:00 to 19:01:03: ", "were not all in force", "chorister-volumes. " + unfiled}, no: "It was over when"},
		"after one that is over in the log": {log: closed, pending: []string{pack(60, missing, "problems", p("volumes")), pack(65, restored, "previous.problems", p("volumes"))}, now: pass,
			want: []string{": 2 times", "35 seconds in all", "chorister-rights", "chorister-volumes", unfiled}},
		"it goes on": {pending: []string{pack(60, missing, "problems", p("volumes"), "from", "2026-01-01T19:00:58Z")}, now: fail,
			want: []string{"are not all in force", "Since 2026-01-01 19:00:58", unfiled}},
		"nobody knows when it began": {pending: []string{pack(60, restored, "previous.problems", p("volumes"))}, now: pass, want: []string{"were not all in force", "chorister-volumes", unfiled}},
		"one ends and another one begins": {log: closed[:1], pending: []string{pack(60, restored, "previous.problems", p("rights")), pack(65, missing, "problems", p("volumes")),
			pack(70, restored, "previous.problems", p("volumes"))}, now: pass, want: []string{"chorister-rights", "chorister-volumes", ": 2 times", "the last until 19:01:10"}},
		"one that is held back": {log: closed, held: pack(65, restored, "previous.problems", p("volumes"), "repeated", "3 times since 2026-01-01T19:00:30Z"), now: pass,
			want: []string{": at least 4 times", "no event for 2 of them", "chorister-rights", "chorister-volumes", unfiled}},
		"its event is in the log, and the status has it still": {log: closed, pending: []string{audit.Pack(closed[1])}, now: pass, want: []string{"From 2026-01-01 19:00:00 to 19:00:30"}, no: unfiled},
	} {
		t.Run(name, func(t *testing.T) {
			cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
			cluster.Status.Audited = &choristerv1alpha1.AuditedState{Pending: c.pending}
			if c.held != "" {
				cluster.Status.Audited.Repeated = map[string]choristerv1alpha1.RepeatedChange{"AdmissionRules": {Held: c.held}}
			}
			with := foreign()
			with.compliance = c.now
			with.declared.Cluster = collectCluster(context.Background(), fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(cluster).Build())
			f := foundIn(events(begin, append([]audit.Event{logged(ada, actionApplicationCreated, appShop)}, c.log...)...), with)
			var lines, details []string
			for _, one := range slices.Concat(f.holds, f.ended) {
				if one.rank == rulesOff {
					lines = append(lines, one.markdown())
					for _, time := range one.times { // In part 8.
						details = append(details, time.detail)
					}
				}
			}
			got := strings.Join(append(lines, details...), "\n")
			for _, want := range c.want {
				if !strings.Contains(got, want) {
					t.Errorf("want %q in:\n%s", want, got)
				}
			}
			if len(lines) != 1 || c.no != "" && strings.Contains(got, c.no) {
				t.Errorf("want one line without %q, got:\n%s", c.no, got)
			}
		})
	}
}

// Whoever is named must not be the only one if there was somebody else.
func TestEverybodyWhoTurnedARuleOffIsNamed(t *testing.T) {
	start := time.Date(2026, 1, 1, 19, 0, 0, 0, time.UTC)
	at := func(minute int, action string, details ...string) audit.Event {
		e := logged("unknown", action, "ChoCluster/default", append([]string{"problems", "Kind x is changed"}, details...)...)
		e.Timestamp = start.Add(time.Duration(minute) * time.Minute)
		return e
	}
	a, b, c := "tool-a at 2026-01-01T19:00:00Z", "tool-b at 2026-01-01T19:05:00Z", "tool-c at 2026-01-01T19:11:00Z"
	for _, of := range []string{"Webhooks", "Schemas", "AdmissionRules", "WebhookService", "OwnRights"} {
		found, gone := of+"Missing", of+"Restored"
		for name, test := range map[string]struct {
			events  []audit.Event
			waiting []waitingEvent
			with    string
		}{
			"two events": {[]audit.Event{at(0, found, "client", a), at(5, found, "client", b), at(20, gone)}, nil, a + " and " + b},
			"one that stands for others": {[]audit.Event{at(0, found, "client", a), at(11, found, "client", c, "repeated", "3 times since 2026-01-01T19:01:00Z",
				"repeated.clients", b+"; and others"), at(20, gone)}, nil, a + ", " + b + ", " + c + " and others that the log had no room for"},
			"by the end": {[]audit.Event{at(0, found, "client", a), at(20, gone, "repeated", "3 times since 2026-01-01T19:01:00Z", "repeated.clients", b)}, nil, a + " and " + b},
			"one that waits": {[]audit.Event{at(0, found, "client", a)}, []waitingEvent{{Action: found, At: start.Add(11 * time.Minute), Problems: "Kind x is changed",
				Repeated: "3 times since 2026-01-01T19:01:00Z", RepeatedClients: b, Client: c}}, a + ", " + b + " and " + c},
			"only one that waits": {nil, []waitingEvent{{Action: found, At: start.Add(11 * time.Minute), Problems: "Kind x is changed",
				Repeated: "3 times since 2026-01-01T19:01:00Z", RepeatedClients: b, Client: c}}, b + " and " + c},
			"nobody known": {[]audit.Event{at(0, found), at(20, gone)}, nil, ""},
		} {
			with := foreign()
			with.declared.Cluster = &clusterNow{Waiting: test.waiting}
			f := foundIn(events(start, test.events...), with)
			says := make([]string, 0, len(f.holds)+len(f.ended))
			for _, one := range slices.Concat(f.holds, f.ended) {
				says = append(says, one.markdown())
			}
			text := strings.Join(says, "\n")
			if test.with == "" {
				if strings.Contains(text, "Changed with") || len(says) == 0 {
					t.Errorf("%s, %s: got %q", of, name, text)
				}
				continue
			}
			if strings.Count(text, ". Changed with "+test.with) != 1 || strings.Contains(text, "also written with") {
				t.Errorf("%s, %s: want it changed with %s, got %q", of, name, test.with, text)
			}
		}
	}
}
