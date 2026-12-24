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
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/report"
)

// Part 1 of the summary is what an auditor reads first, perhaps the only part. Each cause
// is one line there, however many events and paths it has, and says where to look further.

// rank says how bad a finding is, the worst first.
type rank int

const (
	logBroken    rank = iota // Nothing else can be relied on then.
	notApproved              // Somebody may have forged an approval.
	pathOpen                 // Data can get out.
	rulesOff                 // Everybody can go around chorister.
	otherRights              // Somebody has rights that nobody gave.
	notPromoted              // Something runs that nobody approved.
	vulnerable               //
	checkFailed              //
	changeFailed             // Nobody has more access by that.
)

// finding is one line, not yet safe for Markdown.
type finding struct {
	rank          rank
	title, detail string
	// from is when it began, if that is known. until is only set if it ended.
	from, until time.Time
	look        []string
	events      []uint64
}

type findings struct {
	// holds are wrong now, ended were wrong in the period.
	holds, ended []finding
	unknown      []finding
	// stricter is declared and doesn't work. setup is what was only not ready yet.
	stricter, setup []string
}

func (f *findings) add(found finding) {
	if found.until.IsZero() {
		f.holds = append(f.holds, found)
	} else {
		f.ended = append(f.ended, found)
	}
}

func (f *findings) doubt(title, detail string, look ...string) {
	f.unknown = append(f.unknown, finding{title: title, detail: detail, look: look})
}

// verdict is the first line of the summary.
func (f *findings) verdict() string {
	line := "**Nothing was found wrong"
	switch now, before := len(f.holds), len(f.ended); {
	case now > 0:
		line = "**" + number(now, "thing is wrong now", "things are wrong now")
		if before > 0 {
			line += fmt.Sprintf(", and %d more were for a while in the period", before)
		}
	case before > 0:
		line = "**Nothing was found wrong now, but " + number(before, "thing was", "things were") + " wrong for a while in the period"
	}
	if n := len(f.unknown); n > 0 {
		return line + ".** " + number(n, "thing", "things") + " could not be checked. Part 1 has the list."
	}
	if len(f.holds)+len(f.ended) > 0 {
		return line + ".** Part 1 has the list."
	}
	return line + ".**"
}

// markdown writes a finding: what, since when, and where to look.
func (f *finding) markdown() string {
	line := "**" + text(f.title) + "**"
	if f.detail != "" {
		line += ": " + text(f.detail)
	}
	switch {
	case !f.until.IsZero():
		until := at(f.until)
		if day := at(f.from)[:10]; strings.HasPrefix(until, day) {
			until = until[11:]
		}
		if until = "From " + at(f.from) + " to " + until; f.from.Equal(f.until) {
			until = "At " + at(f.from)
		}
		line = until + ": " + line
	case !f.from.IsZero():
		line += ". Since " + at(f.from)
	}
	look := slices.Clone(f.look)
	if len(f.events) > 0 {
		look = append(look, eventNumbers(f.events))
	}
	if len(look) > 0 {
		line += " (see " + strings.Join(look, ", ") + ")"
	}
	return line
}

func eventNumbers(events []uint64) string {
	events = slices.Compact(slices.Sorted(slices.Values(events)))
	switch n := len(events); {
	case n == 1:
		return fmt.Sprintf("event %d", events[0])
	case n > 3:
		return fmt.Sprintf("%d events from %d to %d", n, events[0], events[n-1])
	}
	return "events " + some(events, 3)
}

// some names up to most of the items, and says how many more there are.
func some[T any](items []T, most int) string {
	names := make([]string, 0, most+1)
	for i, item := range items {
		if i == most-1 && len(items) > most {
			names = append(names, fmt.Sprintf("%d others", len(items)-i))
			break
		}
		names = append(names, fmt.Sprint(item))
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

func (s *summary) find() *findings {
	f := &findings{}
	for _, missing := range s.m.Missing {
		f.doubt(missing.File+" is missing", missing.Reason)
	}
	var strays []stray
	if s.c.log != nil {
		for _, p := range s.c.log.Verify().Problems {
			f.add(finding{rank: logBroken, title: "The audit log is not intact", detail: p.Detail, look: []string{"part 7"}})
		}
		strays = s.findInLog(f)
	}
	for _, r := range s.d.wrong {
		f.add(finding{rank: notApproved, title: r.title, detail: r.detail, look: []string{"part 3"}})
	}
	for _, r := range s.d.unknown {
		f.doubt(r.title, r.detail, "part 3")
	}
	s.findPaths(f, strays)
	s.findScans(f)
	s.findFailures(f)
	s.findChecks(f)
	if s.c.log != nil {
		for _, r := range s.unrecorded() {
			f.doubt(r.title, r.detail, "part 7")
		}
	}
	bad := func(a, b finding) int { return cmp.Or(cmp.Compare(a.rank, b.rank), a.from.Compare(b.from)) }
	slices.SortStableFunc(f.holds, bad)
	slices.SortStableFunc(f.ended, bad)
	f.holds, f.ended = fold(f.holds), fold(f.ended)
	return f
}

// fold makes one line of many findings of the same kind: a list that nobody reads to the
// end hides the last ones. They have to be sorted.
func fold(all []finding) []finding {
	const most = 3
	var folded []finding
	for len(all) > 0 {
		n := slices.IndexFunc(all, func(f finding) bool { return f.rank != all[0].rank || f.title != all[0].title })
		if n < 0 {
			n = len(all)
		}
		same := all[:n]
		all = all[n:]
		if n <= most || same[0].rank == pathOpen && same[0].until.IsZero() {
			folded = append(folded, same...) // An open path is never left out.
			continue
		}
		one := same[0]
		one.detail = fmt.Sprintf("%d of these. The first: %s", n, one.detail)
		for _, f := range same[1:] {
			one.events = append(one.events, f.events...)
			if f.until.After(one.until) {
				one.until = f.until
			}
		}
		if !one.until.IsZero() {
			one.detail = fmt.Sprintf("%d times between these moments. The first: %s", n, same[0].detail)
		}
		folded = append(folded, one)
	}
	return folded
}

func (s *summary) findingsSection() {
	f := s.f
	s.line("## 1. What is wrong, and what could not be checked\n")
	part := func(title string, found []finding) {
		if len(found) == 0 {
			return
		}
		lines := make([]string, len(found))
		for i := range found {
			lines[i] = found[i].markdown()
		}
		s.line("%s\n", title)
		s.list(lines)
	}
	if len(f.holds)+len(f.ended) == 0 {
		s.line("Nothing was found wrong.\n")
	}
	part("Wrong now, the worst first:", f.holds)
	part("Wrong for a while in the period, and over:", f.ended)
	part("Not checked, so it may be right or wrong:", f.unknown)
	if len(f.stricter) > 0 {
		s.line("Declared, but closed. This gives nobody more access than declared, but something may not work:\n")
		s.list(f.stricter)
	}
	if len(f.setup) > 0 {
		s.line("Good to know:\n")
		s.list(f.setup)
	}
}

// episode is a state that events say began, and perhaps ended.
type episode struct {
	first, last *audit.Record // of the events that say that it is there
	end         *audit.Record
	events      []uint64
	problems    []string
}

func (e *episode) finding(rank rank, title, detail string) finding {
	f := finding{rank: rank, title: title, detail: detail, from: e.first.Timestamp, events: e.events}
	if e.end != nil {
		f.until = e.end.Timestamp
	}
	return f
}

// remarkable are the events that say that something is there that chorister didn't make,
// by the detail that names it, and the events that say that it is gone.
var remarkable = []struct{ found, gone, detail string }{
	{"AdmissionRulesMissing", "AdmissionRulesRestored", ""},
	{"ForeignNetworkPolicyFound", "ForeignNetworkPolicyGone", "policy"},
	{"ForeignRoleBindingFound", "ForeignRoleBindingGone", "binding"},
	{"UnpromotedComponentFound", "UnpromotedComponentGone", "component"},
}

// difference is something that the controller found when it compared declared and actual
// access. While it lasts, the comparison in the bundle has it too, with the paths.
type difference struct {
	*episode
	cause   string
	verdict access.Verdict
	// told says that it is part of another finding.
	told bool
}

// opened says whether the difference is that a policy opens something.
func (d *difference) opened(policy string) bool {
	return d.verdict == access.NotDeclared && slices.Contains(strings.Split(d.cause, " and "), policy)
}

// explains says whether a path in the bundle is part of the difference.
func (d *difference) explains(r *access.Row) bool {
	return d.verdict == r.Verdict && d.cause == r.Cause(func(policy string) bool { return !d.opened(policy) })
}

func differences(events []audit.Record) (all []*difference) {
	for _, e := range episodes(events, "AccessDifferenceFound", "AccessDifferenceGone", "cause") {
		all = append(all, &difference{episode: e, cause: e.first.Details["cause"], verdict: access.Verdict(e.first.Details["difference"])})
	}
	return all
}

// findDifferences adds what was open or unclear for a while and is over. A path that was
// closed for a while gave nobody more access; the event is in part 7.
func (s *summary) findDifferences(f *findings) {
	for _, d := range s.differences {
		// While it lasts, findPaths has it, unless the bundle has no comparison.
		if d.told || d.end == nil && s.c.access != nil {
			continue
		}
		switch d.verdict {
		case access.NotDeclared:
			paths := strings.ReplaceAll(d.last.Details["paths"], " -> ", " to ")
			f.add(d.finding(pathOpen, notDeclaredTitle, some(strings.Split(paths, "; "), 2)+". Because of "+d.cause))
		case access.Unknown:
			f.unknown = append(f.unknown, d.finding(pathOpen, "Open or not", strings.TrimPrefix(d.cause, "Not checked: ")))
		}
	}
}

func episodes(events []audit.Record, found, gone, detail string) []*episode {
	var all []*episode
	open := map[string]*episode{}
	for i := range events {
		e := &events[i]
		key := e.Resource + "\x00" + e.Details[detail]
		now := open[key]
		switch {
		case e.Action == found:
			if now == nil {
				now = &episode{first: e}
				open[key], all = now, append(all, now)
			}
			now.last = e
			for problem := range strings.SplitSeq(e.Details["problems"], "; ") {
				if !slices.Contains(now.problems, problem) {
					now.problems = append(now.problems, problem)
				}
			}
			now.events = append(now.events, e.Seq)
		case e.Action == gone && now != nil:
			now.end, now.events = e, append(now.events, e.Seq)
			delete(open, key)
		}
	}
	return all
}

// stray is a network policy of somebody else that is still there.
type stray struct {
	finding
	policy, opens string
}

// findInLog finds what somebody did past chorister. It returns the policies that are
// still there: findPaths knows what they open together with the others.
func (s *summary) findInLog(f *findings) (strays []stray) {
	events := s.events()
	s.differences = differences(events)
	defer s.findDifferences(f)
	for _, kind := range remarkable {
		for _, e := range episodes(events, kind.found, kind.gone, kind.detail) {
			name, where := e.first.Details[kind.detail], ""
			if e.first.Domain != "" {
				where = " in domain " + e.first.Domain
			}
			switch kind.detail {
			case "":
				s.findRulesOff(f, e)
			case "policy":
				for _, d := range s.differences {
					if d.opened(name) && (e.end == nil || !d.first.Timestamp.After(e.end.Timestamp)) && (d.end == nil || !d.end.Timestamp.Before(e.first.Timestamp)) {
						d.told, e.events = true, append(e.events, d.events...)
					}
				}
				found := e.finding(pathOpen, "Somebody added a network policy past chorister", name)
				opened := opens(e.last)
				if opened != "" {
					found.detail += " " + opened
				}
				if e.end != nil {
					f.add(found)
				} else {
					strays = append(strays, stray{found, name, opened})
				}
			case "binding":
				f.add(e.finding(otherRights, "Rights that no membership gives", name+where+rights(e.last)))
			case "component":
				f.add(e.finding(notPromoted, "Something in production that no promotion put there like this", name+where))
			}
		}
	}
	s.findChanges(f, events)
	findForged(f, events)
	return strays
}

// findForged adds what somebody wrote in the name of others, past the webhooks. chorister
// counted none of it, but who did it could write where only chorister may.
func findForged(f *findings, events []audit.Record) {
	for i := range events {
		e := &events[i]
		found := finding{rank: notApproved, from: e.Timestamp, until: e.Timestamp, events: []uint64{e.Seq}}
		_, name, _ := strings.Cut(e.Resource, "/")
		switch e.Action {
		case "PromotionApprovalRefused":
			found.title = "Somebody forged an approval"
			found.detail = fmt.Sprintf("in the name of %s in request %s. chorister did not count it", e.Details["named"], name)
		case "PromotionRejectionRefused":
			found.title = "Somebody forged a rejection"
			found.detail = fmt.Sprintf("in the name of %s in request %s. chorister ended the request as failed", e.Details["named"], name)
		case "AuditEventsRefused":
			found.title = "Somebody forged events for the audit log"
			found.detail = fmt.Sprintf("in %s: %s. chorister did not write them", e.Resource, e.Details["claimed"])
		default:
			continue
		}
		f.add(found)
	}
}

// findRulesOff tells the rules that somebody took away from those that weren't there yet.
func (s *summary) findRulesOff(f *findings, e *episode) {
	const rules = "The rules that let only chorister change the network, access and production"
	if e.end != nil && isSetup(s.c.log.Records(), e.end) {
		f.setup = append(f.setup, fmt.Sprintf("%s were installed at %s, before there was any application (see %s). Until then everybody with rights in the cluster could change these",
			rules, at(e.end.Timestamp), eventNumbers(e.events)))
		return
	}
	names := []string{}
	for _, problem := range e.problems {
		// "ValidatingAdmissionPolicyBinding chorister-rights is missing"
		if words := strings.Fields(problem); len(words) > 1 && !slices.Contains(names, words[1]) {
			names = append(names, words[1])
		}
	}
	title := rules + " are not all in force"
	if e.end != nil {
		title = rules + " were not all in force"
	}
	f.add(e.finding(rulesOff, title, some(names, 3)))
}

// isSetup says whether everything up to an event was about a cluster that chorister had
// just been told of. Nobody can say that if the log doesn't begin with that.
func isSetup(events []audit.Record, end *audit.Record) bool {
	created := false
	for i := range events {
		created = created || events[i].Action == "ClusterCreated"
		if events[i].Seq == end.Seq {
			return created
		}
		if events[i].Application != "" {
			return false
		}
	}
	return false
}

// findChanges finds changes of the rules that chorister wrote. Those within a minute are
// one: whoever changes the rules of the whole application leaves an event for each domain.
func (s *summary) findChanges(f *findings, events []audit.Record) {
	var last *finding
	var changed, domains []string
	repaired := true
	flush := func() {
		if last == nil {
			return
		}
		what := some(changed, 2)
		switch len(domains) {
		case 0:
		case 1:
			what += " in domain " + domains[0]
		default:
			what += " in the domains " + some(domains, 3)
		}
		if what += ". chorister put this right at once"; !repaired {
			what = strings.TrimSuffix(what, " at once") + ", but not all of it at once"
		}
		last.detail = what
		f.add(*last)
		last, changed, domains, repaired = nil, nil, nil, true
	}
	for i := range events {
		e := &events[i]
		if e.Action != "NetworkRulesChanged" {
			continue
		}
		if last != nil && e.Timestamp.Sub(last.until) > time.Minute {
			flush()
		}
		if last == nil {
			last = &finding{rank: pathOpen, title: "Somebody changed the network rules of chorister", from: e.Timestamp}
		}
		last.until = e.Timestamp
		last.events = append(last.events, e.Seq)
		for change := range strings.SplitSeq(e.Details["changed"], "; ") {
			what, then, _ := strings.Cut(change, ". ")
			for _, verb := range []string{" was changed", " was deleted", " was added"} {
				what, _, _ = strings.Cut(what, verb)
			}
			if strings.Contains(then, "could not") {
				repaired = false
			}
			changed = append(changed, what)
		}
		if e.Domain != "" && !slices.Contains(domains, e.Domain) {
			domains = append(domains, e.Domain)
		}
	}
	flush()
}

// opens says in words what the policy in an event opened.
func opens(e *audit.Record) string {
	o := &unstructured.Unstructured{}
	if json.Unmarshal([]byte(e.Details["found"]), &o.Object) != nil || o.Object == nil {
		return "" // The text was too long for the event.
	}
	kind, name, _ := strings.Cut(e.Details["policy"], " ")
	namespace, name, namespaced := strings.Cut(name, "/")
	if !namespaced {
		namespace, name = "", namespace
	}
	o.SetKind(kind)
	o.SetNamespace(namespace)
	o.SetName(name)
	return access.Opens(o)
}

// rights says in words whom the RoleBinding in an event gives which role.
func rights(e *audit.Record) string {
	var found struct {
		Spec struct {
			RoleRef  struct{ Name string }
			Subjects []struct{ Name string }
		}
	}
	if json.Unmarshal([]byte(e.Details["found"]), &found) != nil || len(found.Spec.Subjects) == 0 {
		return ""
	}
	names := []string{}
	for _, subject := range found.Spec.Subjects {
		names = append(names, subject.Name)
	}
	return fmt.Sprintf(" gives %s the role %s", some(names, 3), found.Spec.RoleRef.Name)
}

// pathGroup is all undeclared paths with one cause.
type pathGroup struct {
	cause    string
	from, to []string
	ports    []string
	limited  bool
	since    *difference // the event about it, if there is one
}

func (g *pathGroup) add(r *access.Row) {
	for _, part := range []struct {
		names *[]string
		name  string
	}{{&g.from, r.From}, {&g.to, r.To}, {&g.ports, ports(r)}} {
		if !slices.Contains(*part.names, part.name) {
			*part.names = append(*part.names, part.name)
		}
	}
	g.limited = g.limited || len(r.Only) > 0
}

// widest puts the names first that stand for the most people.
func widest(names []string) []string {
	weight := func(name string) int {
		switch {
		case strings.HasPrefix(name, "the internet"):
			return 0
		case strings.HasPrefix(name, "any other namespace"):
			return 1
		}
		return 2
	}
	return slices.SortedStableFunc(slices.Values(names), func(a, b string) int { return cmp.Compare(weight(a), weight(b)) })
}

func (g *pathGroup) words(verb string) string {
	line := some(widest(g.from), 3) + " " + verb + " " + some(widest(g.to), 3)
	if len(g.ports) > 1 {
		return line + ", several ports"
	}
	if line += ", " + g.ports[0]; g.limited {
		line += ", in part only for some requests"
	}
	return line
}

const notDeclaredTitle = "Open, but nobody declared it"

func (s *summary) findPaths(f *findings, strays []stray) {
	m := s.c.access
	if m == nil {
		for _, stray := range strays {
			stray.detail += ". Which paths that opens is not known"
			f.add(stray.finding)
		}
		return
	}
	var open, unclear, closed []*pathGroup
	group := func(groups *[]*pathGroup, cause string, r *access.Row) {
		i := slices.IndexFunc(*groups, func(g *pathGroup) bool { return g.cause == cause })
		if i < 0 {
			i = len(*groups)
			*groups = append(*groups, &pathGroup{cause: cause})
		}
		(*groups)[i].add(r)
		for _, d := range s.differences {
			if d.end == nil && d.explains(r) {
				(*groups)[i].since = d
			}
		}
	}
	for i := range m.Rows {
		r := &m.Rows[i]
		switch r.Verdict {
		case access.NotDeclared:
			// The policies of others are the cause, not those of chorister at the other end.
			causes := slices.DeleteFunc(slices.Clone(r.AllowedBy), func(policy string) bool {
				return !slices.ContainsFunc(strays, func(s stray) bool { return s.policy == policy })
			})
			if len(causes) == 0 {
				causes = []string{strings.Join(r.AllowedBy, " and ")}
				if r.Why != "" {
					causes[0] = strings.TrimPrefix(causes[0]+", "+r.Why, ", ")
				}
			}
			for _, cause := range causes {
				group(&open, cause, r)
			}
		case access.Closed:
			group(&closed, r.Why, r)
		case access.Unknown:
			group(&unclear, strings.TrimPrefix(strings.Join(r.AllowedBy, " and ")+", "+r.Why, ", "), r)
		}
	}
	for _, g := range open {
		found := finding{rank: pathOpen, title: notDeclaredTitle, detail: g.words("can reach"), look: []string{"part 2"}}
		if g.cause != "" {
			found.detail += ". Because of " + g.cause
		}
		if i := slices.IndexFunc(strays, func(s stray) bool { return s.policy == g.cause }); i >= 0 {
			found.from, found.events = strays[i].from, strays[i].events
			if strays[i].opens != "" {
				found.detail += ", which " + strays[i].opens
			}
			strays = slices.Delete(slices.Clone(strays), i, i+1)
		} else if g.since != nil {
			found.from, found.events = g.since.first.Timestamp, g.since.events
		}
		f.add(found)
	}
	for _, stray := range strays {
		if stray.detail += ". Part 2 shows no undeclared path because of it"; len(unclear) > 0 {
			stray.detail += ", but not everything there could be judged"
		}
		f.add(stray.finding)
	}
	for _, g := range unclear {
		f.doubt("Open or not", strings.TrimSuffix(g.words("to")+". "+g.cause, ". "), "part 2")
	}
	for _, reason := range m.Unchecked {
		f.doubt("Access", reason, "part 2")
	}
	for _, g := range closed {
		f.stricter = append(f.stricter, text(strings.TrimSuffix(g.words("to")+". "+g.cause, ". "))+" (see part 2)")
	}
}

// findScans takes the last scan of each kind for what is so now. Older ones had other
// images, or the same with vulnerabilities that weren't known yet.
func (s *summary) findScans(f *findings) {
	last := map[string]int{}
	var order []string
	for i := range s.c.scans {
		r := &s.c.scans[i]
		key := r.Spec.Domain + "\x00" + r.Spec.Trigger
		before, seen := last[key]
		if !seen {
			order = append(order, key)
		}
		if !seen || scannedAt(&s.c.scans[before]).Before(scannedAt(r)) {
			last[key] = i
		}
	}
	for _, key := range order {
		now := &s.c.scans[last[key]]
		where := fmt.Sprintf("domain %s, scanned at %s", now.Spec.Domain, when(now.Status.ScannedAt))
		if now.Status.CriticalCount > 0 {
			f.add(finding{rank: vulnerable, title: number(now.Status.CriticalCount, "critical vulnerability", "critical vulnerabilities"), detail: where, look: []string{"part 5"}})
			continue // Whether there were more before doesn't matter then.
		}
		if !scanned(now) {
			f.doubt("Not every image could be scanned", where, "part 5")
			continue
		}
		var old finding
		for i := range s.c.scans {
			r := &s.c.scans[i]
			if r.Spec.Domain != now.Spec.Domain || r.Spec.Trigger != now.Spec.Trigger || r.Status.CriticalCount == 0 {
				continue
			}
			if at := scannedAt(r); old.from.IsZero() || at.Before(old.from) {
				old.from = at
			}
		}
		if !old.from.IsZero() {
			old.rank, old.title, old.look = vulnerable, "Critical vulnerabilities", []string{"part 5"}
			old.detail, old.until = "domain "+now.Spec.Domain+". The last scan found none", scannedAt(now)
			f.add(old)
		}
	}
}

func scannedAt(r *choristerv1alpha1.ChoVulnerabilityReport) time.Time {
	if r.Status.ScannedAt == nil {
		return r.CreationTimestamp.Time
	}
	return r.Status.ScannedAt.Time
}

// findFailures finds promotions that failed. One that got through later ends that.
func (s *summary) findFailures(f *findings) {
	for i := range s.c.promotions {
		p := &s.c.promotions[i]
		if p.Status.Phase != choristerv1alpha1.PromotionFailed {
			continue
		}
		found := finding{rank: changeFailed, title: "A change to production failed", from: p.CreationTimestamp.Time,
			detail: fmt.Sprintf("request %s for domain %s", p.Name, p.Spec.Domain), look: []string{"part 3"}}
		for j := range s.c.promotions {
			if q := &s.c.promotions[j]; q.Spec.Domain == p.Spec.Domain && q.Status.Phase == choristerv1alpha1.PromotionCompleted &&
				q.CreationTimestamp.After(p.CreationTimestamp.Time) && (found.until.IsZero() || q.CreationTimestamp.Time.Before(found.until)) {
				found.until = q.CreationTimestamp.Time
			}
		}
		f.add(found)
	}
}

func (s *summary) findChecks(f *findings) {
	if s.c.compliance == nil {
		return
	}
	for i := range s.c.compliance.Checks {
		c := &s.c.compliance.Checks[i]
		look := strings.TrimSuffix("part 6, "+c.ControlID, ", ")
		switch c.Status {
		case report.CheckPass, report.CheckNotApplicable:
		case report.CheckFail:
			f.add(finding{rank: checkFailed, title: "Check failed: " + c.Description, detail: c.Reason(), look: []string{look}})
		default:
			f.doubt("Check without a result: "+c.Description, c.Reason(), look)
		}
	}
}

// unrecorded says from when in the period there is no log. A log that somebody began
// again would hide what happened before.
func (s *summary) unrecorded() []remark {
	head := s.c.log.Head
	if head == nil {
		return nil // Verify says so
	}
	var gaps []remark
	if head.Began.After(s.c.log.From) {
		gaps = append(gaps, remark{"There is no audit log before " + at(head.Began), fmt.Sprintf("the period begins at %s, but chorister began the log then. "+
			"Either it was new in this cluster, or somebody removed the old log", at(s.c.log.From))})
	}
	if n := head.StdoutOnly; n > 0 {
		first := slices.IndexFunc(s.c.log.Records(), func(r audit.Record) bool { return r.Seq > 0 && r.Seq <= n+1 })
		if first >= 0 || head.Began.After(s.c.log.From) {
			gaps = append(gaps, remark{fmt.Sprintf("Events 1 to %d are not in the audit log", n), "there was no Loki yet to store them"})
		}
	}
	return gaps
}
