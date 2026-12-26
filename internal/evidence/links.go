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
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Which links were declared when, and by whom, stands in the events about the applications: each has what
// the application said from then on. Here they are played again, with the rules that chorister
// opens links by. So links that are gone show too, which the cluster knows nothing of any more.

const (
	partDomains, partLinks   = "domains", "links" // of a spec, in the details of an event
	actionApplicationChanged = "ApplicationChanged"
	actionIsolated           = "DomainIsolated"
	actionRestored           = "DomainRestored"
	actionLoginMade          = "DatabaseLoginMade"
	actionLoginGone          = "DatabaseLoginGone"
)

// declaring are the events that say what an application declares, and whether its domains are isolated.
var declaring = []string{actionApplicationCreated, actionApplicationChanged, actionIsolated, actionRestored}

// place is a domain in production.
type place struct{ app, domain string }

func (p place) String() string { return p.app + "-" + p.domain }

// ask is one side of a link: who wants to get where.
type ask struct {
	from, to place
	program  string // the only one in from, or empty for all
	service  string // empty in a link to another application, which gets all that is offered on the port
	port     int
}

func (a ask) who() string {
	if a.program != "" {
		return a.from.String() + "/" + a.program
	}
	return a.from.String() + " (all programs)"
}

// offer is the other side: what a domain lets somebody use.
type offer struct {
	from, to place // from is empty if it is for every domain of the same application
	service  string
	writes   string // as in way
}

// way is a link that both sides declare.
type way struct {
	ask
	kind   string // of what it leads to, if that holds data
	offers string // all that is offered to another application
	writes string // the databases in which more is allowed than to read
}

func (w way) offer() offer {
	if w.service == "" {
		return offer{w.from, w.to, "", w.writes}
	}
	return offer{place{}, w.to, w.service, w.writes}
}

func (w way) what() string {
	kind := strings.ToLower(strings.TrimPrefix(w.kind, "Cho"))
	may := ""
	if w.kind == compiler.KindDatabase {
		may = " (may read)"
		if w.writes != "" {
			may = " (may read and write)"
			if w.service == "" {
				may = " (may read, and write in " + w.writes + ")"
			}
		}
	}
	if w.service == "" {
		return fmt.Sprintf("%s: what it offers on port %d, out of: %s%s", w.to, w.port, w.offers, may)
	}
	return fmt.Sprintf("%s: %s%s, port %d", w.to, strings.TrimSpace(kind+" "+w.service), may, w.port)
}

// since is the event that something was there first in. first says that the log has nothing
// about the application from before, so it can be older.
type since struct {
	*audit.Record
	first bool
}

type span struct{ from, to *audit.Record } // to is nil while it lasts

type link struct {
	way
	began          since
	asked, offered since
	ended          *audit.Record
	replaced       bool // something else with the same ends began when it ended
	isolated       []span
}

type request struct {
	ask
	began  since
	ended  *audit.Record
	agreed bool
}

// history of links, as the audit log has it.
type links struct {
	application string
	apps        map[string]*choristerv1alpha1.ChoApplication
	all         []*link
	requests    []*request
	offers      map[offer]since
	// unclear says what the log can't tell.
	unclear []string
	// related are the other applications that a link ever led to, or came from.
	related map[string]bool
}

// playLinks goes through events, the oldest first.
func playLinks(events []audit.Record, application string) *links {
	l := &links{application: application, apps: map[string]*choristerv1alpha1.ChoApplication{}, offers: map[offer]since{}, related: map[string]bool{}}
	for i := range events {
		if e := &events[i]; e.Seq > 0 && about(e, e.Application) { // Anybody can write an event without a number.
			l.play(e)
		}
	}
	return l
}

func (l *links) play(e *audit.Record) {
	app, known := l.apps[e.Application], true
	switch e.Action {
	case actionApplicationCreated, actionApplicationChanged:
		if app == nil {
			app = &choristerv1alpha1.ChoApplication{}
			app.Name, app.Namespace, app.Annotations = e.Application, e.Namespace, map[string]string{}
			l.apps[app.Name], known = app, e.Action == actionApplicationCreated
		}
		if readSpec(e, &app.Spec) {
			l.unclear = append(l.unclear, fmt.Sprintf("Event %d had no room for all that changed in application %s. Its links may have changed then without being here.", e.Seq, app.Name))
		}
		for _, to := range app.Spec.Links {
			if to.Target == l.application {
				l.related[app.Name] = true
			} else if app.Name == l.application {
				l.related[to.Target] = true
			}
		}
	case actionApplicationDeleted, actionApplicationGone:
		delete(l.apps, e.Application)
	case actionIsolated, actionRestored:
		if app == nil {
			return
		}
		app.Annotations[choristerv1alpha1.IsolateAnnotationPrefix+e.Domain] = fmt.Sprint(e.Action == actionIsolated)
	default:
		return
	}
	now := since{e, !known}
	asks, offers, ways := l.declared()
	if !known && slices.ContainsFunc(ways, func(w way) bool { return w.from.app == e.Application || w.to.app == e.Application }) {
		l.unclear = append(l.unclear, fmt.Sprintf("The log doesn't say what application %s declared before event %d.", e.Application, e.Seq))
	}
	l.follow(now, asks, offers, ways)
	l.noteIsolation(e)
}

// follow notes what began and what ended with an event, after which the applications declare this.
func (l *links) follow(now since, asks []ask, offers map[offer]bool, ways []way) {
	maps.DeleteFunc(l.offers, func(o offer, _ since) bool { return !offers[o] })
	for o := range offers {
		if _, ok := l.offers[o]; !ok {
			l.offers[o] = now
		}
	}
	lasting := map[ask]*request{}
	for _, r := range l.requests {
		if r.ended == nil && !slices.Contains(asks, r.ask) {
			r.ended = now.Record
		} else if r.ended == nil {
			lasting[r.ask] = r
		}
	}
	for _, a := range asks {
		if lasting[a] == nil {
			lasting[a] = &request{ask: a, began: now}
			l.requests = append(l.requests, lasting[a])
		}
	}
	var ended []*link
	for _, w := range l.all {
		if at := slices.Index(ways, w.way); w.ended == nil && at < 0 {
			w.ended = now.Record
			ended = append(ended, w)
		} else if w.ended == nil {
			ways = slices.Delete(ways, at, at+1)
		}
	}
	for _, w := range ways {
		lasting[w.ask].agreed = true
		l.all = append(l.all, &link{way: w, began: now, asked: lasting[w.ask].began, offered: l.offers[w.offer()]})
		for _, old := range ended {
			old.replaced = old.replaced || old.from == w.from && old.to == w.to && old.port == w.port
		}
	}
}

// noteIsolation notes which links are closed since an event, or open again, because of an isolated domain.
func (l *links) noteIsolation(e *audit.Record) {
	for _, w := range l.all {
		if w.ended != nil {
			continue
		}
		isolated := l.apps[w.from.app].IsIsolated(w.from.domain) || l.apps[w.to.app].IsIsolated(w.to.domain)
		last := len(w.isolated) - 1
		switch shut := last >= 0 && w.isolated[last].to == nil; {
		case isolated && !shut:
			w.isolated = append(w.isolated, span{from: e})
		case !isolated && shut:
			w.isolated[last].to = e
		}
	}
}

type applications map[string]*choristerv1alpha1.ChoApplication

// supplies returns what a domain offers, or nil.
func (a applications) supplies(p place) (offered *choristerv1alpha1.SupplySpec, restricted bool) {
	if app := a[p.app]; app != nil {
		for _, d := range app.Spec.Domains {
			if d.Name == p.domain {
				return d.Supplies, d.Sensitivity == "restricted"
			}
		}
	}
	return nil, false
}

// writable returns those of the services in which consumers may write.
func (a applications) writable(p place, services []string) string {
	var names []string
	if offered, _ := a.supplies(p); offered != nil {
		for _, d := range offered.Databases {
			if d.Access == choristerv1alpha1.AccessWrite && slices.Contains(services, d.Name) {
				names = append(names, d.Name)
			}
		}
	}
	return strings.Join(names, ", ")
}

// offers returns everything that the domains offer, and to whom.
func (a applications) offers() map[offer]bool {
	offers := map[offer]bool{}
	for name, app := range a {
		for _, d := range app.Spec.Domains {
			if d.Supplies == nil {
				continue
			}
			to := place{name, d.Name}
			for _, service := range d.Supplies.Services {
				offers[offer{place{}, to, service, a.writable(to, []string{service})}] = true
			}
			for _, c := range d.Supplies.Consumers {
				from := place{c.Application, c.Domain}
				offers[offer{from, to, "", ""}] = true
				offers[offer{from, to, "", a.writable(to, d.Supplies.Services)}] = true
			}
		}
	}
	return offers
}

// declared returns what the applications say now about links from and to the one of the bundle.
func (l *links) declared() (asks []ask, offers map[offer]bool, ways []way) {
	owners := ownership.Owners{}
	open := applications{}
	for name, app := range l.apps {
		// Isolating a domain closes a link, but takes nothing back.
		open[name] = app.DeepCopy()
		open[name].Annotations = nil
		for _, d := range app.Spec.Domains {
			claim := ownership.ForDomain(app, d.Name)
			owners[claim.Namespace] = claim.Owner
		}
	}
	want := func(from, to place, programs, services []string, port int) {
		if len(programs) == 0 {
			programs = []string{""}
		}
		for _, program := range programs {
			for _, service := range services {
				if a := (ask{from, to, program, service, port}); !slices.Contains(asks, a) {
					asks = append(asks, a)
				}
			}
		}
	}
	agreed := func(w way) {
		// Nobody gets into a store of a restricted domain: the rest is for HTTP.
		if _, restricted := open.supplies(w.to); (!restricted || w.kind == "") && !slices.Contains(ways, w) {
			ways = append(ways, w)
		}
	}
	if app := open[l.application]; app != nil {
		for _, d := range app.Spec.Domains {
			for _, c := range d.Consumes {
				from, to := place{app.Name, d.Name}, place{app.Name, c.Domain}
				want(from, to, c.Computes, c.Services, c.Port)
			}
		}
		paths, _ := compiler.ResolvePaths(app, compiler.Undiscovered)
		for _, p := range paths {
			for _, service := range p.Services {
				to := place{app.Name, p.Supplier}
				w := way{ask: ask{place{app.Name, p.Consumer}, to, p.Compute, service, p.Port}, kind: p.Kind}
				if p.Kind == compiler.KindDatabase {
					w.writes = open.writable(to, []string{service})
				}
				agreed(w)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(open)) {
		app := open[name]
		for _, link := range app.Spec.Links {
			if name != l.application && link.Target != l.application {
				continue
			}
			to := place{link.Target, link.TargetDomain}
			for _, consumer := range link.Consumers {
				from := place{name, consumer}
				want(from, to, link.Computes, []string{""}, link.Port)
				if compiler.LinkProblem(app, link, consumer, open[link.Target], owners, compiler.Undiscovered) != "" {
					continue
				}
				paths, _ := compiler.LinkPaths(app, link, open[link.Target], compiler.Undiscovered)
				for _, p := range paths {
					w := way{ask: ask{from, to, p.Compute, "", link.Port}, kind: p.Kind, offers: strings.Join(p.Services, ", ")}
					if p.Kind == compiler.KindDatabase {
						w.writes = open.writable(to, p.Services)
					}
					agreed(w)
				}
			}
		}
	}
	return asks, open.offers(), ways
}

// readSpec puts what an event says about an application into spec. An event has room for a part of a
// large one only, and then for each thing that changed. lost says that something had no room there either.
func readSpec(e *audit.Record, spec *choristerv1alpha1.ChoApplicationSpec) (lost bool) {
	var whole choristerv1alpha1.ChoApplicationSpec
	if json.Unmarshal([]byte(e.Details["spec"]), &whole) == nil {
		*spec = whole
		return false
	}
	lost = e.Details["partsNotShown"] != ""
	for key, value := range e.Details {
		part, ok := strings.CutPrefix(key, "spec.")
		field, name, item := strings.Cut(strings.TrimSuffix(part, "]"), "[")
		if !ok || field != partDomains && field != partLinks {
			continue
		}
		if !item {
			lost = readPart(value, field, spec) != nil || lost
			continue
		}
		spec.Domains = slices.DeleteFunc(spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return field == partDomains && d.Name == name })
		spec.Links = slices.DeleteFunc(spec.Links, func(l choristerv1alpha1.LinkSpec) bool { return field == partLinks && l.Name == name })
		if value != "removed" {
			more := choristerv1alpha1.ChoApplicationSpec{}
			lost = readPart("["+value+"]", field, &more) != nil || lost
			spec.Domains, spec.Links = append(spec.Domains, more.Domains...), append(spec.Links, more.Links...)
		}
	}
	return lost
}

func readPart(value, field string, spec *choristerv1alpha1.ChoApplicationSpec) error {
	if field == partLinks {
		spec.Links = nil
		if value == "removed" {
			return nil
		}
		return json.Unmarshal([]byte(value), &spec.Links)
	}
	spec.Domains = nil
	return json.Unmarshal([]byte(value), &spec.Domains)
}

// declarations returns the events in log.Earlier that say what an application, and those
// that it has links with, had declared when the period began.
func declarations(log *audit.Excerpt, application string) (needed []uint64) {
	before := log.EarlierRecords()
	related := playLinks(append(before, log.Records()...), application).related
	related[application] = true
	for _, name := range slices.Sorted(maps.Keys(related)) {
		var specs []uint64
		isolated := map[string]uint64{}
		for i := range before {
			e := &before[i]
			if e.Seq == 0 || !about(e, name) {
				continue
			}
			switch e.Action {
			case actionApplicationCreated, actionApplicationChanged:
				if json.Valid([]byte(e.Details["spec"])) {
					specs = nil // It has everything.
				}
				specs = append(specs, e.Seq)
			case actionIsolated:
				isolated[e.Domain] = e.Seq
			case actionRestored:
				delete(isolated, e.Domain)
			case actionApplicationDeleted, actionApplicationGone:
				specs, isolated = nil, map[string]uint64{}
			}
		}
		needed = slices.AppendSeq(append(needed, specs...), maps.Values(isolated))
	}
	return needed
}

// linkHistory plays the log as far as it is about the application of the bundle, and returns the first
// event about that one.
func (s *summary) linkHistory() (l *links, first uint64) {
	events := append(s.c.log.EarlierRecords(), s.c.log.Records()...)
	if s.life.life != nil {
		events = slices.DeleteFunc(events, func(r audit.Record) bool { return r.Seq > s.life.deleted.Seq })
	}
	if n := len(s.life.before); n > 0 {
		first = s.life.before[n-1].deleted.Seq + 1
	}
	return playLinks(events, s.m.Application), first
}

// before says whether an event is from before the period.
func (s *summary) before(e *audit.Record) bool { return e.Timestamp.Before(s.c.log.From) }

// edited is when somebody did what an event is about. chorister writes the event a little later.
func edited(e *audit.Record) time.Time {
	if t, err := time.Parse(time.RFC3339, e.Details["editedAt"]); err == nil {
		return t
	}
	return e.Timestamp
}

// by says who did what an event is about, when, and which event that is.
func by(e *audit.Record) string {
	switch {
	case e.Action == actionApplicationGone:
		return fmt.Sprintf("by somebody past chorister, noticed at %s (event %d)", at(e.Timestamp), e.Seq)
	case e.Details[actorUnknown] != "":
		return fmt.Sprintf("by somebody whom chorister didn't see at %s or shortly before (event %d)", at(e.Timestamp), e.Seq)
	case e.Actor == edits.Controller:
		return fmt.Sprintf("by somebody who used chorister's own account at %s (event %d)", at(edited(e)), e.Seq)
	}
	return fmt.Sprintf("by %s at %s (event %d)", text(e.Actor), at(edited(e)), e.Seq)
}

func (s *summary) sinceWhen(e since) string {
	switch {
	case s.before(e.Record):
		return "before the period"
	case e.first:
		return fmt.Sprintf("not known: event %d is the first that says what was declared", e.Seq)
	}
	return by(e.Record)
}

func (s *summary) declaredBy(l *link) string {
	if l.asked.Record == nil || l.offered.Record == nil || l.asked.Seq == l.offered.Seq {
		return s.sinceWhen(l.began)
	}
	return "asked for " + s.sinceWhen(l.asked) + ", offered " + s.sinceWhen(l.offered)
}

func takenBack(l *link) string {
	switch {
	case l.ended == nil:
		return "no"
	case isEnd(l.ended.Action):
		return by(l.ended) + ", with the application " + text(l.ended.Application)
	case l.replaced:
		return by(l.ended) + ", who changed it to another line here"
	}
	return by(l.ended)
}

// wasOpen says when a link was open, as far as the log shows it.
func (s *summary) wasOpen(l *link) string {
	from := at(l.began.Timestamp)
	if s.before(l.began.Record) || l.began.first {
		from = "before the period"
		if !s.before(l.began.Record) {
			from = "before " + at(l.began.Timestamp)
		}
	}
	said := "since " + from
	if l.ended != nil {
		said = "from " + from + " to " + at(l.ended.Timestamp)
	}
	shut := make([]string, 0, len(l.isolated))
	for _, span := range l.isolated {
		text := "since " + at(span.from.Timestamp)
		if s.before(span.from) {
			text = "since before the period"
		}
		if end := cmp.Or(span.to, l.ended); end != nil {
			text = strings.Replace(text, "since", "from", 1) + " to " + at(end.Timestamp)
		}
		shut = append(shut, text)
	}
	if len(shut) > 0 {
		said += ", but closed " + strings.Join(shut, " and ") + ", because a domain was isolated"
	}
	if logins := s.logins(l); len(logins) > 0 {
		said += ". Login to the database " + strings.Join(logins, ", ")
	}
	for _, d := range s.differences {
		if d.first == nil || d.first.Timestamp.Before(l.began.Timestamp) {
			continue
		}
		is, perhaps := l.isIn(d)
		over := l.ended != nil && !d.first.Timestamp.Before(l.ended.Timestamp)
		what, some := "", ""
		switch {
		case d.verdict == access.Closed && !over:
			what, some = "chorister found it closed all the same", "closed"
		case d.verdict == access.NotDeclared && over:
			what, some = "chorister found something open there afterwards", "open"
		}
		switch {
		case what == "":
		case is:
			said += fmt.Sprintf(". **%s**, %s", what, d.span())
		case perhaps:
			said += fmt.Sprintf(". Event %d names only some of what chorister found %s there, so this may be among the rest", d.first.Seq, some)
		}
	}
	return said
}

// span says how long a difference was there, with its events.
func (d *difference) span() string {
	if d.end == nil && d.ended() {
		return fmt.Sprintf("from %s, and it was over when this was collected (event %d)", at(d.first.Timestamp), d.first.Seq)
	}
	if d.end == nil {
		return fmt.Sprintf("since %s (event %d)", at(d.first.Timestamp), d.first.Seq)
	}
	return fmt.Sprintf("from %s to %s (events %d and %d)", at(d.first.Timestamp), after(d.first.Timestamp, d.end.Timestamp), d.first.Seq, d.end.Seq)
}

// pathText is a path as access.Compare writes it: "from -> to, ports", and why if it is closed.
var pathText = regexp.MustCompile(`^(.+?) -> (.+?), (everything|(?:TCP|UDP|SCTP|ICMP)(?: [^:]*)?)(?:: .*)?$`)

// isIn says whether a difference is about a link: the same ends, program and port. Two domains can have
// several links. perhaps is true if it is about these ends, but has more paths than the event names.
func (l *link) isIn(d *difference) (is, perhaps bool) {
	// within says whether an end is in a domain, and can be one of these programs. An end without a
	// program is all pods there, or those that no policy tells apart.
	within := func(end string, p place, programs []string) (there, one bool) {
		name, _, _ := strings.Cut(end, " (")
		name, program, named := strings.Cut(name, "/")
		there = name == p.String()
		return there, there && (!named || len(programs) == 0 || slices.Contains(programs, program))
	}
	var from []string
	if l.program != "" {
		from = []string{l.program}
	}
	to, number := strings.Split(cmp.Or(l.service, l.offers), ", "), l.port
	if l.kind == compiler.KindDatabase {
		number = compiler.DatabasePodPort
		for i := range to {
			to[i] = l.to.domain + "-" + to[i]
		}
	}
	for _, path := range strings.Split(d.detail("paths"), "; ") {
		part := pathText.FindStringSubmatch(path)
		if part == nil {
			continue
		}
		fromThere, fromOne := within(part[1], l.from, from)
		toThere, toOne := within(part[2], l.to, to)
		is = is || fromOne && toOne && hasPort(part[3], number)
		perhaps = perhaps || fromThere && toThere
	}
	return is, !is && perhaps && morePaths.MatchString(d.detail("paths"))
}

// morePaths is what an event says at the end if it had no room for all paths.
var morePaths = regexp.MustCompile(`; and \d+ more$`)

// hasPort says whether the ports of a path, like "TCP 8000-9000, UDP all", have this one of TCP.
func hasPort(ports string, number int) bool {
	return slices.ContainsFunc(strings.Split(ports, ", "), func(one string) bool {
		numbers, ok := strings.CutPrefix(one, "TCP ")
		if !ok || numbers == "all" {
			return ok || one == "everything"
		}
		first, last, isRange := strings.Cut(numbers, "-")
		if !isRange {
			last = first
		}
		low, err := strconv.Atoi(first)
		high, err2 := strconv.Atoi(last)
		return err == nil && err2 == nil && low <= number && number <= high
	})
}

// logins says when a consumer could log in to the databases that a link leads to.
func (s *summary) logins(l *link) (said []string) {
	if l.kind != compiler.KindDatabase {
		return nil
	}
	for _, e := range s.c.log.Records() {
		domain, name, _ := strings.Cut(e.Details[ofDatabase], "/")
		if e.Seq < l.began.Seq || e.Application != l.to.app || domain != l.to.domain || l.service != "" && name != l.service ||
			e.Details["consumer"] != l.from.app+"/"+l.from.domain {
			continue
		}
		did := map[string]string{actionLoginMade: "made", actionLoginGone: "taken away", "DatabaseLoginChanged": "changed"}[e.Action]
		if did == "" {
			continue
		}
		if l.service == "" {
			did = text(name) + " " + did
		}
		when := at(e.Timestamp)
		if dropped := timeIn(e.Details["droppedAt"]); dropped != "" { // The event waits for the audit log.
			when = dropped
		}
		said = append(said, fmt.Sprintf("%s at %s (event %d)", did, when, e.Seq))
		if l.ended != nil && e.Seq > l.ended.Seq && e.Action == actionLoginGone {
			break
		}
	}
	return said
}

// inPeriod returns the links that somebody declared or took back in the period, and how many stayed as they were.
func (s *summary) inPeriod(l *links, first uint64) (changed []*link, stayed int) {
	for _, w := range l.all {
		switch {
		case w.ended != nil && (s.before(w.ended) || w.ended.Seq < first): // over, or of an earlier application
		case s.before(w.began.Record) && w.ended == nil:
			stayed++
		default:
			changed = append(changed, w)
		}
	}
	return changed, stayed
}

// sayChanges says at the top how many links changed.
func (s *summary) sayChanges() {
	if s.c.log == nil {
		return
	}
	changed, _ := s.inPeriod(s.linkHistory())
	said := "none"
	if len(changed) > 0 {
		said = number(len(changed), "link", "links")
		if back := len(slices.DeleteFunc(slices.Clone(changed), func(w *link) bool { return w.ended == nil })); back > 0 {
			said += fmt.Sprintf(", %d of them taken back or changed", back)
		}
		said += ". The table of links in part 2 says by whom and when"
	}
	s.line("Links between domains that were declared or taken back in the period: %s.\n", said)
}

// sayNoApproval says that the approvals of part 3 aren't about links. The webhooks check what an application
// says, not who says it, and no membership gives a right to change one.
func (s *summary) sayNoApproval() {
	s.line("**Nobody has to approve a link.** Whoever has the right to change an application can declare one or take it back alone, and chorister follows within seconds. " +
		"Both sides of a link between two domains of this application are in the same object, so one person can ask and offer. " +
		"A link between two applications needs a change in both, which can be the same person too. " +
		"Whoever has this right can also change how many approvals a promotion needs. " +
		"chorister gives it to nobody: an administrator of the cluster does, and this bundle doesn't show to whom. " +
		"A way to the world outside the cluster also needs a ChoNetwork in production, and that takes a promotion.\n")
}

// linksSection says which links were declared or taken back in the period.
func (s *summary) linksSection() {
	s.line("### Links declared or taken back in the period\n")
	if s.c.log == nil {
		s.sayNoApproval()
		s.line("Not known, because the audit log is missing.\n")
		return
	}
	s.sayNoApproval()
	l, first := s.linkHistory()
	changed, stayed := s.inPeriod(l, first)
	s.line("From `%s` alone, so links that are gone today are here too. A link is there while both sides declare it: one domain asks for something, and the other one offers it.\n", auditLogFile)
	rows := [][]string{}
	for _, w := range changed {
		rows = append(rows, []string{text(w.who()), text(w.what()), s.declaredBy(w), takenBack(w), s.wasOpen(w)})
	}
	if len(rows) > 0 {
		s.table([]string{"From", "To", "Declared", "Taken back", "Open at most"}, rows)
	} else {
		s.line("No link was agreed on or taken back.\n")
	}
	if stayed > 0 {
		s.line("%s there before the period and stayed.\n", number(stayed, "link was", "links were"))
	}
	var alone []string
	for _, r := range l.requests {
		if r.agreed || s.before(r.began.Record) && r.ended == nil || r.ended != nil && (s.before(r.ended) || r.ended.Seq < first) {
			continue
		}
		said := fmt.Sprintf("%s to %s, port %d: asked for %s", text(r.who()), text(strings.TrimSuffix(r.to.String()+"/"+r.service, "/")), r.port, s.sinceWhen(r.began))
		if r.ended != nil {
			said += ", taken back " + by(r.ended)
		}
		alone = append(alone, said)
	}
	if len(alone) > 0 {
		s.line("Asked for by one side only, so it never opened:\n")
		s.list(alone)
	}
	s.outside(first)

	s.line("What the log can't tell:\n")
	unclear := []string{
		"The moment when a link opened or closed. chorister opens one only after the event is written, " +
			"and only when what it leads to is there, so \"Open at most\" is the longest it can have been. It closes one before it writes the event, usually seconds after somebody took it back. " +
			"It compares every minute. If twice in a row a link isn't as declared, there is an event, and the line names it.",
		"What was declared for a moment only. If somebody changes an application twice before chorister looks, the log has what it said in the end, and names of the others in events of their own. " +
			"chorister opened nothing for what was in between.",
	}
	if from := s.logFrom(); from.After(s.c.log.From) {
		unclear = append(unclear, "Anything before "+at(from)+", when the log begins.")
	}
	if slices.ContainsFunc(changed, func(w *link) bool {
		return !s.before(w.began.Record) && w.began.Details[actorUnknown] != "" || w.ended != nil && w.ended.Details[actorUnknown] != ""
	}) {
		unclear = append(unclear, "Who it was where it says \"somebody whom chorister didn't see\": the webhooks were off, and only the audit log of the Kubernetes API server can tell.")
	}
	s.list(append(unclear, safe(l.unclear)...))
}

// outside lists the ways that opened or closed between the application and the world outside the cluster.
func (s *summary) outside(first uint64) {
	var items []string
	for _, e := range s.events() {
		if e.Seq < first || !strings.HasPrefix(e.Resource, "ChoNetwork/") {
			continue
		}
		var did []string
		for _, key := range []string{"closed", "opened"} {
			if ways := e.Details[key]; ways != "" {
				did = append(did, key+" "+text(ways))
			}
		}
		if len(did) == 0 {
			continue
		}
		who := by(&e)
		if e.Actor == edits.Controller {
			who = fmt.Sprintf("at %s (event %d), because the application changed. Who changed it is in the events before", at(e.Timestamp), e.Seq)
		}
		items = append(items, strings.Join(did, ", ")+", "+who)
	}
	if len(items) > 0 {
		s.line("Ways to and from the world outside the cluster:\n")
		s.list(items)
	}
}
